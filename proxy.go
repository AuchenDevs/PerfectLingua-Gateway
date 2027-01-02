package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

type TokenLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64 // tokens per second
	burst   float64
}

func NewTokenLimiter(perMin, burst float64) *TokenLimiter {
	return &TokenLimiter{buckets: make(map[string]*bucket), rate: perMin / 60.0, burst: burst}
}

func (l *TokenLimiter) Allow(key string, now time.Time) bool {
	const maxBuckets = 4096
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxBuckets {
			var oldestKey string
			var oldest time.Time
			for k, v := range l.buckets {
				if now.Sub(v.last) > 10*time.Minute {
					delete(l.buckets, k)
					continue
				}
				if oldestKey == "" || v.last.Before(oldest) {
					oldestKey, oldest = k, v.last
				}
			}
			if len(l.buckets) >= maxBuckets && oldestKey != "" {
				delete(l.buckets, oldestKey)
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens -= 1
		return true
	}
	return false
}

func parseAPIPath(p string) (token string, suffix string, ok bool) {
	if !strings.HasPrefix(p, "/api/") {
		return "", "", false
	}
	rest := strings.TrimPrefix(p, "/api/")
	i := strings.IndexByte(rest, '/')
	if i <= 0 {
		return "", "", false
	}
	token = rest[:i]
	suffix = rest[i:]
	if token == "" || strings.ContainsAny(token, "\r\n") || len(suffix) > 256 {
		return "", "", false
	}
	return token, suffix, true
}

func apiSuffixAllowed(suffix string) bool {
	switch suffix {
	case "/v2/check", "/v2/info", "/v2/languages":
		return true
	}
	return false
}

func apiMethodAllowed(suffix, method string) bool {
	switch suffix {
	case "/v2/check":
		return method == http.MethodPost || method == http.MethodGet
	case "/v2/info", "/v2/languages":
		return method == http.MethodGet
	}
	return false
}

func setAPICORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	setAPICORS(w)
	token, suffix, ok := parseAPIPath(r.URL.Path)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	rec, status := s.store.ValidateAndUse(token, time.Now())
	if status != TokenActive {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !apiSuffixAllowed(suffix) {
		writeAPIError(w, http.StatusNotFound, "not_found")
		return
	}
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept")
		w.Header().Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !apiMethodAllowed(suffix, r.Method) {
		if suffix == "/v2/check" {
			w.Header().Set("Allow", "GET, POST, OPTIONS")
		} else {
			w.Header().Set("Allow", "GET, OPTIONS")
		}
		writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if len(r.URL.RawQuery) > 4096 {
		writeAPIError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if !s.rateLimiter.Allow("api:"+rec.ID, time.Now()) {
		w.Header().Set("Retry-After", "1")
		writeAPIError(w, http.StatusTooManyRequests, "rate_limit_exceeded")
		return
	}
	var body []byte
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeAPIError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
			} else {
				writeAPIError(w, http.StatusBadRequest, "bad_request")
			}
			return
		}
		body = b
	}
	if !s.acquire(r.Context()) {
		writeAPIError(w, http.StatusServiceUnavailable, "gateway_busy")
		return
	}
	defer s.release()
	upstream := *s.cfg.Upstream
	upstream.Path = suffix
	upstream.RawQuery = r.URL.RawQuery
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.UpstreamTimeout)
	defer cancel()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	upReq, err := http.NewRequestWithContext(ctx, r.Method, upstream.String(), bodyReader)
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "upstream_request_failed")
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	} else if r.Method == http.MethodPost {
		upReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	upReq.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(upReq)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			writeAPIError(w, http.StatusGatewayTimeout, "upstream_timeout")
		} else {
			writeAPIError(w, http.StatusBadGateway, "upstream_unavailable")
		}
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "no-store")
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(resp.StatusCode)
	var seen bytes.Buffer
	_, err = io.Copy(w, io.TeeReader(io.LimitReader(resp.Body, 16<<20), &seen))
	if err != nil || suffix != "/v2/check" || resp.StatusCode != http.StatusOK {
		return
	}
	text := checkedText(r.URL.RawQuery, body)
	var parsed upstreamCheckResponse
	if text == "" || json.Unmarshal(seen.Bytes(), &parsed) != nil {
		return
	}
	s.recordCheck(rec.Owner, "token:"+rec.ID, text, parsed.ruleIDs())
}
