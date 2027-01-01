package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type compareResponse struct {
	Status    int               `json:"status"`
	ElapsedMS float64           `json:"elapsed_ms"`
	Language  string            `json:"language"`
	Matches   []playgroundMatch `json:"matches"`
	Error     string            `json:"error,omitempty"`
}

func playgroundMatches(parsed upstreamCheckResponse) []playgroundMatch {
	matches := make([]playgroundMatch, 0, len(parsed.Matches))
	for _, m := range parsed.Matches {
		pm := playgroundMatch{
			RuleID: m.Rule.ID, RuleDescription: m.Rule.Description, Message: m.Message, Short: m.ShortMessage,
			IssueType: m.Rule.IssueType, Category: m.Rule.Category.ID, CategoryName: m.Rule.Category.Name,
			Offset: m.Offset, Length: m.Length, Suggestions: make([]string, 0, len(m.Replacements)),
		}
		for _, repl := range m.Replacements {
			pm.Suggestions = append(pm.Suggestions, repl.Value)
		}
		matches = append(matches, pm)
	}
	return matches
}

func (s *Server) compareCheck(ctx context.Context, language, text string) compareResponse {
	if s.cfg.CompareUpstream == nil {
		return compareResponse{Error: "comparison engine is not configured"}
	}
	start := time.Now()
	form := url.Values{}
	form.Set("language", language)
	form.Set("text", text)
	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
	defer cancel()
	upstream := *s.cfg.CompareUpstream
	upstream.Path = "/v2/check"
	upstream.RawQuery = ""
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, upstream.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return compareResponse{Error: "comparison engine unavailable"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		if reqCtx.Err() == context.DeadlineExceeded {
			return compareResponse{Error: "comparison engine timed out"}
		}
		return compareResponse{Error: "comparison engine unavailable"}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return compareResponse{Status: resp.StatusCode, Error: "comparison engine unavailable"}
	}
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	if resp.StatusCode != http.StatusOK {
		return compareResponse{Status: resp.StatusCode, ElapsedMS: elapsed, Error: "comparison engine returned an error"}
	}
	var parsed upstreamCheckResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return compareResponse{Status: resp.StatusCode, ElapsedMS: elapsed, Error: "invalid comparison response"}
	}
	return compareResponse{Status: resp.StatusCode, ElapsedMS: elapsed, Language: parsed.Language.Code, Matches: playgroundMatches(parsed)}
}
