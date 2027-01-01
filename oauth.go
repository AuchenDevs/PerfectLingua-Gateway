package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultGoogleAuthURL     = "https://accounts.google.com/o/oauth2/v2/auth"
	defaultGoogleTokenURL    = "https://oauth2.googleapis.com/token"
	defaultGoogleUserinfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
	googleStateCookie        = "gw_oauth_state"
	googleStateTTLSeconds    = 600
	googlePopupStatePrefix   = "popup."
)

type googleIDClaims struct {
	Iss           string          `json:"iss"`
	Aud           json.RawMessage `json:"aud"`
	Exp           float64         `json:"exp"`
	Email         string          `json:"email"`
	EmailVerified any             `json:"email_verified"`
	Sub           string          `json:"sub"`
	Name          string          `json:"name"`
	GivenName     string          `json:"given_name"`
}

type googleTokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

type googleUserinfo struct {
	Email         string `json:"email"`
	EmailVerified *bool  `json:"email_verified"`
	VerifiedEmail *bool  `json:"verified_email"`
	Name          string `json:"name"`
	Sub           string `json:"sub"`
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateGoogleEndpoint(raw string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("invalid Google endpoint URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowLoopbackHTTP && isLoopbackHost(u.Hostname()) {
			return nil
		}
	}
	return errors.New("Google endpoint must use HTTPS")
}

func validateWebURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("invalid URL")
	}
	return nil
}

// normalizeGoogleConfig fills defaults and disables Google login gracefully
// when credentials are absent. Invalid enabled configuration fails startup.
func normalizeGoogleConfig(cfg *Config) error {
	if cfg.GoogleAuthURL == "" {
		cfg.GoogleAuthURL = defaultGoogleAuthURL
	}
	if cfg.GoogleTokenURL == "" {
		cfg.GoogleTokenURL = defaultGoogleTokenURL
	}
	if cfg.GoogleUserinfoURL == "" {
		cfg.GoogleUserinfoURL = defaultGoogleUserinfoURL
	}
	if cfg.GoogleRedirectURI == "" {
		cfg.GoogleRedirectURI = strings.TrimRight(cfg.PublicOrigin, "/") + "/auth/google/callback"
	}
	if len(cfg.GoogleAllowedDomains) == 0 {
		cfg.GoogleAllowedDomains = []string{"tecnocampus.cat"}
	}
	if !cfg.GoogleEnabled || cfg.GoogleClientID == "" || cfg.GoogleClientSecret == "" {
		cfg.GoogleEnabled = false
		return nil
	}
	if err := validateWebURL(cfg.GoogleRedirectURI); err != nil {
		return fmt.Errorf("invalid GATEWAY_GOOGLE_REDIRECT_URI: %w", err)
	}
	if err := validateWebURL(cfg.GoogleAuthURL); err != nil {
		return fmt.Errorf("invalid GATEWAY_GOOGLE_AUTH_URL: %w", err)
	}
	if err := validateGoogleEndpoint(cfg.GoogleTokenURL, true); err != nil {
		return fmt.Errorf("invalid GATEWAY_GOOGLE_TOKEN_URL: %w", err)
	}
	if err := validateGoogleEndpoint(cfg.GoogleUserinfoURL, true); err != nil {
		return fmt.Errorf("invalid GATEWAY_GOOGLE_USERINFO_URL: %w", err)
	}
	return nil
}

func allowedEmailDomain(domain string, domains ...string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
				continue
			}
			return false
		}
	}
	if len(domains) == 0 {
		domains = []string{"tecnocampus.cat"}
	}
	for _, allowed := range domains {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a == "" {
			continue
		}
		if d == a || (strings.HasSuffix(d, "."+a) && len(d) > len(a)+1) {
			return true
		}
	}
	return false
}

var errEmailDomainNotAllowed = errors.New("email domain is not allowed")

func normalizeAllowedEmail(raw string, domains ...string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > 254 || strings.ContainsAny(email, " \t\r\n") {
		return "", errors.New("invalid email")
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at != strings.LastIndexByte(email, '@') || at == len(email)-1 {
		return "", errors.New("invalid email")
	}
	local := email[:at]
	if local == "" || len(local) > 64 || strings.ContainsAny(local, "()<>[]\\,;:\"") {
		return "", errors.New("invalid email")
	}
	if !allowedEmailDomain(email[at+1:], domains...) {
		return "", errEmailDomainNotAllowed
	}
	return email, nil
}

func parseClaimBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		if strings.EqualFold(x, "true") {
			return true, true
		}
		if strings.EqualFold(x, "false") {
			return false, true
		}
	}
	return false, false
}

func validateGoogleIDToken(token, clientID string, now time.Time, domains ...string) (string, string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("invalid id token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "", "", errors.New("invalid id token payload")
	}
	var claims googleIDClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", "", errors.New("invalid id token claims")
	}
	if claims.Iss != "accounts.google.com" && claims.Iss != "https://accounts.google.com" {
		return "", "", errors.New("invalid id token issuer")
	}
	audOK := false
	var aud string
	if json.Unmarshal(claims.Aud, &aud) == nil && aud == clientID {
		audOK = true
	} else {
		var list []string
		if json.Unmarshal(claims.Aud, &list) == nil {
			for _, a := range list {
				if a == clientID {
					audOK = true
					break
				}
			}
		}
	}
	if !audOK {
		return "", "", errors.New("invalid id token audience")
	}
	if claims.Exp <= 0 || now.Unix() >= int64(claims.Exp) {
		return "", "", errors.New("expired id token")
	}
	verified, ok := parseClaimBool(claims.EmailVerified)
	if !ok || !verified {
		return "", "", errors.New("email not verified")
	}
	email, err := normalizeAllowedEmail(claims.Email, domains...)
	if err != nil {
		return "", "", err
	}
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = strings.TrimSpace(claims.GivenName)
	}
	return email, name, nil
}

// The token endpoint is contacted directly over HTTPS (loopback HTTP is
// allowed only for tests), so ID-token claims come from a trusted channel.
func (s *Server) exchangeGoogleCode(ctx context.Context, code string) (string, string, error) {
	form := url.Values{}
	form.Set("code", code)
	form.Set("client_id", s.cfg.GoogleClientID)
	form.Set("client_secret", s.cfg.GoogleClientSecret)
	form.Set("redirect_uri", s.cfg.GoogleRedirectURI)
	form.Set("grant_type", "authorization_code")
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.cfg.GoogleTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", errors.New("token request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", "", errors.New("token request failed")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", "", errors.New("token response read failed")
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("token endpoint status %d", resp.StatusCode)
	}
	var tok googleTokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", "", errors.New("invalid token response")
	}
	if tok.AccessToken == "" || tok.IDToken == "" {
		return "", "", errors.New("incomplete token response")
	}
	email, name, err := validateGoogleIDToken(tok.IDToken, s.cfg.GoogleClientID, time.Now(), s.cfg.GoogleAllowedDomains...)
	if err != nil {
		return "", "", err
	}
	uiName, err := s.checkGoogleUserinfo(reqCtx, tok.AccessToken, email)
	if err != nil {
		return "", "", err
	}
	if name == "" {
		name = uiName
	}
	return email, name, nil
}

func (s *Server) checkGoogleUserinfo(ctx context.Context, accessToken, email string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.GoogleUserinfoURL, nil)
	if err != nil {
		return "", errors.New("userinfo request failed")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", errors.New("userinfo request failed")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", errors.New("userinfo request failed")
	}
	var ui googleUserinfo
	if err := json.Unmarshal(body, &ui); err != nil {
		return "", errors.New("invalid userinfo response")
	}
	if ui.EmailVerified != nil && !*ui.EmailVerified {
		return "", errors.New("userinfo email not verified")
	}
	if ui.VerifiedEmail != nil && !*ui.VerifiedEmail {
		return "", errors.New("userinfo email not verified")
	}
	if strings.TrimSpace(ui.Email) != "" {
		uiEmail, err := normalizeAllowedEmail(ui.Email, s.cfg.GoogleAllowedDomains...)
		if err != nil {
			return "", err
		}
		if !strings.EqualFold(uiEmail, email) {
			return "", errors.New("userinfo email mismatch")
		}
	}
	return strings.TrimSpace(ui.Name), nil
}

func (s *Server) setGoogleStateCookie(w http.ResponseWriter, state string) {
	http.SetCookie(w, &http.Cookie{
		Name:     googleStateCookie,
		Value:    state,
		Path:     "/auth/google",
		MaxAge:   googleStateTTLSeconds,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearGoogleStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     googleStateCookie,
		Value:    "",
		Path:     "/auth/google",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) handleGoogleStart(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.GoogleEnabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	state, err := randomToken(32)
	if err != nil {
		http.Error(w, "could not start Google sign-in", http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("popup") == "1" {
		state = googlePopupStatePrefix + state
	}
	authURL, err := url.Parse(s.cfg.GoogleAuthURL)
	if err != nil {
		http.Error(w, "could not start Google sign-in", http.StatusInternalServerError)
		return
	}
	q := authURL.Query()
	q.Set("client_id", s.cfg.GoogleClientID)
	q.Set("redirect_uri", s.cfg.GoogleRedirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	q.Set("prompt", "select_account")
	authURL.RawQuery = q.Encode()
	s.setGoogleStateCookie(w, state)
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

type popupResultData struct {
	Lang   string
	OK     bool
	Error  string
	Target string
}

func (s *Server) renderGooglePopupResult(w http.ResponseWriter, r *http.Request, status int, ok bool, errMsg, target string) {
	setPageSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = s.popupTmpl.ExecuteTemplate(w, "oauth_popup.html", popupResultData{
		Lang: requestLang(r), OK: ok, Error: errMsg, Target: target,
	})
}

func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.GoogleEnabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := s.clientIP(r)
	stateCookie, cerr := r.Cookie(googleStateCookie)
	stateVal := ""
	if cerr == nil {
		stateVal = stateCookie.Value
	}
	s.clearGoogleStateCookie(w)

	q := r.URL.Query()
	queryState := q.Get("state")
	popup := strings.HasPrefix(stateVal, googlePopupStatePrefix) || strings.HasPrefix(queryState, googlePopupStatePrefix)
	fail := func(status int, msg string) {
		if popup {
			s.renderGooglePopupResult(w, r, status, false, msg, "")
			return
		}
		s.renderLogin(w, r, status, msg, "")
	}

	if q.Get("error") != "" {
		if q.Get("error") == "access_denied" {
			log.Printf("google oauth denied client_ip=%s", ip)
			fail(http.StatusBadRequest, "Google sign-in was cancelled.")
			return
		}
		log.Printf("google oauth error client_ip=%s", ip)
		fail(http.StatusBadRequest, "Google sign-in failed. Please try again.")
		return
	}
	keys := []string{"google:ip:" + ip}
	if allowed, retry := s.loginLimiter.Allow(keys, time.Now()); !allowed {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		fail(http.StatusTooManyRequests, "Too many sign-in attempts. Try again later.")
		return
	}
	code := q.Get("code")
	if stateVal == "" || queryState == "" || !constantTimeEqual(stateVal, queryState) {
		s.loginLimiter.Fail(keys, time.Now())
		log.Printf("google oauth state mismatch client_ip=%s", ip)
		fail(http.StatusBadRequest, "Google sign-in expired. Please try again.")
		return
	}
	if code == "" {
		s.loginLimiter.Fail(keys, time.Now())
		log.Printf("google oauth missing code client_ip=%s", ip)
		fail(http.StatusBadRequest, "Google sign-in failed. Please try again.")
		return
	}
	email, name, err := s.exchangeGoogleCode(r.Context(), code)
	if err != nil {
		s.loginLimiter.Fail(keys, time.Now())
		log.Printf("google oauth failed client_ip=%s reason=%q", ip, err)
		if errors.Is(err, errEmailDomainNotAllowed) {
			fail(http.StatusBadRequest, "This Google account is not allowed to register.")
			return
		}
		fail(http.StatusBadRequest, "Google sign-in failed. Please try again.")
		return
	}
	user, created, err := s.store.FindOrCreateOAuthUser(email)
	if err != nil {
		s.loginLimiter.Fail(keys, time.Now())
		log.Printf("google oauth user store failed client_ip=%s", ip)
		fail(http.StatusInternalServerError, "Could not sign in. Please try again.")
		return
	}
	if name != "" {
		_ = s.store.SetDisplayName(user.Username, name)
	}
	hasPassword := s.store.UserHasPassword(user.Username)
	var sess *Session
	if hasPassword {
		sess, err = s.sessions.Create(user.Username)
	} else {
		sess, err = s.sessions.CreatePending(user.Username)
	}
	if err != nil {
		fail(http.StatusInternalServerError, "Session creation failed.")
		return
	}
	s.loginLimiter.Success(keys)
	s.store.MarkLogin(user.Username, time.Now())
	if old := s.currentSession(r); old != nil && old.ID != sess.ID {
		s.sessions.Delete(old.ID)
	}
	http.SetCookie(w, &http.Cookie{Name: "gw_login_csrf", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
	s.setSessionCookie(w, sess.ID)
	s.ensureTecnoLanguage(w, r, email)
	if created {
		log.Printf("oauth user created username=%s", user.Username)
	} else {
		log.Printf("oauth login username=%s", user.Username)
	}
	target := "/"
	if !hasPassword {
		target = "/auth/complete"
	}
	if popup {
		s.renderGooglePopupResult(w, r, http.StatusOK, true, "", target)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

type CompleteData struct {
	PageData
	Error   string
	Welcome string
}

func (s *Server) renderComplete(w http.ResponseWriter, r *http.Request, sess *Session, status int, errMsg string) {
	welcome := ""
	if email := s.store.UserEmail(sess.Username); isTecnoCampusEmail(email) {
		name := s.store.UserDisplayName(sess.Username)
		welcome = fmt.Sprintf(tr(requestLang(r), "Welcome, %s. As a TecnoCampus student you have free access to PerfectLingua."), name)
	}
	s.renderPage(w, s.completeTmpl, "complete.html", status, CompleteData{
		PageData: s.pageData(sess, "complete"), Error: errMsg, Welcome: welcome,
	})
}

func (s *Server) handleCompletePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		sess := s.currentSession(r)
		if sess == nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if !sess.PendingPassword {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		s.renderComplete(w, r, sess, http.StatusOK, "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return
	}
	if !sess.PendingPassword {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	ip := s.clientIP(r)
	keys := []string{"onboard:ip:" + ip}
	if allowed, retry := s.loginLimiter.Allow(keys, time.Now()); !allowed {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		s.renderComplete(w, r, sess, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return
	}
	password := r.PostFormValue("new_password")
	confirm := r.PostFormValue("new_password_confirm")
	if password != confirm {
		s.loginLimiter.Fail(keys, time.Now())
		s.renderComplete(w, r, sess, http.StatusBadRequest, "Passwords do not match.")
		return
	}
	if err := validateNewPassword(password); err != nil {
		s.loginLimiter.Fail(keys, time.Now())
		s.renderComplete(w, r, sess, http.StatusBadRequest, "Could not set password: "+err.Error())
		return
	}
	phc, err := hashPassword(password)
	if err != nil {
		s.renderComplete(w, r, sess, http.StatusInternalServerError, "Could not hash password.")
		return
	}
	if _, err := s.store.UpdateUser(sess.Username, sess.Username, phc); err != nil {
		s.renderComplete(w, r, sess, http.StatusBadRequest, "Could not set password.")
		return
	}
	s.sessions.DeleteUserSessions(sess.Username, "")
	newSess, err := s.sessions.Create(sess.Username)
	if err != nil {
		s.renderLogin(w, r, http.StatusInternalServerError, "Password set, but sign-in failed. Please sign in with your new password.", "")
		return
	}
	s.loginLimiter.Success(keys)
	s.store.MarkLogin(sess.Username, time.Now())
	s.setSessionCookie(w, newSess.ID)
	log.Printf("password set via onboarding username=%s", sess.Username)
	http.Redirect(w, r, "/?password_set=1", http.StatusSeeOther)
}
