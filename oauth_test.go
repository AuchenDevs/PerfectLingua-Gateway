package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeTestJWT(claims map[string]any) string {
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString([]byte("test-signature"))
}

type mockGoogle struct {
	mu             sync.Mutex
	server         *httptest.Server
	tokenStatus    int
	userinfoStatus int
	idToken        string
	userinfoBody   string
	tokenCalls     int
	lastTokenForm  url.Values
}

func newMockGoogle(t *testing.T) *mockGoogle {
	t.Helper()
	m := &mockGoogle{tokenStatus: http.StatusOK, userinfoStatus: http.StatusOK}
	m.setIdentity("alice@edu.tecnocampus.cat")
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth":
			w.WriteHeader(http.StatusOK)
		case "/token":
			_ = r.ParseForm()
			m.mu.Lock()
			m.tokenCalls++
			m.lastTokenForm = r.PostForm
			status := m.tokenStatus
			idToken := m.idToken
			m.mu.Unlock()
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			if status != http.StatusOK {
				http.Error(w, "token error", status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-access-secret",
				"id_token":     idToken,
				"token_type":   "Bearer",
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer mock-access-secret" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			m.mu.Lock()
			status := m.userinfoStatus
			body := m.userinfoBody
			m.mu.Unlock()
			if status != http.StatusOK {
				http.Error(w, "userinfo error", status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockGoogle) setIdentity(email string) {
	claims := map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client-id",
		"exp":            time.Now().Add(time.Hour).Unix(),
		"email":          email,
		"email_verified": true,
		"sub":            "google-sub-1",
	}
	m.setClaims(claims)
	m.setUserinfo(http.StatusOK, fmt.Sprintf(`{"email":%q,"email_verified":true,"name":"Test User"}`, email))
}

func (m *mockGoogle) setClaims(claims map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.idToken = makeTestJWT(claims)
}

func (m *mockGoogle) setUserinfo(status int, body string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.userinfoStatus = status
	m.userinfoBody = body
}

func (m *mockGoogle) setTokenStatus(status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokenStatus = status
}

func (m *mockGoogle) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tokenCalls
}

func googleTestConfig(t *testing.T, upstream string, m *mockGoogle) Config {
	t.Helper()
	cfg := testConfig(t, upstream)
	cfg.PublicOrigin = "https://gateway.test"
	cfg.GoogleEnabled = true
	cfg.GoogleAllowedDomains = []string{"tecnocampus.cat"}
	cfg.GoogleClientID = "test-client-id"
	cfg.GoogleClientSecret = "test-client-secret"
	cfg.GoogleRedirectURI = "https://gateway.test/auth/google/callback"
	cfg.GoogleAuthURL = m.server.URL + "/auth"
	cfg.GoogleTokenURL = m.server.URL + "/token"
	cfg.GoogleUserinfoURL = m.server.URL + "/userinfo"
	return cfg
}

func newJarClient(t *testing.T, noRedirect bool) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	if noRedirect {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

func readRespBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func findRespCookie(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func startGoogle(t *testing.T, client *http.Client, ts *httptest.Server) (string, *http.Cookie) {
	t.Helper()
	resp, err := client.Get(ts.URL + "/auth/google/start")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("start status %d %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatal("missing state in redirect")
	}
	c := findRespCookie(resp, googleStateCookie)
	if c == nil || c.Value != state {
		t.Fatalf("state cookie missing or mismatched: %#v", c)
	}
	if resp.Request != nil && resp.Request.URL != nil {
		_ = resp.Request.URL
	}
	return state, c
}

func googleCallback(t *testing.T, client *http.Client, ts *httptest.Server, state, code string) *http.Response {
	t.Helper()
	u := ts.URL + "/auth/google/callback?state=" + url.QueryEscape(state) + "&code=" + url.QueryEscape(code)
	resp, err := client.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAllowedEmailDomains(t *testing.T) {
	allowed := []string{
		"alice@tecnocampus.cat",
		"bob@edu.tecnocampus.cat",
		"CAROL@EDU.TECNOCAMPUS.CAT",
		"a.b+tag@dept.cs.tecnocampus.cat",
	}
	for _, email := range allowed {
		got, err := normalizeAllowedEmail(email, "tecnocampus.cat")
		if err != nil {
			t.Fatalf("expected allowed %q: %v", email, err)
		}
		if got != strings.ToLower(email) {
			t.Fatalf("normalized %q to %q", email, got)
		}
	}
	denied := []string{
		"", "no-at", "@tecnocampus.cat", "alice@",
		"eve@gmail.com",
		"alice@eviltecnocampus.cat",
		"alice@tecnocampusXcat",
		"alice@tecnocampus.cat.evil.com",
		"alice@sub.tecnocampus.cat.evil",
		"alice@.tecnocampus.cat",
		"alice@edu..tecnocampus.cat",
		"alice@tecnocampus.cat.",
		"alice@evil tecnocampus.cat",
		"alice@evil-tecnocampus.cat",
		"alice@tecnocampus.cat@evil.com",
		"alice@-bad.tecnocampus.cat",
	}
	for _, email := range denied {
		if _, err := normalizeAllowedEmail(email, "tecnocampus.cat"); err == nil {
			t.Fatalf("expected denied %q", email)
		}
	}
}

func TestGoogleOAuthStartAndCookieFlags(t *testing.T) {
	m := newMockGoogle(t)
	cfg := googleTestConfig(t, "http://127.0.0.1:1", m)
	cfg.CookieSecure = true
	_, ts := newTestServer(t, cfg)
	client := newJarClient(t, true)

	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readRespBody(t, resp)
	if !strings.Contains(loginBody, "/auth/google/start") || !strings.Contains(loginBody, "Continue with Google") {
		t.Fatalf("google button missing from login page: %s", loginBody)
	}
	if !strings.Contains(loginBody, "/static/app.js") {
		t.Fatal("login page missing app.js eye toggle script")
	}

	state, cookie := startGoogle(t, client, ts)
	if len(state) < 32 {
		t.Fatalf("state too short: %q", state)
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge <= 0 {
		t.Fatalf("state cookie flags wrong: %#v", cookie)
	}
	resp2, err := client.Get(ts.URL + "/auth/google/start")
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := url.Parse(resp2.Header.Get("Location"))
	resp2.Body.Close()
	q := loc.Query()
	if q.Get("client_id") != "test-client-id" || q.Get("response_type") != "code" || q.Get("prompt") != "select_account" {
		t.Fatalf("unexpected auth query: %v", q)
	}
	if !strings.Contains(q.Get("scope"), "openid") || !strings.Contains(q.Get("scope"), "email") || !strings.Contains(q.Get("scope"), "profile") {
		t.Fatalf("unexpected scope: %q", q.Get("scope"))
	}
	if q.Get("redirect_uri") != "https://gateway.test/auth/google/callback" {
		t.Fatalf("unexpected redirect_uri: %q", q.Get("redirect_uri"))
	}

	disabledCfg := testConfig(t, "http://127.0.0.1:1")
	_, disabledTS := newTestServer(t, disabledCfg)
	dc := newJarClient(t, false)
	resp3, err := dc.Get(disabledTS.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body3 := readRespBody(t, resp3)
	if strings.Contains(body3, "/auth/google/start") {
		t.Fatal("google button shown when disabled")
	}
	for _, path := range []string{"/auth/google/start", "/auth/google/callback"} {
		r, err := dc.Get(disabledTS.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("disabled %s status %d", path, r.StatusCode)
		}
	}
}

func TestGoogleOAuthAutoRegisterPendingGateAndSetPassword(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	m := newMockGoogle(t)
	cfg := googleTestConfig(t, upstream.URL, m)
	cfg.LoginMaxFails = 20
	var logBuf bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldLog)
	srv, ts := newTestServer(t, cfg)
	client := newJarClient(t, true)

	state, _ := startGoogle(t, client, ts)
	resp := googleCallback(t, client, ts, state, "mock-code-secret")
	cbBody := readRespBody(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/auth/complete" {
		t.Fatalf("callback status=%d location=%q body=%s", resp.StatusCode, resp.Header.Get("Location"), cbBody)
	}
	cleared := findRespCookie(resp, googleStateCookie)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("state cookie not cleared: %#v", cleared)
	}
	if findRespCookie(resp, "gw_session") == nil {
		t.Fatal("session cookie missing after google callback")
	}
	user, ok := srv.store.FindUserByEmail("alice@edu.tecnocampus.cat")
	if !ok {
		t.Fatal("auto-registered user not found by email")
	}
	if user.Username != "alice" || user.Admin || user.PasswordHash != "" {
		t.Fatalf("unexpected oauth user: %#v", user)
	}
	if _, ok := srv.store.FindUserByEmail("ALICE@EDU.TECNOCAMPUS.CAT"); !ok {
		t.Fatal("email lookup not case-insensitive")
	}

	for _, path := range []string{"/", "/dashboard", "/debug", "/danger"} {
		r, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/auth/complete" {
			t.Fatalf("pending GET %s status=%d location=%q", path, r.StatusCode, r.Header.Get("Location"))
		}
	}
	r, err := client.Get(ts.URL + "/auth/complete")
	if err != nil {
		t.Fatal(err)
	}
	completeBody := readRespBody(t, r)
	if r.StatusCode != http.StatusOK || !strings.Contains(completeBody, `action="/auth/complete"`) || !strings.Contains(completeBody, "new_password_confirm") || !strings.Contains(completeBody, "/static/app.js") {
		t.Fatalf("onboarding page wrong: status=%d body=%s", r.StatusCode, completeBody)
	}
	csrf := extractCSRF(completeBody)
	if csrf == "" {
		t.Fatal("onboarding csrf missing")
	}
	blockedForm := url.Values{"csrf_token": {csrf}, "label": {"pending-token"}, "expiry_days": {"30"}}
	r, err = client.PostForm(ts.URL+"/dashboard/tokens/create", blockedForm)
	if err != nil {
		t.Fatal(err)
	}
	blockedBody := readRespBody(t, r)
	if r.StatusCode != http.StatusForbidden || !strings.Contains(blockedBody, "password setup required") {
		t.Fatalf("pending token create not blocked: %d %s", r.StatusCode, blockedBody)
	}
	if len(srv.store.ListTokens("alice")) != 0 {
		t.Fatal("pending user created a token")
	}

	badForm := url.Values{"csrf_token": {csrf}, "new_password": {"new-strong-password-123"}, "new_password_confirm": {"different-password-123"}}
	r, err = client.PostForm(ts.URL+"/auth/complete", badForm)
	if err != nil {
		t.Fatal(err)
	}
	badBody := readRespBody(t, r)
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(badBody, "do not match") {
		t.Fatalf("mismatch response %d %s", r.StatusCode, badBody)
	}
	shortForm := url.Values{"csrf_token": {csrf}, "new_password": {"short"}, "new_password_confirm": {"short"}}
	r, err = client.PostForm(ts.URL+"/auth/complete", shortForm)
	if err != nil {
		t.Fatal(err)
	}
	shortBody := readRespBody(t, r)
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(shortBody, "at least 8") {
		t.Fatalf("short password response %d %s", r.StatusCode, shortBody)
	}
	newPassword := "new-strong-password-123"
	goodForm := url.Values{"csrf_token": {csrf}, "new_password": {newPassword}, "new_password_confirm": {newPassword}}
	r, err = client.PostForm(ts.URL+"/auth/complete", goodForm)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/?password_set=1" {
		t.Fatalf("complete status=%d location=%q", r.StatusCode, r.Header.Get("Location"))
	}
	r, err = client.Get(ts.URL + "/?password_set=1")
	if err != nil {
		t.Fatal(err)
	}
	editorBody := readRespBody(t, r)
	if r.StatusCode != http.StatusOK || !strings.Contains(editorBody, "editor-text") || !strings.Contains(editorBody, "Password set") {
		t.Fatalf("editor after onboarding status=%d body=%s", r.StatusCode, editorBody)
	}
	user, ok = srv.store.FindUserByEmail("alice@edu.tecnocampus.cat")
	if !ok || user.PasswordHash == "" || !verifyPassword(newPassword, user.PasswordHash) || user.Admin {
		t.Fatalf("password not set correctly: %#v", user)
	}
	r, err = client.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	dashBody := readRespBody(t, r)
	if r.StatusCode != http.StatusOK || !strings.Contains(dashBody, "Your device tokens") {
		t.Fatalf("dashboard after onboarding status=%d", r.StatusCode)
	}
	editorCSRF := extractMetaCSRF(editorBody)
	outForm := url.Values{"csrf_token": {editorCSRF}}
	r, err = client.PostForm(ts.URL+"/logout", outForm)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status %d", r.StatusCode)
	}
	loginClient := newJarClient(t, false)
	_, loginBody := loginAs(t, ts, loginClient, "alice", newPassword)
	if !strings.Contains(loginBody, "editor-text") {
		t.Fatal("password login after onboarding failed")
	}

	stateRaw, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	stateText := string(stateRaw)
	for _, secret := range []string{"mock-access-secret", "mock-code-secret", "test-client-secret", newPassword, "mock-signature", state} {
		if strings.Contains(stateText, secret) {
			t.Fatalf("secret leaked into state file: %q", secret)
		}
	}
	info, err := os.Stat(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !privateFile(info) {
		t.Fatalf("state file mode %o", info.Mode().Perm())
	}
	logText := logBuf.String()
	for _, secret := range []string{"mock-access-secret", "mock-code-secret", "test-client-secret", newPassword, m.idToken, state} {
		if strings.Contains(logText, secret) {
			t.Fatalf("secret leaked into logs: %q", secret)
		}
	}
}

func extractCSRF(body string) string {
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

func extractMetaCSRF(body string) string {
	re := regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

func TestGoogleOAuthLinksExistingAdminEmailCaseInsensitive(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	m := newMockGoogle(t)
	m.setIdentity("ADMIN@TECNOCAMPUS.CAT")
	cfg := googleTestConfig(t, upstream.URL, m)
	now := time.Now().UTC().Truncate(time.Second)
	state := State{
		Version: 1,
		Users: []UserRecord{{
			Username: "admin", Email: "admin@tecnocampus.cat", PasswordHash: cfg.Admins["admin"],
			Admin: true, CreatedAt: now, UpdatedAt: now,
		}},
		Tokens: []TokenRecord{},
	}
	raw, err := json.MarshalIndent(&state, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.StateFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	srv, ts := newTestServer(t, cfg)
	client := newJarClient(t, true)
	st, _ := startGoogle(t, client, ts)
	resp := googleCallback(t, client, ts, st, "mock-code")
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("existing user should skip onboarding: %d %q %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	r, err := client.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	adminBody := readRespBody(t, r)
	if r.StatusCode != http.StatusOK || !strings.Contains(adminBody, "admin@tecnocampus.cat") || !strings.Contains(adminBody, "Google") {
		t.Fatalf("admin page missing email/provider: status=%d body=%s", r.StatusCode, adminBody)
	}
	if !strings.Contains(adminBody, "Last login") || !strings.Contains(adminBody, "Last token use") {
		t.Fatal("admin page missing existing columns")
	}
	user, ok := srv.store.FindUserByEmail("admin@tecnocampus.cat")
	if !ok || !user.Admin {
		t.Fatalf("existing admin role/email not preserved: %#v", user)
	}
	if len(srv.store.ListUsers()) != 1 {
		t.Fatalf("unexpected extra user: %#v", srv.store.ListUsers())
	}
}

func TestGoogleOAuthFailuresAndStateMismatch(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cases := []struct {
		name  string
		setup func(m *mockGoogle)
	}{
		{"token endpoint error", func(m *mockGoogle) { m.setTokenStatus(http.StatusInternalServerError) }},
		{"bad issuer", func(m *mockGoogle) {
			m.setClaims(map[string]any{"iss": "https://evil.example", "aud": "test-client-id", "exp": time.Now().Add(time.Hour).Unix(), "email": "alice@edu.tecnocampus.cat", "email_verified": true})
		}},
		{"wrong audience", func(m *mockGoogle) {
			m.setClaims(map[string]any{"iss": "accounts.google.com", "aud": "other-client", "exp": time.Now().Add(time.Hour).Unix(), "email": "alice@edu.tecnocampus.cat", "email_verified": true})
		}},
		{"expired token", func(m *mockGoogle) {
			m.setClaims(map[string]any{"iss": "accounts.google.com", "aud": "test-client-id", "exp": time.Now().Add(-time.Minute).Unix(), "email": "alice@edu.tecnocampus.cat", "email_verified": true})
		}},
		{"unverified email", func(m *mockGoogle) {
			m.setClaims(map[string]any{"iss": "accounts.google.com", "aud": "test-client-id", "exp": time.Now().Add(time.Hour).Unix(), "email": "alice@edu.tecnocampus.cat", "email_verified": false})
		}},
		{"disallowed domain", func(m *mockGoogle) { m.setIdentity("alice@gmail.com") }},
		{"userinfo error", func(m *mockGoogle) { m.setUserinfo(http.StatusInternalServerError, "{}") }},
		{"userinfo mismatch", func(m *mockGoogle) {
			m.setUserinfo(http.StatusOK, `{"email":"bob@tecnocampus.cat","email_verified":true}`)
		}},
		{"userinfo unverified", func(m *mockGoogle) {
			m.setUserinfo(http.StatusOK, `{"email":"alice@edu.tecnocampus.cat","email_verified":false}`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockGoogle(t)
			tc.setup(m)
			cfg := googleTestConfig(t, upstream.URL, m)
			cfg.LoginMaxFails = 20
			srv, ts := newTestServer(t, cfg)
			client := newJarClient(t, true)
			state, _ := startGoogle(t, client, ts)
			resp := googleCallback(t, client, ts, state, "mock-code")
			body := readRespBody(t, resp)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", resp.StatusCode, body)
			}
			for _, secret := range []string{"mock-access-secret", "test-client-secret", "mock-code"} {
				if strings.Contains(body, secret) {
					t.Fatalf("response leaked secret %q", secret)
				}
			}
			if findRespCookie(resp, "gw_session") != nil {
				t.Fatal("session cookie set on failed oauth")
			}
			cleared := findRespCookie(resp, googleStateCookie)
			if cleared == nil || cleared.MaxAge >= 0 {
				t.Fatalf("state cookie not cleared on failure: %#v", cleared)
			}
			if len(srv.store.ListUsers()) != 1 {
				t.Fatalf("user created on failed oauth: %#v", srv.store.ListUsers())
			}
		})
	}

	t.Run("state mismatch", func(t *testing.T) {
		m := newMockGoogle(t)
		cfg := googleTestConfig(t, upstream.URL, m)
		srv, ts := newTestServer(t, cfg)
		client := newJarClient(t, true)
		startGoogle(t, client, ts)
		resp := googleCallback(t, client, ts, "wrong-state", "mock-code")
		body := readRespBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "expired") {
			t.Fatalf("state mismatch status=%d body=%s", resp.StatusCode, body)
		}
		if findRespCookie(resp, "gw_session") != nil {
			t.Fatal("session set on state mismatch")
		}
		if m.calls() != 0 {
			t.Fatal("token endpoint called on state mismatch")
		}
		if len(srv.store.ListUsers()) != 1 {
			t.Fatal("user created on state mismatch")
		}
	})

	t.Run("missing state cookie", func(t *testing.T) {
		m := newMockGoogle(t)
		cfg := googleTestConfig(t, upstream.URL, m)
		_, ts := newTestServer(t, cfg)
		client := newJarClient(t, true)
		resp := googleCallback(t, client, ts, "some-state", "mock-code")
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("missing state status %d", resp.StatusCode)
		}
		if m.calls() != 0 {
			t.Fatal("token endpoint called without state cookie")
		}
	})

	t.Run("provider denied", func(t *testing.T) {
		m := newMockGoogle(t)
		cfg := googleTestConfig(t, upstream.URL, m)
		_, ts := newTestServer(t, cfg)
		client := newJarClient(t, true)
		startGoogle(t, client, ts)
		resp, err := client.Get(ts.URL + "/auth/google/callback?error=access_denied&state=x")
		if err != nil {
			t.Fatal(err)
		}
		body := readRespBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "cancelled") {
			t.Fatalf("denied status=%d body=%s", resp.StatusCode, body)
		}
		if findRespCookie(resp, "gw_session") != nil {
			t.Fatal("session set on denied oauth")
		}
	})
}

func TestOAuthAndOnboardingRateLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	m := newMockGoogle(t)
	cfg := googleTestConfig(t, upstream.URL, m)
	cfg.LoginMaxFails = 2
	_, ts := newTestServer(t, cfg)
	client := newJarClient(t, true)
	state, _ := startGoogle(t, client, ts)
	resp := googleCallback(t, client, ts, state, "mock-code")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback status %d", resp.StatusCode)
	}
	r, err := client.Get(ts.URL + "/auth/complete")
	if err != nil {
		t.Fatal(err)
	}
	body := readRespBody(t, r)
	csrf := extractCSRF(body)
	bad := url.Values{"csrf_token": {csrf}, "new_password": {"short"}, "new_password_confirm": {"short"}}
	for i := 0; i < 2; i++ {
		r, err = client.PostForm(ts.URL+"/auth/complete", bad)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("failure %d status %d", i, r.StatusCode)
		}
	}
	good := url.Values{"csrf_token": {csrf}, "new_password": {"long-enough-password-1"}, "new_password_confirm": {"long-enough-password-1"}}
	r, err = client.PostForm(ts.URL+"/auth/complete", good)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected onboarding rate limit 429, got %d", r.StatusCode)
	}
}

func TestOAuthUsernameDerivationAndCollision(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	srv, _ := newTestServer(t, cfg)
	store := srv.store
	phc, err := hashPassword("local-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("alice", phc); err != nil {
		t.Fatal(err)
	}
	u1, created, err := store.FindOrCreateOAuthUser("ALICE@TECNOCAMPUS.CAT", "")
	if err != nil || !created {
		t.Fatalf("create u1: %v created=%v", err, created)
	}
	if u1.Username != "alice-2" || u1.Email != "alice@tecnocampus.cat" || u1.Admin || u1.PasswordHash != "" {
		t.Fatalf("unexpected u1: %#v", u1)
	}
	u2, created, err := store.FindOrCreateOAuthUser("alice@edu.tecnocampus.cat", "")
	if err != nil || !created || u2.Username != "alice-3" {
		t.Fatalf("unexpected u2: %#v created=%v err=%v", u2, created, err)
	}
	again, created, err := store.FindOrCreateOAuthUser("Alice@Tecnocampus.cat", "")
	if err != nil || created || again.Username != u1.Username {
		t.Fatalf("existing email not linked: %#v created=%v err=%v", again, created, err)
	}
	weird, created, err := store.FindOrCreateOAuthUser("Weird.Name+Tag@tecnocampus.cat", "")
	if err != nil || !created {
		t.Fatalf("weird create: %v", err)
	}
	if weird.Username != "weird.name-tag" {
		t.Fatalf("unexpected sanitized username %q", weird.Username)
	}
	if _, err := validateUsername(weird.Username); err != nil {
		t.Fatalf("derived username invalid: %v", err)
	}
	trimmed, created, err := store.FindOrCreateOAuthUser("---@tecnocampus.cat", "")
	if err != nil || !created || trimmed.Username != "user" {
		t.Fatalf("unexpected trimmed username: %#v created=%v err=%v", trimmed, created, err)
	}
	local, ok := store.FindUserByEmail("alice@tecnocampus.cat")
	if !ok || local.Username != u1.Username {
		t.Fatal("email lookup failed")
	}
	old, ok := store.FindUserByEmail("")
	if ok {
		t.Fatalf("empty email matched %#v", old)
	}
}

func TestAdminGeneratePasswordLifecycle(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	srv, ts := newTestServer(t, cfg)
	adminClient := newJarClient(t, false)
	adminCSRF, _ := loginAdmin(t, ts, adminClient)
	oldPassword := "bob-initial-password-1"
	createForm := url.Values{
		"csrf_token": {adminCSRF}, "username": {"bob"},
		"password": {oldPassword}, "password_confirm": {oldPassword},
	}
	resp, err := adminClient.PostForm(ts.URL+"/dashboard/users/create", createForm)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create user status %d", resp.StatusCode)
	}

	bobClient := newJarClient(t, false)
	bobCSRF, _ := loginAs(t, ts, bobClient, "bob", oldPassword)
	forbiddenForm := url.Values{"csrf_token": {bobCSRF}, "username": {"bob"}}
	resp, err = bobClient.PostForm(ts.URL+"/dashboard/users/generate-password", forbiddenForm)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin generate status %d, want 403", resp.StatusCode)
	}
	rec, ok := srv.store.FindUserByEmail("")
	_ = rec
	_ = ok
	users := srv.store.ListUsers()
	var bob UserRecord
	for _, u := range users {
		if u.Username == "bob" {
			bob = u
		}
	}
	if !verifyPassword(oldPassword, bob.PasswordHash) {
		t.Fatal("non-admin request changed password")
	}

	var logBuf bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldLog)
	genForm := url.Values{"csrf_token": {adminCSRF}, "username": {"bob"}}
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/generate-password", genForm)
	if err != nil {
		t.Fatal(err)
	}
	genBody := readRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("generate status=%d body=%s", resp.StatusCode, genBody)
	}
	re := regexp.MustCompile(`id="generated-password"[^>]*value="([^"]+)"`)
	m := re.FindStringSubmatch(genBody)
	if m == nil {
		t.Fatalf("generated password not displayed: %s", genBody)
	}
	generated := m[1]
	if len(generated) < 12 {
		t.Fatalf("generated password too short: %q", generated)
	}
	if !strings.Contains(genBody, `id="copy-generated-password"`) || !strings.Contains(genBody, "Copy password") {
		t.Fatal("generated password copy UI missing")
	}
	for _, u := range srv.store.ListUsers() {
		if u.Username == "bob" {
			bob = u
		}
	}
	if !verifyPassword(generated, bob.PasswordHash) || verifyPassword(oldPassword, bob.PasswordHash) {
		t.Fatal("generated password hash not stored correctly")
	}
	stateRaw, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	stateText := string(stateRaw)
	for _, secret := range []string{generated, oldPassword} {
		if strings.Contains(stateText, secret) {
			t.Fatalf("password leaked into state: %q", secret)
		}
	}
	if strings.Contains(logBuf.String(), generated) || strings.Contains(logBuf.String(), oldPassword) {
		t.Fatal("generated password leaked into logs")
	}
	info, _ := os.Stat(cfg.StateFile)
	if !privateFile(info) {
		t.Fatalf("state mode %o", info.Mode().Perm())
	}
	// Old session is revoked and old password no longer works.
	resp, err = bobClient.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	bobDash := readRespBody(t, resp)
	if strings.Contains(bobDash, "Your device tokens") {
		t.Fatal("old session still active after generated password")
	}
	loginClient := newJarClient(t, false)
	_, loginBody := loginAs(t, ts, loginClient, "bob", generated)
	if !strings.Contains(loginBody, "editor-text") {
		t.Fatal("login with generated password failed")
	}
	// Shown once only: a fresh admin GET does not repeat it.
	resp, err = adminClient.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	adminBody := readRespBody(t, resp)
	if strings.Contains(adminBody, generated) || strings.Contains(adminBody, `id="generated-password"`) {
		t.Fatal("generated password shown again on later admin page")
	}
	if !strings.Contains(adminBody, "Generate password") || !strings.Contains(adminBody, `name="password"`) {
		t.Fatal("admin manual password option or generate button missing")
	}
	// Nonexistent user is rejected.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/generate-password", url.Values{"csrf_token": {adminCSRF}, "username": {"ghost"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("nonexistent generate status %d", resp.StatusCode)
	}
}

func TestStateMigrationReloadAndPendingSession(t *testing.T) {
	cfg := testConfig(t, "http://127.0.0.1:1")
	now := time.Now().UTC().Truncate(time.Second)
	oldState := map[string]any{
		"version": 1,
		"users": []map[string]any{
			{"username": "admin", "passwordHash": cfg.Admins["admin"], "admin": true, "createdAt": now, "updatedAt": now},
			{"username": "olduser", "passwordHash": cfg.Admins["admin"], "createdAt": now, "updatedAt": now},
		},
		"tokens": []any{},
	}
	raw, _ := json.MarshalIndent(oldState, "", "  ")
	if err := os.WriteFile(cfg.StateFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadStore(cfg.StateFile)
	if err != nil {
		t.Fatalf("load old state: %v", err)
	}
	users := store.ListUsers()
	if len(users) != 2 {
		t.Fatalf("old users count %d", len(users))
	}
	for _, u := range users {
		if u.Email != "" {
			t.Fatalf("old user gained email: %#v", u)
		}
	}
	newUser, created, err := store.FindOrCreateOAuthUser("New.User@Tecnocampus.cat", "")
	if err != nil || !created || newUser.Email != "new.user@tecnocampus.cat" || newUser.PasswordHash != "" {
		t.Fatalf("oauth create in loaded state failed: %#v created=%v err=%v", newUser, created, err)
	}
	sm := NewSessionManager(store, time.Hour)
	pending, err := sm.CreatePending("olduser")
	if err != nil {
		t.Fatal(err)
	}
	if pending.PendingPassword != true {
		t.Fatal("pending session flag missing")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !privateFile(info) {
		t.Fatalf("state mode %o", info.Mode().Perm())
	}
	reloaded, err := LoadStore(cfg.StateFile)
	if err != nil {
		t.Fatalf("reload state: %v", err)
	}
	defer reloaded.Close()
	got, ok := reloaded.FindUserByEmail("new.user@tecnocampus.cat")
	if !ok || got.Email != "new.user@tecnocampus.cat" || got.PasswordHash != "" || got.Admin {
		t.Fatalf("reloaded oauth user wrong: %#v ok=%v", got, ok)
	}
	oldUsersCheck := reloaded.ListUsers()
	if len(oldUsersCheck) != 3 {
		t.Fatalf("reloaded users count %d", len(oldUsersCheck))
	}
	sm2 := NewSessionManager(reloaded, time.Hour)
	sess := sm2.Get(pending.ID)
	if sess == nil || !sess.PendingPassword || sess.Username != "olduser" {
		t.Fatalf("pending session not persisted: %#v", sess)
	}
	if _, ok := reloaded.GetUserPHC("olduser"); !ok {
		t.Fatal("old user password hash lost")
	}
}

func TestAuthStatusForPopupSignIn(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	_, ts := newTestServer(t, cfg)
	client := newJarClient(t, false)
	resp, err := client.Get(ts.URL + "/auth/status")
	if err != nil {
		t.Fatal(err)
	}
	if body := readRespBody(t, resp); body != `{"authenticated":false}` {
		t.Fatalf("unexpected unauthenticated status: %q", body)
	}
	adminClient := newJarClient(t, false)
	loginAdmin(t, ts, adminClient)
	resp, err = adminClient.Get(ts.URL + "/auth/status")
	if err != nil {
		t.Fatal(err)
	}
	if body := readRespBody(t, resp); body != `{"authenticated":true}` {
		t.Fatalf("unexpected authenticated status: %q", body)
	}
}

func TestEyeToggleAndPasswordFieldPresence(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	_, ts := newTestServer(t, cfg)
	client := newJarClient(t, false)
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body := readRespBody(t, resp)
	if !strings.Contains(body, `type="password"`) || !strings.Contains(body, "/static/app.js") || !strings.Contains(body, `aria-label="Show password"`) {
		t.Fatal("login password field, eye toggle or app.js missing")
	}
	if strings.Contains(body, "onclick=") || strings.Contains(body, "javascript:") {
		t.Fatal("inline script found on login page")
	}
	resp, err = client.Get(ts.URL + "/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := readRespBody(t, resp)
	for _, needle := range []string{"password-toggle", "Show password", "Hide password", "input.type = show ? 'text' : 'password'", "copy-generated-password", "popup=1", "perfectlingua-oauth", "window.open"} {
		if !strings.Contains(js, needle) {
			t.Fatalf("app.js missing %q", needle)
		}
	}
	adminClient := newJarClient(t, false)
	adminCSRF, _ := loginAdmin(t, ts, adminClient)
	createForm := url.Values{
		"csrf_token": {adminCSRF}, "username": {"bob"},
		"password": {"bob-password-12345"}, "password_confirm": {"bob-password-12345"},
	}
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/create", createForm)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = adminClient.Get(ts.URL + "/danger")
	if err != nil {
		t.Fatal(err)
	}
	dangerBody := readRespBody(t, resp)
	if !strings.Contains(dangerBody, `type="password"`) || !strings.Contains(dangerBody, "/static/app.js") {
		t.Fatal("danger password fields or app.js missing")
	}
	resp, err = adminClient.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	adminBody := readRespBody(t, resp)
	if !strings.Contains(adminBody, `type="password"`) || !strings.Contains(adminBody, "/static/app.js") {
		t.Fatal("admin password fields or app.js missing")
	}
	if !strings.Contains(adminBody, "Generate password") {
		t.Fatal("admin generate password control missing")
	}
}

func TestCustomAllowedEmailDomains(t *testing.T) {
	if got, err := normalizeAllowedEmail("alice@example.org", "example.org"); err != nil || got != "alice@example.org" {
		t.Fatalf("expected custom domain allowed, got %q err=%v", got, err)
	}
	if _, err := normalizeAllowedEmail("alice@tecnocampus.cat", "example.org"); err == nil {
		t.Fatal("expected non-configured domain rejected")
	}
	if allowedEmailDomain("evil-example.org", "example.org") {
		t.Fatal("suffix trap should be rejected")
	}
}
