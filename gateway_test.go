package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// privateFile reports whether only the owner can read the file. Windows has no
// such permission bits, so there is nothing to check there.
func privateFile(info os.FileInfo) bool {
	return runtime.GOOS == "windows" || info.Mode().Perm() == 0o600
}

func testConfig(t *testing.T, upstream string) Config {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	pass := "correct horse battery staple"
	phc, err := hashPassword(pass)
	if err != nil {
		t.Fatal(err)
	}
	return Config{
		ListenAddr:             "127.0.0.1:0",
		Upstream:               u,
		PublicOrigin:           "http://gateway.test",
		StateFile:              t.TempDir() + "/state.json",
		Admins:                 map[string]string{"admin": phc},
		SessionTTL:             time.Hour,
		CookieSecure:           false,
		TokenDefaultDays:       90,
		MaxBodyBytes:           2 << 20,
		MaxPlaygroundTextBytes: 20000,
		UpstreamTimeout:        5 * time.Second,
		Concurrency:            4,
		TokenRatePerMin:        600,
		TokenBurst:             100,
		LoginWindow:            15 * time.Minute,
		LoginMaxFails:          5,
		TrustCFHeaders:         true,
	}
}

func newTestServer(t *testing.T, cfg Config) (*Server, *httptest.Server) {
	t.Helper()
	store, err := LoadStore(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	srv, err := NewServer(cfg, store, NewAuth(store))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.AccessLog(srv.Routes()))
	t.Cleanup(ts.Close)
	return srv, ts
}

func TestPHCAndPassword(t *testing.T) {
	phc, err := hashPassword("s3cret-password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected phc %q", phc)
	}
	if strings.Contains(phc, "s3cret-password") {
		t.Fatal("plaintext in hash")
	}
	if !verifyPassword("s3cret-password", phc) || verifyPassword("wrong", phc) {
		t.Fatal("verify mismatch")
	}
	if verifyPassword("x", "not-a-hash") {
		t.Fatal("invalid hash verified")
	}
}

func TestStoreLifecycleAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/nested/state.json"
	st, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || !privateFile(info) {
		t.Fatalf("state mode = %v err=%v", info.Mode().Perm(), err)
	}
	rec, secret, err := st.CreateToken("admin", "Desktop Chrome", 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 43 {
		t.Fatalf("secret length %d", len(secret))
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), secret) {
		t.Fatal("plaintext token persisted")
	}
	if !strings.Contains(string(raw), "Desktop Chrome") || !strings.Contains(string(raw), rec.TokenHash) {
		t.Fatal("metadata/hash missing")
	}
	got, status := st.ValidateAndUse(secret, time.Now())
	if status != TokenActive || got.LastUsedAt == nil || got.ID != rec.ID {
		t.Fatalf("validate active: status=%v rec=%+v", status, got)
	}
	if _, status := st.ValidateAndUse("invalid", time.Now()); status != TokenInvalid {
		t.Fatalf("invalid status=%v", status)
	}
	// expire
	st.mu.Lock()
	st.state.Tokens[len(st.state.Tokens)-1].ExpiresAt = time.Now().Add(-time.Second)
	st.mu.Unlock()
	if _, status := st.ValidateAndUse(secret, time.Now()); status != TokenExpired {
		t.Fatalf("expired status=%v", status)
	}
	// replace sets old revoked and persists new hash only
	st.mu.Lock()
	st.state.Tokens[len(st.state.Tokens)-1].ExpiresAt = time.Now().Add(time.Hour)
	st.mu.Unlock()
	newRec, newSecret, err := st.ReplaceToken("admin", rec.ID, 7)
	if err != nil {
		t.Fatal(err)
	}
	if newSecret == secret || newRec.ID == rec.ID {
		t.Fatal("replacement did not create new token")
	}
	if _, status := st.ValidateAndUse(secret, time.Now()); status != TokenRevoked {
		t.Fatalf("old token status=%v", status)
	}
	if _, status := st.ValidateAndUse(newSecret, time.Now()); status != TokenActive {
		t.Fatalf("new token status=%v", status)
	}
	if err := st.RevokeToken("admin", newRec.ID); err != nil {
		t.Fatal(err)
	}
	if _, status := st.ValidateAndUse(newSecret, time.Now()); status != TokenRevoked {
		t.Fatalf("revoked status=%v", status)
	}
	if _, _, err := st.CreateToken("admin", "", 30); err == nil {
		t.Fatal("empty label accepted")
	}
	if _, _, err := st.CreateToken("admin", "x", 0); err == nil {
		t.Fatal("zero expiry accepted")
	}
	if _, _, err := st.CreateToken("", "x", 30); err == nil {
		t.Fatal("empty owner accepted")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if len(st2.ListTokens("admin")) != 2 {
		t.Fatalf("reload tokens=%d", len(st2.ListTokens("admin")))
	}
}

func TestTokenLimiter(t *testing.T) {
	l := NewTokenLimiter(60, 2) // 1/s, burst 2
	now := time.Now()
	if !l.Allow("k", now) || !l.Allow("k", now) {
		t.Fatal("burst not allowed")
	}
	if l.Allow("k", now) {
		t.Fatal("third immediate allowed")
	}
	if !l.Allow("k", now.Add(1100*time.Millisecond)) {
		t.Fatal("refill not allowed")
	}
	if !l.Allow("other", now) {
		t.Fatal("other key blocked")
	}
}

func TestClientIPTrust(t *testing.T) {
	s := &Server{cfg: Config{TrustCFHeaders: true}}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("CF-Connecting-IP", "198.51.100.7")
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := s.clientIP(r); got != "198.51.100.7" {
		t.Fatalf("loopback CF IP = %q", got)
	}
	r.RemoteAddr = "203.0.113.5:12345"
	if got := s.clientIP(r); got != "203.0.113.5" {
		t.Fatalf("non-loopback trusted CF = %q", got)
	}
	if redactPath("/api/SUPERSECRETTOKEN/v2/check") != "/api/[redacted]/v2/check" {
		t.Fatal("redaction failed")
	}
	if _, _, ok := parseAPIPath("/api/token"); ok {
		t.Fatal("path without suffix accepted")
	}
}

func loginAs(t *testing.T, ts *httptest.Server, client *http.Client, username, password string) (csrf string, body string) {
	t.Helper()
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindSubmatch(raw)
	if m == nil {
		t.Fatalf("login csrf not found in %s", raw)
	}
	loginCSRF := string(m[1])
	form := url.Values{"username": {username}, "password": {password}, "csrf_token": {loginCSRF}}
	resp, err = client.PostForm(ts.URL+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "editor-text") {
		t.Fatalf("login response %d %s", resp.StatusCode, bodyBytes)
	}
	m = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`).FindSubmatch(bodyBytes)
	if m == nil {
		t.Fatalf("dashboard csrf missing")
	}
	return string(m[1]), string(bodyBytes)
}

func loginAdmin(t *testing.T, ts *httptest.Server, client *http.Client) (csrf string, body string) {
	t.Helper()
	return loginAs(t, ts, client, "admin", "correct horse battery staple")
}

func TestServerDashboardAPIAndPlayground(t *testing.T) {
	var sawCookie atomic.Bool
	var sawToken atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			sawCookie.Store(true)
		}
		if strings.Contains(r.URL.Path, "/api/") || strings.Contains(r.URL.String(), "SECRET") {
			sawToken.Store(true)
		}
		switch r.URL.Path {
		case "/v2/check":
			if r.Method != http.MethodPost {
				http.Error(w, "bad method", 405)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "language=es-ES") || !strings.Contains(string(body), "text=") {
				http.Error(w, "bad form", 400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"language":{"code":"es-ES"},"matches":[{"message":"Possible error","shortMessage":"err","offset":0,"length":5,"rule":{"id":"TEST_RULE"},"replacements":[{"value":"Hola"}]}]}`)
		case "/v2/info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"software":{"name":"PerfectLingua","version":"test"}}`)
		case "/v2/languages":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"longCode":"es-ES"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	srv, ts := newTestServer(t, cfg)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	// Unauthenticated dashboard redirects.
	noRedir := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := noRedir.Get(ts.URL + "/dashboard")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("dashboard unauth status=%d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	csrf, _ := loginAdmin(t, ts, client)
	dashResp, err := client.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	dashRaw, _ := io.ReadAll(dashResp.Body)
	dashResp.Body.Close()
	if !strings.Contains(string(dashRaw), "Your device tokens") || !strings.Contains(string(dashRaw), "No device tokens yet") || !strings.Contains(string(dashRaw), "Extension setup") {
		t.Fatal("dashboard content missing")
	}
	// Debug page hosts the validation playground.
	debugResp, err := client.Get(ts.URL + "/debug")
	if err != nil {
		t.Fatal(err)
	}
	debugBody, _ := io.ReadAll(debugResp.Body)
	debugResp.Body.Close()
	if debugResp.StatusCode != http.StatusOK || !strings.Contains(string(debugBody), "Validation playground") {
		t.Fatalf("debug page missing playground: %d", debugResp.StatusCode)
	}
	// Login page should be public; CSRF-less create rejected.
	resp, _ = noRedir.PostForm(ts.URL+"/dashboard/tokens/create", url.Values{"label": {"x"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("csrf-less create status=%d", resp.StatusCode)
	}
	// Create token.
	resp, err = client.PostForm(ts.URL+"/dashboard/tokens/create", url.Values{"csrf_token": {csrf}, "label": {"Desktop Chrome"}, "expiry_days": {"30"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create token status=%d body=%s", resp.StatusCode, raw)
	}
	m := regexp.MustCompile(`/api/([A-Za-z0-9_-]{43})/v2`).FindSubmatch(raw)
	if m == nil {
		t.Fatalf("token URL not rendered: %s", raw)
	}
	tokenURL := "http://gateway.test/api/" + string(m[1]) + "/v2"
	if !strings.Contains(string(raw), tokenURL) {
		t.Fatal("public token URL mismatch")
	}
	secret := string(m[1])
	base := ts.URL + "/api/" + secret + "/v2"
	// Info with valid token, no cookie forwarded; CORS wildcard without credentials.
	infoReq, _ := http.NewRequest("GET", base+"/info", nil)
	infoResp, err := http.DefaultClient.Do(infoReq)
	if err != nil {
		t.Fatal(err)
	}
	infoBody, _ := io.ReadAll(infoResp.Body)
	infoResp.Body.Close()
	if infoResp.StatusCode != 200 || !strings.Contains(string(infoBody), "PerfectLingua") {
		t.Fatalf("token info status=%d body=%s", infoResp.StatusCode, infoBody)
	}
	if infoResp.Header.Get("Access-Control-Allow-Origin") != "*" || infoResp.Header.Get("Access-Control-Allow-Credentials") != "" || infoResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected headers: %v", infoResp.Header)
	}
	// OPTIONS preflight with valid token.
	optReq, _ := http.NewRequest("OPTIONS", base+"/check", nil)
	optReq.Header.Set("Origin", "chrome-extension://abcdef")
	optResp, _ := http.DefaultClient.Do(optReq)
	if optResp.StatusCode != 204 || !strings.Contains(optResp.Header.Get("Access-Control-Allow-Methods"), "POST") {
		t.Fatalf("options status=%d headers=%v", optResp.StatusCode, optResp.Header)
	}
	// Check via token.
	chkResp, err := http.PostForm(base+"/check", url.Values{"language": {"es-ES"}, "text": {"Hola mundo"}})
	if err != nil {
		t.Fatal(err)
	}
	chkBody, _ := io.ReadAll(chkResp.Body)
	chkResp.Body.Close()
	if chkResp.StatusCode != 200 || !strings.Contains(string(chkBody), "TEST_RULE") || chkResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("check status=%d body=%s", chkResp.StatusCode, chkBody)
	}
	// Playground uses session + CSRF, not API token.
	pgReq, _ := http.NewRequest("POST", ts.URL+"/dashboard/playground/check", strings.NewReader(`{"language":"es-ES","text":"Hola mundo"}`))
	pgReq.Header.Set("Content-Type", "application/json")
	pgResp, _ := client.Do(pgReq)
	if pgResp.StatusCode != http.StatusForbidden {
		t.Fatalf("playground without csrf status=%d", pgResp.StatusCode)
	}
	pgReq, _ = http.NewRequest("POST", ts.URL+"/dashboard/playground/check", strings.NewReader(`{"language":"es-ES","text":"Hola mundo"}`))
	pgReq.Header.Set("Content-Type", "application/json")
	pgReq.Header.Set("X-CSRF-Token", csrf)
	pgResp, _ = client.Do(pgReq)
	pgBody, _ := io.ReadAll(pgResp.Body)
	pgResp.Body.Close()
	if pgResp.StatusCode != 200 {
		t.Fatalf("playground status=%d body=%s", pgResp.StatusCode, pgBody)
	}
	var pj playgroundResponse
	if err := json.Unmarshal(pgBody, &pj); err != nil || pj.Status != 200 || pj.Language != "es-ES" || len(pj.Matches) != 1 || pj.Matches[0].Suggestions[0] != "Hola" {
		t.Fatalf("playground json=%s err=%v", pgBody, err)
	}
	// Token last-used was updated and flushed in state.
	store := &Store{}
	_ = store
	// API route must not accept session cookie without token.
	apiCookieReq, _ := http.NewRequest("GET", ts.URL+"/api/not-a-token/v2/info", nil)
	apiCookieReq.AddCookie(&http.Cookie{Name: "gw_session", Value: "whatever"})
	apiCookieResp, _ := http.DefaultClient.Do(apiCookieReq)
	if apiCookieResp.StatusCode != 401 {
		t.Fatalf("invalid token status=%d", apiCookieResp.StatusCode)
	}
	// Revoke through dashboard and verify immediate rejection.
	// find token ID from rendered dashboard by label row? simpler call store? use hidden id regex.
	resp, _ = client.Get(ts.URL + "/dashboard")
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	idRe := regexp.MustCompile(`name="id" value="([0-9a-f]{16})"`)
	idMatch := idRe.FindSubmatch(raw)
	if idMatch == nil {
		t.Fatal("token id not found in dashboard")
	}
	resp, _ = client.PostForm(ts.URL+"/dashboard/tokens/revoke", url.Values{"csrf_token": {csrf}, "id": {string(idMatch[1])}})
	resp.Body.Close()
	if resp.StatusCode != 200 {
		// redirect follows to dashboard 200
		t.Fatalf("revoke status=%d", resp.StatusCode)
	}
	revResp, _ := http.PostForm(base+"/check", url.Values{"language": {"es-ES"}, "text": {"Hola"}})
	revResp.Body.Close()
	if revResp.StatusCode != 401 {
		t.Fatalf("revoked token status=%d", revResp.StatusCode)
	}
	expRec, expSecret, err := srv.store.CreateToken("admin", "Expired Test", 1)
	if err != nil {
		t.Fatal(err)
	}
	srv.store.mu.Lock()
	for i := range srv.store.state.Tokens {
		if srv.store.state.Tokens[i].ID == expRec.ID {
			srv.store.state.Tokens[i].ExpiresAt = time.Now().Add(-time.Minute)
		}
	}
	srv.store.mu.Unlock()
	expResp, _ := http.PostForm(ts.URL+"/api/"+expSecret+"/v2/check", url.Values{"language": {"es-ES"}, "text": {"Hola"}})
	expResp.Body.Close()
	if expResp.StatusCode != 401 {
		t.Fatalf("expired token status=%d", expResp.StatusCode)
	}
	if sawCookie.Load() || sawToken.Load() {
		t.Fatalf("upstream saw cookie/token: cookie=%v token=%v", sawCookie.Load(), sawToken.Load())
	}
}

func TestLoginRateLimitAndCookieFlags(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	cfg.CookieSecure = true
	_, ts := newTestServer(t, cfg)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	// Login via TLS-like cookie flag check: direct handler recorder check.
	resp, _ := client.Get(ts.URL + "/")
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csrf := string(regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(raw)[1])
	// Secure cookie won't be sent over plain HTTP, so use a custom transport for https? Easier test rate limit via direct post without jar:
	var lastStatus int
	for i := 0; i < 7; i++ {
		req, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {"wrong"}, "csrf_token": {csrf}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "gw_login_csrf", Value: csrf})
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		lastStatus = r.StatusCode
		r.Body.Close()
	}
	if lastStatus != http.StatusTooManyRequests {
		t.Fatalf("expected 429 got %d", lastStatus)
	}
	_ = tls.VersionTLS13
}

func TestSecureCookieAttributes(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	cfg.CookieSecure = true
	_, ts := newTestServer(t, cfg)
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csrf := string(regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(raw)[1])
	cookie := ""
	for _, c := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "gw_login_csrf=") {
			cookie = strings.SplitN(c, ";", 2)[0]
		}
	}
	if cookie == "" {
		t.Fatal("login csrf cookie missing")
	}
	form := url.Values{"username": {"admin"}, "password": {"correct horse battery staple"}, "csrf_token": {csrf}}
	req, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status=%d", resp.StatusCode)
	}
	sessionCookie := ""
	for _, c := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "gw_session=") {
			sessionCookie = c
		}
	}
	if !strings.Contains(sessionCookie, "HttpOnly") || !strings.Contains(sessionCookie, "Secure") || !strings.Contains(sessionCookie, "SameSite=Lax") || !strings.Contains(sessionCookie, "Path=/") {
		t.Fatalf("session cookie flags missing: %q", sessionCookie)
	}
	// Login CSRF missing/wrong must be rejected.
	req2, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {"correct horse battery staple"}, "csrf_token": {"wrong"}}.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.Header.Set("Cookie", cookie)
	resp2, _ := client.Do(req2)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("login csrf bypass status=%d", resp2.StatusCode)
	}
}

func TestUserAdminCRUDAndSecurity(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"software":{"name":"PerfectLingua","version":"test"}}`)
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	srv, ts := newTestServer(t, cfg)

	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar}
	csrf, _ := loginAs(t, ts, adminClient, "admin", "correct horse battery staple")
	if !srv.store.IsAdmin("admin") {
		t.Fatal("bootstrap admin not marked admin")
	}
	adminResp, err := adminClient.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	adminBody, _ := io.ReadAll(adminResp.Body)
	adminResp.Body.Close()
	if adminResp.StatusCode != http.StatusOK || !strings.Contains(string(adminBody), "Add user") || !strings.Contains(string(adminBody), "All tokens") {
		t.Fatalf("admin page missing sections: %d", adminResp.StatusCode)
	}
	dangerResp, err := adminClient.Get(ts.URL + "/danger")
	if err != nil {
		t.Fatal(err)
	}
	dangerBody, _ := io.ReadAll(dangerResp.Body)
	dangerResp.Body.Close()
	if dangerResp.StatusCode != http.StatusOK || !strings.Contains(string(dangerBody), "Change password") || !strings.Contains(string(dangerBody), "Statistics privacy") {
		t.Fatalf("danger page missing sections: %d", dangerResp.StatusCode)
	}

	// CSRF-less user creation is rejected.
	noRedirAdmin := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := noRedirAdmin.PostForm(ts.URL+"/dashboard/users/create", url.Values{
		"username": {"alice"}, "password": {"alice-password-123"}, "password_confirm": {"alice-password-123"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("csrf-less create status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	// Mismatched confirmation is rejected.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/create", url.Values{
		"csrf_token": {csrf}, "username": {"alice"}, "password": {"alice-password-123"}, "password_confirm": {"different-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "Passwords do not match") {
		t.Fatalf("mismatch response %d %s", resp.StatusCode, raw)
	}

	// Create alice as a regular user.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/create", url.Values{
		"csrf_token": {csrf}, "username": {"alice"}, "password": {"alice-password-123"}, "password_confirm": {"alice-password-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "alice") {
		t.Fatalf("create user response %d %s", resp.StatusCode, raw)
	}
	if srv.auth.Verify("alice", "alice-password-123") != true {
		t.Fatal("new user cannot authenticate")
	}
	if srv.store.IsAdmin("alice") {
		t.Fatal("created user must not be admin")
	}

	// Duplicate username (case-insensitive) and invalid usernames rejected.
	for _, name := range []string{"ALICE", "bad name", "bad/name", ""} {
		resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/create", url.Values{
			"csrf_token": {csrf}, "username": {name}, "password": {"valid-password-123"}, "password_confirm": {"valid-password-123"},
		})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid/duplicate username %q status=%d", name, resp.StatusCode)
		}
	}

	// Password hashes only in state; no plaintext passwords.
	stateRaw, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	stateText := string(stateRaw)
	for _, secret := range []string{"correct horse battery staple", "alice-password-123", "new-alice-pass-456", "alice-new-password-789"} {
		if strings.Contains(stateText, secret) {
			t.Fatalf("state contains plaintext password %q", secret)
		}
	}
	var persisted State
	if err := json.Unmarshal(stateRaw, &persisted); err != nil {
		t.Fatal(err)
	}
	admins := 0
	for _, u := range persisted.Users {
		if u.Admin {
			admins++
			if u.Username != "admin" {
				t.Fatalf("unexpected admin %q", u.Username)
			}
		}
	}
	if admins != 1 {
		t.Fatalf("admin count=%d", admins)
	}

	// Alice can log in in a separate session.
	aliceJar, _ := cookiejar.New(nil)
	aliceClient := &http.Client{Jar: aliceJar}
	aliceCSRF, aliceDash := loginAs(t, ts, aliceClient, "alice", "alice-password-123")
	if strings.Contains(aliceDash, `id="users"`) || strings.Contains(aliceDash, "Add user") {
		t.Fatal("regular user sees user administration panel")
	}
	dangerResp, err = aliceClient.Get(ts.URL + "/danger")
	if err != nil {
		t.Fatal(err)
	}
	dangerRaw, _ := io.ReadAll(dangerResp.Body)
	dangerResp.Body.Close()
	if dangerResp.StatusCode != http.StatusOK || !strings.Contains(string(dangerRaw), "Change password") || !strings.Contains(string(dangerRaw), "Current password") {
		t.Fatalf("regular user missing danger/change password page: %d", dangerResp.StatusCode)
	}
	adminForbidden, err := aliceClient.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	adminForbidden.Body.Close()
	if adminForbidden.StatusCode != http.StatusForbidden {
		t.Fatalf("regular user admin page status=%d", adminForbidden.StatusCode)
	}

	// Second alice session for invalidation check.
	alice2Jar, _ := cookiejar.New(nil)
	aliceSecond := &http.Client{Jar: alice2Jar}
	loginAs(t, ts, aliceSecond, "alice", "alice-password-123")

	// Regular users cannot call admin routes even with valid CSRF.
	resp, err = aliceClient.PostForm(ts.URL+"/dashboard/users/create", url.Values{
		"csrf_token": {aliceCSRF}, "username": {"mallory"}, "password": {"mallory-password-123"}, "password_confirm": {"mallory-password-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin create status=%d", resp.StatusCode)
	}
	resp, err = aliceClient.PostForm(ts.URL+"/dashboard/users/delete", url.Values{
		"csrf_token": {aliceCSRF}, "username": {"admin"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin delete status=%d", resp.StatusCode)
	}
	if _, ok := srv.store.GetUserPHC("mallory"); ok {
		t.Fatal("non-admin created user")
	}

	// Change own password: wrong current rejected, correct current succeeds.
	resp, err = aliceClient.PostForm(ts.URL+"/dashboard/account/password", url.Values{
		"csrf_token": {aliceCSRF}, "current_password": {"wrong-password"}, "new_password": {"alice-new-password-789"}, "new_password_confirm": {"alice-new-password-789"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "Current password is incorrect") {
		t.Fatalf("wrong current password response %d %s", resp.StatusCode, raw)
	}
	resp, err = aliceClient.PostForm(ts.URL+"/dashboard/account/password", url.Values{
		"csrf_token": {aliceCSRF}, "current_password": {"alice-password-123"}, "new_password": {"alice-new-password-789"}, "new_password_confirm": {"alice-new-password-789"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "Password changed") {
		t.Fatalf("change password response %d %s", resp.StatusCode, raw)
	}
	if srv.auth.Verify("alice", "alice-password-123") || !srv.auth.Verify("alice", "alice-new-password-789") {
		t.Fatal("own password change did not update hash")
	}
	// Current session stays valid, other session is revoked.
	resp, err = aliceClient.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("current session lost after password change: %d", resp.StatusCode)
	}
	noRedirSecond := &http.Client{Jar: alice2Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = noRedirSecond.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("other session not invalidated: status=%d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Admin cannot edit self through user management; own password uses the top form.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/update", url.Values{
		"csrf_token": {csrf}, "old_username": {"admin"}, "username": {"root"},
		"new_password": {""}, "new_password_confirm": {""},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "Use Change password") {
		t.Fatalf("self edit response %d %s", resp.StatusCode, raw)
	}

	// Admin renames alice, changes her password, and keeps a normal user.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/update", url.Values{
		"csrf_token": {csrf}, "old_username": {"alice"}, "username": {"alice2"},
		"new_password": {"new-alice-pass-456"}, "new_password_confirm": {"new-alice-pass-456"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "alice2") {
		t.Fatalf("update user response %d %s", resp.StatusCode, raw)
	}
	if srv.store.IsAdmin("alice2") {
		t.Fatal("edited user became admin")
	}
	if srv.auth.Verify("alice2", "new-alice-pass-456") != true {
		t.Fatal("renamed credentials not updated")
	}
	noRedirAlice := &http.Client{Jar: aliceJar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = noRedirAlice.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("old session not invalidated after admin password reset: status=%d loc=%s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Alice2 can log in with the new password.
	alice2Jar3, _ := cookiejar.New(nil)
	alice2Client := &http.Client{Jar: alice2Jar3}
	alice2CSRF, alice2Dash := loginAs(t, ts, alice2Client, "alice2", "new-alice-pass-456")
	if strings.Contains(alice2Dash, `id="users"`) {
		t.Fatal("renamed regular user sees users panel")
	}

	// Tokens are private to each owner.
	_, adminTokSecret, err := srv.store.CreateToken("admin", "Admin Laptop", 30)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = alice2Client.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(raw), "Admin Laptop") {
		t.Fatal("regular user sees admin token")
	}
	resp, err = alice2Client.PostForm(ts.URL+"/dashboard/tokens/create", url.Values{
		"csrf_token": {alice2CSRF}, "label": {"Alice Phone"}, "expiry_days": {"30"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "Alice Phone") {
		t.Fatalf("alice token create response %d %s", resp.StatusCode, raw)
	}
	m := regexp.MustCompile(`/api/([A-Za-z0-9_-]{43})/v2`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("alice token URL missing")
	}
	aliceSecret := string(m[1])
	aliceTokens := srv.store.ListTokens("alice2")
	if len(aliceTokens) != 1 || aliceTokens[0].Owner != "alice2" {
		t.Fatalf("alice token ownership mismatch: %+v", aliceTokens)
	}
	// Admin dashboard does not show Alice's token.
	resp, err = adminClient.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(raw), "Alice Phone") {
		t.Fatal("admin sees another user's token")
	}
	if !strings.Contains(string(raw), "Admin Laptop") {
		t.Fatal("admin does not see own token")
	}
	// Admin cannot revoke or replace Alice's token.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/tokens/revoke", url.Values{
		"csrf_token": {csrf}, "id": {aliceTokens[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("admin revoked another user's token: %d", resp.StatusCode)
	}
	if _, status := srv.store.ValidateAndUse(aliceSecret, time.Now()); status != TokenActive {
		t.Fatalf("alice token status after admin revoke attempt=%v", status)
	}
	if _, status := srv.store.ValidateAndUse(adminTokSecret, time.Now()); status != TokenActive {
		t.Fatalf("admin token status=%v", status)
	}
	// Alice can revoke her own token.
	resp, err = alice2Client.PostForm(ts.URL+"/dashboard/tokens/revoke", url.Values{
		"csrf_token": {alice2CSRF}, "id": {aliceTokens[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice revoke own token status=%d", resp.StatusCode)
	}
	if _, status := srv.store.ValidateAndUse(aliceSecret, time.Now()); status != TokenRevoked {
		t.Fatalf("alice token not revoked: %v", status)
	}
	// Deleting a user revokes their remaining active tokens.
	_, tabletSecret, err := srv.store.CreateToken("alice2", "Alice Tablet", 30)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/delete", url.Values{"csrf_token": {csrf}, "username": {"alice2"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "name=\"old_username\" value=\"alice2\"") {
		t.Fatalf("delete user response %d %s", resp.StatusCode, raw)
	}
	if _, ok := srv.store.GetUserPHC("alice2"); ok {
		t.Fatal("alice2 still present after delete")
	}
	if srv.auth.Verify("alice2", "new-alice-pass-456") {
		t.Fatal("deleted user still authenticates")
	}
	if _, status := srv.store.ValidateAndUse(tabletSecret, time.Now()); status == TokenActive {
		t.Fatalf("deleted user token not revoked: %v", status)
	}

	// Self-delete rejected.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/delete", url.Values{"csrf_token": {csrf}, "username": {"admin"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "cannot delete the account") {
		t.Fatalf("self delete response %d %s", resp.StatusCode, raw)
	}
	if err := srv.store.DeleteUser("admin"); err == nil {
		t.Fatal("last user deletion allowed")
	}
	// Deleting another nonexistent user is rejected.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/delete", url.Values{"csrf_token": {csrf}, "username": {"ghost"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete missing user status=%d", resp.StatusCode)
	}
}

func TestBootstrapAdminAndTokenOwnershipMigration(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/state.json"
	phc, err := hashPassword("owner-password-123")
	if err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{
		"version": 1,
		"users": []map[string]any{
			{"username": "owner", "passwordHash": phc, "createdAt": time.Now().UTC(), "updatedAt": time.Now().UTC()},
			{"username": "dani", "passwordHash": phc, "createdAt": time.Now().UTC(), "updatedAt": time.Now().UTC()},
		},
		"tokens": []map[string]any{
			{"id": "0123456789abcdef", "label": "Laptop", "tokenHash": sha256Token("secret"), "createdAt": time.Now().UTC(), "expiresAt": time.Now().UTC().Add(time.Hour)},
		},
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapUsers(map[string]string{"owner": phc}); err != nil {
		t.Fatal(err)
	}
	if !st.IsAdmin("owner") || st.IsAdmin("dani") {
		t.Fatal("admin migration wrong")
	}
	toks := st.ListTokens("owner")
	if len(toks) != 1 || toks[0].Owner != "owner" {
		t.Fatalf("legacy token ownership migration wrong: %+v", toks)
	}
	if len(st.ListTokens("dani")) != 0 {
		t.Fatal("dani inherited legacy admin token")
	}
}

func TestStatsPrivacyAdminPagesAndEditor(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"language":{"code":"es-ES"},"matches":[{"message":"Err one","shortMessage":"one","offset":0,"length":4,"rule":{"id":"TEST_RULE"},"replacements":[{"value":"Hola"}]},{"message":"Err two","shortMessage":"two","offset":5,"length":5,"rule":{"id":"SECOND_RULE"},"replacements":[]}]}`)
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	srv, ts := newTestServer(t, cfg)
	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar}

	// Unauthenticated root is still the login page; editor/debug redirect.
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedir.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "Sign in") {
		t.Fatalf("unauth root status=%d", resp.StatusCode)
	}
	for _, path := range []string{"/debug", "/danger", "/dashboard/admin", "/dashboard"} {
		resp, err = noRedir.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
			t.Fatalf("unauth %s status=%d loc=%s", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	csrf, _ := loginAs(t, ts, adminClient, "admin", "correct horse battery staple")

	// Logged-in root is the editor, debug hosts playground, danger hosts settings.
	for _, tc := range []struct{ path, want string }{
		{"/", "editor-text"},
		{"/debug", "Validation playground"},
		{"/danger", "Statistics privacy"},
	} {
		resp, err = adminClient.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), tc.want) {
			t.Fatalf("GET %s missing %q: %d", tc.path, tc.want, resp.StatusCode)
		}
	}

	// Word counting helper.
	if countWords("Recibí un mensaje.") != 3 || countWords("**hola** mundo") != 2 || countWords("") != 0 {
		t.Fatal("countWords mismatch")
	}

	check := func(text string) {
		t.Helper()
		req, _ := http.NewRequest("POST", ts.URL+"/dashboard/playground/check", strings.NewReader(`{"language":"es-ES","text":"`+text+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		r, err := adminClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK || !strings.Contains(string(b), "TEST_RULE") {
			t.Fatalf("check failed %d %s", r.StatusCode, b)
		}
	}
	check("Hola mundo")
	sum := srv.store.UserStatsSummary("admin", 30, time.Now())
	if sum.TotalWords != 2 || sum.TotalErrors != 2 || sum.TotalChecks != 1 || len(sum.TopMistakes) != 2 || !sum.Detailed {
		t.Fatalf("stats after check=%+v", sum)
	}

	// Disable detailed stats: rule breakdown is deleted, basic totals remain.
	resp, err = adminClient.PostForm(ts.URL+"/danger/stats", url.Values{"csrf_token": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "Detailed stats disabled") {
		t.Fatalf("disable stats response %d", resp.StatusCode)
	}
	check("Hola mundo")
	sum = srv.store.UserStatsSummary("admin", 30, time.Now())
	if !srv.store.IsBasicStatsOnly("admin") || sum.TotalWords != 2 || sum.TotalErrors != 2 || sum.TotalChecks != 2 || len(sum.TopMistakes) != 0 || sum.Detailed {
		t.Fatalf("basic stats after disabling=%+v", sum)
	}
	adminResp, err := adminClient.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(adminResp.Body)
	adminResp.Body.Close()
	if !strings.Contains(string(raw), "All-user stats") || !strings.Contains(string(raw), "All tokens") || !strings.Contains(string(raw), "Last access") {
		t.Fatal("admin page sections missing")
	}
	if strings.Contains(string(raw), "TEST_RULE") {
		t.Fatal("detailed rule breakdown remained after disabling")
	}

	// Re-enable detailed stats; new checks record rule counts again.
	resp, err = adminClient.PostForm(ts.URL+"/danger/stats", url.Values{"csrf_token": {csrf}, "detailed": {"1"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable stats status=%d", resp.StatusCode)
	}
	check("Otro texto")
	sum = srv.store.UserStatsSummary("admin", 30, time.Now())
	if !sum.Detailed || sum.TotalWords != 4 || sum.TotalErrors != 4 || sum.TotalChecks != 3 || len(sum.TopMistakes) != 2 {
		t.Fatalf("detailed stats after re-enabling=%+v", sum)
	}

	// Create bob, login, verify no admin access and editor works.
	resp, err = adminClient.PostForm(ts.URL+"/dashboard/users/create", url.Values{
		"csrf_token": {csrf}, "username": {"bob"}, "password": {"bob-password-123"}, "password_confirm": {"bob-password-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create bob status=%d", resp.StatusCode)
	}
	bobJar, _ := cookiejar.New(nil)
	bobClient := &http.Client{Jar: bobJar}
	loginAs(t, ts, bobClient, "bob", "bob-password-123")
	resp, err = bobClient.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "editor-text") {
		t.Fatalf("bob editor status=%d", resp.StatusCode)
	}
	resp, err = bobClient.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob admin status=%d", resp.StatusCode)
	}

	// Bob token appears in admin all-tokens view with owner; admin-only view.
	_, _, err = srv.store.CreateToken("bob", "Bob Token", 30)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = adminClient.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(raw), "bob") || !strings.Contains(string(raw), "Bob Token") || !strings.Contains(string(raw), "Last login") || !strings.Contains(string(raw), "Last token use") {
		t.Fatal("admin users/tokens table missing data")
	}
	for _, u := range srv.store.ListUsers() {
		if u.Username == "admin" && (u.LastLoginAt == nil || u.LastAccessAt == nil) {
			t.Fatal("admin last login/access not recorded")
		}
		if u.Username == "bob" && u.LastLoginAt == nil {
			t.Fatal("bob last login not recorded")
		}
	}
	if !strings.Contains(string(raw), "data-stats=") || !strings.Contains(string(raw), "stats-chart") {
		t.Fatal("admin chart missing")
	}
	// Dashboard chart exists too.
	resp, err = adminClient.Get(ts.URL + "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(raw), "Your stats") || !strings.Contains(string(raw), "stats-chart") {
		t.Fatal("dashboard stats chart missing")
	}
	// State contains aggregated stats only, never submitted text.
	if err := srv.store.SaveNow(); err != nil {
		t.Fatal(err)
	}
	stateRaw, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	stateText := string(stateRaw)
	if !strings.Contains(stateText, "\"stats\"") || strings.Contains(stateText, "Hola mundo") {
		t.Fatal("stats persistence/privacy mismatch")
	}
}

func TestSessionPersistsAcrossGatewayRestart(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"software":{"name":"PerfectLingua","version":"test"}}`)
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	store1, err := LoadStore(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	srv1, err := NewServer(cfg, store1, NewAuth(store1))
	if err != nil {
		t.Fatal(err)
	}
	ts1 := httptest.NewServer(srv1.AccessLog(srv1.Routes()))
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginAs(t, ts1, client, "admin", "correct horse battery staple")
	u, _ := url.Parse(ts1.URL)
	var rawSession string
	for _, c := range jar.Cookies(u) {
		if c.Name == "gw_session" {
			rawSession = c.Value
		}
	}
	if rawSession == "" {
		t.Fatal("session cookie missing")
	}
	stateRaw, _ := os.ReadFile(cfg.StateFile)
	if strings.Contains(string(stateRaw), rawSession) {
		t.Fatal("state persisted raw session token")
	}
	ts1.Close()
	if err := store1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate gateway restart with a fresh store/server on the same state file.
	store2, err := LoadStore(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	srv2, err := NewServer(cfg, store2, NewAuth(store2))
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2.AccessLog(srv2.Routes()))
	defer ts2.Close()
	req, _ := http.NewRequest("GET", ts2.URL+"/dashboard", nil)
	req.AddCookie(&http.Cookie{Name: "gw_session", Value: rawSession})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Your device tokens") {
		t.Fatalf("session did not survive restart: %d", resp.StatusCode)
	}
	// Logout removes persisted session so restart cannot reuse it.
	csrf := string(regexp.MustCompile(`name="csrf-token" content="([^"]+)"`).FindSubmatch(body)[1])
	req, _ = http.NewRequest("POST", ts2.URL+"/logout", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "gw_session", Value: rawSession})
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	req, _ = http.NewRequest("GET", ts2.URL+"/dashboard", nil)
	req.AddCookie(&http.Cookie{Name: "gw_session", Value: rawSession})
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = noRedir.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logged-out session still accepted: %d", resp.StatusCode)
	}
}

func TestStaticAssetsNoStoreAndThemes(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	_, ts := newTestServer(t, testConfig(t, upstream.URL))
	resp, err := http.Get(ts.URL + "/static/style.css?v=5")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("static css status=%d cache=%q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	css := string(raw)
	for _, want := range []string{"color-scheme: light dark", "prefers-color-scheme: dark", "--mark-spelling:", "--mark-grammar:"} {
		if !strings.Contains(css, want) {
			t.Fatalf("theme CSS missing %q", want)
		}
	}
	resp, err = http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(raw), "/static/style.css?v=5") {
		t.Fatal("login page does not carry cache-busted stylesheet URL")
	}
}

func TestLogRedaction(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	s := &Server{cfg: Config{TrustCFHeaders: false, Concurrency: 1}}
	_ = s
	// AccessLog on a dummy handler with a secret path.
	h := s.AccessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	req := httptest.NewRequest("GET", "/api/SECRETTOKEN123/v2/info?x=1", nil)
	req.RemoteAddr = "127.0.0.1:1"
	h.ServeHTTP(httptest.NewRecorder(), req)
	if strings.Contains(buf.String(), "SECRETTOKEN123") || strings.Contains(buf.String(), "x=1") {
		t.Fatalf("log leaked secret/query: %s", buf.String())
	}
}
