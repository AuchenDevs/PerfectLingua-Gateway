package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const testPassword = "correct horse battery staple"

func postLogin(t *testing.T, ts *httptest.Server, user, pass string) int {
	t.Helper()
	csrf := strings.Repeat("a", 43)
	form := url.Values{"username": {user}, "password": {pass}, "csrf_token": {csrf}}
	req, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "gw_login_csrf", Value: csrf})
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Error(err)
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func checkUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"language":{"code":"es-ES"},"matches":[{"message":"m","shortMessage":"short","offset":0,"length":1,"rule":{"id":"R"},"replacements":[]}]}`)
	}))
	t.Cleanup(up.Close)
	return up
}

func postForm(t *testing.T, c *http.Client, u string, form url.Values) (int, string) {
	t.Helper()
	resp, err := c.PostForm(u, form)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, readRespBody(t, resp)
}

func TestBootstrapNeverPromotesGoogleAccounts(t *testing.T) {
	cfg := testConfig(t, "http://127.0.0.1:1")
	st, err := LoadStore(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BootstrapUsers(cfg.Admins); err != nil {
		t.Fatal(err)
	}
	if u, _, err := st.FindOrCreateOAuthUser("joan@example.org", "1"); err != nil || u.Username != "joan" {
		t.Fatalf("user=%+v err=%v", u, err)
	}
	if u, _, err := st.FindOrCreateOAuthUser("admin@example.org", "2"); err != nil || u.Username != "admin-2" {
		t.Fatalf("taken name: user=%+v err=%v", u, err)
	}
	cfg.Admins["joan"] = cfg.Admins["admin"]
	cfg.Admins["later"] = cfg.Admins["admin"]
	if err := st.BootstrapUsers(cfg.Admins); err != nil {
		t.Fatal(err)
	}
	// Unlinking does not turn a Google registration into a local account.
	if _, err := st.UpdateUser("joan", "joan", cfg.Admins["admin"]); err != nil {
		t.Fatal(err)
	}
	if err := st.LinkGoogle("joan", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.BootstrapUsers(cfg.Admins); err != nil {
		t.Fatal(err)
	}
	if st.IsAdmin("joan") {
		t.Fatal("Google account promoted because its name matches GATEWAY_ADMINS")
	}
	if u, _, err := st.FindOrCreateOAuthUser("later@example.org", "3"); err != nil || u.Username != "later-2" {
		t.Fatalf("reserved admin name handed out: %+v %v", u, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLoginLimitHoldsForParallelRequests(t *testing.T) {
	_, ts := newTestServer(t, testConfig(t, "http://127.0.0.1:1"))
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[int]int{}
	for range 24 {
		wg.Go(func() {
			code := postLogin(t, ts, "admin", "wrong")
			mu.Lock()
			got[code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if got[http.StatusUnauthorized] != 5 || got[http.StatusTooManyRequests] != 19 {
		t.Fatalf("statuses = %v, want 5x401 and 19x429", got)
	}
	if code := postLogin(t, ts, "someone-else", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("another user on the same address is locked out: %d", code)
	}
}

func TestLoginSuccessDoesNotResetAddressLimit(t *testing.T) {
	l := NewLoginLimiter(1, time.Minute)
	now := time.Now()
	for i := range ipLimitFactor {
		user := "u:ip|" + string(rune('a'+i))
		if ok, _ := l.Allow([]string{user, "ip:x"}, now); !ok {
			t.Fatalf("attempt %d refused", i)
		}
		if i == 4 {
			l.Success([]string{user, "ip:x"})
		}
	}
	if ok, _ := l.Allow([]string{"u:ip|y", "ip:x"}, now); !ok {
		t.Fatal("the refunded attempt is missing")
	}
	if ok, retry := l.Allow([]string{"u:ip|z", "ip:x"}, now); ok || retry < 1 {
		t.Fatalf("address limit was reset: ok=%t retry=%d", ok, retry)
	}
	busy := NewLoginLimiter(1, time.Minute)
	for i := range 3 * ipLimitFactor {
		if ok, _ := busy.Allow([]string{"ip:y"}, now.Add(time.Duration(i)*7*time.Second)); !ok {
			t.Fatal("old failures never age out on a busy address")
		}
	}
	if ok, _ := l.Allow([]string{"u:ip|z", "ip:x"}, now.Add(2*time.Minute)); !ok {
		t.Fatal("limit does not expire")
	}
}

func TestClientIPSources(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("CF-Connecting-IP", "198.51.100.7")
	r.Header.Add("X-Forwarded-For", "6.6.6.6, 203.0.113.9")
	for _, tc := range []struct {
		name, remote string
		cfg          Config
		want         string
	}{
		{"nothing trusted", "127.0.0.1:1", Config{}, "127.0.0.1"},
		{"last forwarded hop", "127.0.0.1:1", Config{TrustForwardedFor: true}, "203.0.113.9"},
		{"container proxy", "172.18.0.2:1", Config{TrustCFHeaders: true, AllowNonLoopback: true}, "198.51.100.7"},
		{"private peer without opt-in", "172.18.0.2:1", Config{TrustCFHeaders: true}, "172.18.0.2"},
		{"public peer", "8.8.8.8:1", Config{TrustCFHeaders: true, AllowNonLoopback: true}, "8.8.8.8"},
	} {
		r.RemoteAddr = tc.remote
		if got := (&Server{cfg: tc.cfg}).clientIP(r); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := redactPath("//api/SECRET/v2/check"); strings.Contains(got, "SECRET") {
		t.Errorf("doubled slash leaks token: %s", got)
	}
}

func TestExtensionChecksCountOnceInStats(t *testing.T) {
	srv, ts := newTestServer(t, testConfig(t, checkUpstream(t).URL))
	_, secret, err := srv.store.CreateToken("admin", "d", 1)
	if err != nil {
		t.Fatal(err)
	}
	send := func(form url.Values) {
		if code, body := postForm(t, http.DefaultClient, ts.URL+"/api/"+secret+"/v2/check", form); code != 200 {
			t.Fatalf("check: %d %s", code, body)
		}
	}
	send(url.Values{"text": {"uno dos tres"}})
	send(url.Values{"text": {"uno dos tres"}})
	send(url.Values{"text": {"uno dos tres cuatro"}})
	send(url.Values{"data": {`{"annotation":[{"text":"otra "},{"markup":"<b>"},{"text":"cosa"}]}`}})
	sum := srv.store.UserStatsSummary("admin", 30, time.Now())
	if sum.TotalChecks != 4 || sum.TotalWords != 6 || sum.TotalErrors != 2 {
		t.Fatalf("stats = %+v, want 4 checks, 6 words, 2 errors", sum)
	}
}

func TestCheckEndpointErrorsAndLimits(t *testing.T) {
	cfg := testConfig(t, checkUpstream(t).URL)
	cfg.MaxPlaygroundTextBytes = 200_000
	_, ts := newTestServer(t, cfg)
	client := newJarClient(t, false)
	post := func(c *http.Client, csrf, text string) (int, string) {
		raw, _ := json.Marshal(map[string]string{"language": "es-ES", "text": text})
		req, _ := http.NewRequest("POST", ts.URL+"/dashboard/playground/check", bytes.NewReader(raw))
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, readRespBody(t, resp)
	}
	if code, body := post(client, "x", "hola"); code != 401 || !strings.Contains(body, `"session expired"`) {
		t.Fatalf("no session: %d %s", code, body)
	}
	csrf, _ := loginAdmin(t, ts, client)
	if code, body := post(client, csrf, strings.Repeat("a\n", 90_000)); code != 200 || !strings.Contains(body, `"short_message":"short"`) {
		t.Fatalf("text under the configured limit: %d %.200s", code, body)
	}
	if code, _ := post(client, csrf, strings.Repeat("a", 200_001)); code != 413 {
		t.Fatalf("text over the limit: %d", code)
	}
}

func TestAdminRolesTokensAndSecretsShownOnce(t *testing.T) {
	srv, ts := newTestServer(t, testConfig(t, checkUpstream(t).URL))
	client := newJarClient(t, false)
	csrf, _ := loginAdmin(t, ts, client)
	admin := func(path string, form url.Values) (int, string) {
		form.Set("csrf_token", csrf)
		return postForm(t, client, ts.URL+path, form)
	}
	admin("/dashboard/users/create", url.Values{"username": {"bob"}, "password": {"bob-password-123"}, "password_confirm": {"bob-password-123"}})

	admin("/dashboard/users/role", url.Values{"username": {"bob"}, "admin": {"1"}})
	if !srv.store.IsAdmin("bob") {
		t.Fatal("promotion failed")
	}
	admin("/dashboard/users/role", url.Values{"username": {"bob"}, "admin": {"0"}})
	if srv.store.IsAdmin("bob") {
		t.Fatal("demotion failed")
	}
	if code, body := admin("/dashboard/users/role", url.Values{"username": {"admin"}, "admin": {"0"}}); code != 400 || !strings.Contains(body, "your own role") {
		t.Fatalf("self demotion: %d", code)
	}
	if err := srv.store.SetAdmin("admin", false); err == nil {
		t.Fatal("last administrator demoted")
	}

	rec, secret, _ := srv.store.CreateToken("bob", "Phone", 30)
	admin("/dashboard/admin/tokens/revoke", url.Values{"id": {rec.ID}})
	if _, st := srv.store.ValidateAndUse(secret, time.Now()); st != TokenRevoked {
		t.Fatalf("admin revoke: %v", st)
	}

	_, secret, _ = srv.store.CreateToken("bob", "Laptop", 30)
	_, body := admin("/dashboard/users/generate-password", url.Values{"username": {"bob"}})
	if !strings.Contains(body, `id="generated-password"`) {
		t.Fatal("generated password not shown")
	}
	if _, st := srv.store.ValidateAndUse(secret, time.Now()); st != TokenRevoked {
		t.Fatalf("token survives a password reset: %v", st)
	}
	resp, err := client.Get(ts.URL + "/dashboard/admin")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readRespBody(t, resp), `id="generated-password"`) {
		t.Fatal("generated password shown twice")
	}
	if code, body := admin("/dashboard/users/create", url.Values{"username": {"bob"}, "password": {"bob-password-123"}, "password_confirm": {"bob-password-123"}}); code != 400 || !strings.Contains(body, "Could not create user") || !strings.Contains(body, "Add user") {
		t.Fatalf("admin errors must stay on the admin page: %d", code)
	}
}

func TestReplaceTokenAndOwnPasswordChange(t *testing.T) {
	srv, ts := newTestServer(t, testConfig(t, "http://127.0.0.1:1"))
	client := newJarClient(t, false)
	csrf, _ := loginAdmin(t, ts, client)
	rec, old, _ := srv.store.CreateToken("admin", "Laptop", 30)
	if _, body := postForm(t, client, ts.URL+"/dashboard/tokens/replace", url.Values{"csrf_token": {csrf}, "id": {rec.ID}, "expiry_days": {"10"}}); !strings.Contains(body, `id="new-token-url"`) {
		t.Fatal("replacement URL not shown")
	}
	if _, st := srv.store.ValidateAndUse(old, time.Now()); st != TokenRevoked {
		t.Fatalf("replaced token: %v", st)
	}
	_, kept, _ := srv.store.CreateToken("admin", "Kept", 30)
	change := func(from, to, revoke string) (int, string) {
		return postForm(t, client, ts.URL+"/danger/password", url.Values{"csrf_token": {csrf}, "current_password": {from}, "new_password": {to}, "new_password_confirm": {to}, "revoke_tokens": {revoke}})
	}
	change(testPassword, "another-password-1", "")
	if _, st := srv.store.ValidateAndUse(kept, time.Now()); st != TokenActive {
		t.Fatalf("token revoked without asking: %v", st)
	}
	change("another-password-1", "another-password-2", "1")
	if _, st := srv.store.ValidateAndUse(kept, time.Now()); st != TokenRevoked {
		t.Fatalf("token not revoked on request: %v", st)
	}
	for range 5 {
		change("wrong", "another-password-3", "")
	}
	if code, _ := change("another-password-2", "another-password-3", ""); code != 429 {
		t.Fatalf("guessing the current password is not limited: %d", code)
	}
}

func TestTokenCapAndCleanup(t *testing.T) {
	st, err := LoadStore(t.TempDir() + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := time.Now().Add(-2 * deadTokenRetention)
	st.state.Tokens = []TokenRecord{{ID: "old", Owner: "a", ExpiresAt: old}}
	for range maxActiveTokens {
		if _, _, err := st.CreateToken("a", "x", 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := st.CreateToken("a", "x", 1); err == nil {
		t.Fatal("token cap not enforced")
	}
	if n := len(st.ListTokens("a")); n != maxActiveTokens {
		t.Fatalf("expired token kept: %d tokens", n)
	}
}

func TestGoogleIdentityBindingAndLinking(t *testing.T) {
	m := newMockGoogle(t)
	srv, ts := newTestServer(t, googleTestConfig(t, "http://127.0.0.1:1", m))
	claims := func(email, sub, hd string) map[string]any {
		return map[string]any{"iss": "https://accounts.google.com", "aud": "test-client-id", "exp": time.Now().Add(time.Hour).Unix(), "email": email, "email_verified": true, "sub": sub, "hd": hd}
	}
	client := newJarClient(t, false)
	csrf, _ := loginAdmin(t, ts, client)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	link := func() string {
		resp, err := client.Get(ts.URL + "/auth/google/start?link=1")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		resp = googleCallback(t, client, ts, loc.Query().Get("state"), "code")
		resp.Body.Close()
		if resp.Header.Get("Location") != "/danger" {
			t.Fatalf("link: location=%q", resp.Header.Get("Location"))
		}
		return srv.store.UserEmail("admin")
	}
	if email := link(); email != "" {
		t.Fatalf("linked %q without confirming the password", email)
	}
	if code, _ := postForm(t, client, ts.URL+"/auth/google/link", url.Values{"csrf_token": {csrf}, "current_password": {"wrong"}}); code != 400 || link() != "" {
		t.Fatalf("linked with a wrong password: %d", code)
	}
	if code, _ := postForm(t, client, ts.URL+"/auth/google/link", url.Values{"csrf_token": {csrf}, "current_password": {testPassword}}); code != 303 {
		t.Fatalf("confirm password: %d", code)
	}
	if email := link(); email != "alice@edu.tecnocampus.cat" {
		t.Fatalf("linked email = %q", email)
	}
	if n := len(srv.store.ListUsers()); n != 1 {
		t.Fatalf("linking created a user: %d", n)
	}

	// Same address, different Google account.
	m.setClaims(claims("alice@edu.tecnocampus.cat", "someone-else", ""))
	other := newJarClient(t, true)
	state, _ := startGoogle(t, other, ts)
	resp := googleCallback(t, other, ts, state, "code")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || findRespCookie(resp, "gw_session") != nil {
		t.Fatalf("reassigned address signed in: %d", resp.StatusCode)
	}

	// Replacing the password drops a linked account, not the one used to register.
	if err := srv.endAccess("admin"); err != nil || srv.store.UserEmail("admin") != "" {
		t.Fatalf("linked Google account survives a reset: %v", err)
	}
	reg, _, err := srv.store.FindOrCreateOAuthUser("bea@tecnocampus.cat", "9")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.endAccess(reg.Username); err != nil || srv.store.UserEmail(reg.Username) == "" {
		t.Fatalf("registration account detached: %v", err)
	}

	for hd, ok := range map[string]bool{"": false, "evil.example": false, "tecnocampus.cat": true} {
		_, err := validateGoogleIDToken(makeTestJWT(claims("a@tecnocampus.cat", "1", hd)), "test-client-id", time.Now(), true, "tecnocampus.cat")
		if (err == nil) != ok {
			t.Errorf("hd=%q err=%v", hd, err)
		}
	}
	if err := normalizeGoogleConfig(&Config{GoogleEnabled: true, GoogleClientID: "a", GoogleClientSecret: "b"}); err == nil {
		t.Error("Google sign-in enabled without allowed domains")
	}
}

func TestFailedSaveIsRetried(t *testing.T) {
	st, err := LoadStore(t.TempDir() + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	good := st.path
	st.mu.Lock()
	st.path = good + "/not-a-directory/state.json"
	st.dirty = true
	st.mu.Unlock()
	time.Sleep(2500 * time.Millisecond)
	st.mu.Lock()
	dirty := st.dirty
	st.path = good
	st.mu.Unlock()
	if !dirty {
		t.Fatal("pending changes dropped after a failed save")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSetAdminPasswordCreatesAndResets(t *testing.T) {
	cfg := testConfig(t, "http://127.0.0.1:1")
	st, _ := LoadStore(cfg.StateFile)
	defer st.Close()
	phc := cfg.Admins["admin"]
	for _, want := range []bool{true, false} {
		if created, err := st.SetAdminPassword("root", phc); err != nil || created != want {
			t.Fatalf("created=%t err=%v, want %t", created, err, want)
		}
	}
	if !st.IsAdmin("root") || len(st.ListUsers()) != 1 {
		t.Fatal("administrator not stored")
	}
}

func TestConfigFromEnvironment(t *testing.T) {
	t.Setenv("GATEWAY_ADMINS", "admin:"+testConfig(t, "http://127.0.0.1:1").Admins["admin"])
	cfg := loadConfig()
	if cfg.TrustCFHeaders || cfg.TrustForwardedFor || cfg.AllowNonLoopback || !cfg.CookieSecure || len(cfg.GoogleAllowedDomains) != 0 {
		t.Fatalf("unsafe defaults: %+v", cfg)
	}
	t.Setenv("GATEWAY_ALLOW_NON_LOOPBACK", "true")
	t.Setenv("GATEWAY_LISTEN_ADDR", "0.0.0.0:8090")
	t.Setenv("GATEWAY_UPSTREAM", "http://engine:8081")
	t.Setenv("GATEWAY_UPSTREAM_TIMEOUT", "2m")
	cfg = loadConfig()
	if cfg.ListenAddr != "0.0.0.0:8090" || cfg.Upstream.Host != "engine:8081" {
		t.Fatalf("container config: %+v", cfg)
	}
	if writeTimeout(20*time.Second, cfg.UpstreamTimeout) <= cfg.UpstreamTimeout {
		t.Fatal("write timeout cuts off slow upstream replies")
	}
}

func TestOlderGoogleAccountsAreRecognised(t *testing.T) {
	cfg := testConfig(t, "http://127.0.0.1:1")
	raw := `{"version":1,"users":[{"username":"admin","passwordHash":"` + cfg.Admins["admin"] + `","admin":true},{"username":"joan","passwordHash":"` + cfg.Admins["admin"] + `","email":"joan@example.org"}]}`
	if err := os.WriteFile(cfg.StateFile, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadStore(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg.Admins["joan"] = cfg.Admins["admin"]
	if err := st.BootstrapUsers(cfg.Admins); err != nil {
		t.Fatal(err)
	}
	if st.IsAdmin("joan") {
		t.Fatal("Google account from an older state file promoted")
	}
	if u, created, err := st.FindOrCreateOAuthUser("joan@example.org", "1"); err != nil || created || u.GoogleSub != "1" {
		t.Fatalf("older account not bound on sign-in: %+v %t %v", u, created, err)
	}
}

func TestHardeningHeadersAndIPRateLimit(t *testing.T) {
	cfg := testConfig(t, "http://127.0.0.1:1")
	cfg.IPRatePerMin = 1
	cfg.IPBurst = 1
	_, ts := newTestServer(t, cfg)
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(ts.URL + "/privacy")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first request status = %d", resp.StatusCode)
	}
	for _, h := range []string{"X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options", "Permissions-Policy"} {
		if resp.Header.Get(h) == "" {
			t.Fatalf("missing security header %s", h)
		}
	}
	resp2, err := client.Get(ts.URL + "/privacy")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second request status = %d, want 429", resp2.StatusCode)
	}
	if resp2.Header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After on 429")
	}
}

func TestLimiterMapsStayBounded(t *testing.T) {
	now := time.Now()
	tl := NewTokenLimiter(60, 1)
	for i := 0; i < 5000; i++ {
		tl.Allow("k"+strconv.Itoa(i), now)
	}
	if len(tl.buckets) > 4096 {
		t.Fatalf("token limiter buckets grew to %d", len(tl.buckets))
	}
	ll := NewLoginLimiter(5, time.Hour)
	for i := 0; i < 5000; i++ {
		ll.Allow([]string{"ip:" + strconv.Itoa(i)}, now)
	}
	if len(ll.entries) > 4096 {
		t.Fatalf("login limiter entries grew to %d", len(ll.entries))
	}
	if ok, _ := ll.Allow([]string{"ip:new", "u:new|user"}, now); !ok {
		t.Fatal("new identity rejected when bounded login limiter is full")
	}
	if len(ll.entries) > 4096 {
		t.Fatalf("login limiter entries exceeded bound after insert: %d", len(ll.entries))
	}
}

func TestHardeningAPIRateLimitReturnsJSON(t *testing.T) {
	cfg := testConfig(t, "http://127.0.0.1:1")
	cfg.IPRatePerMin = 1
	cfg.IPBurst = 1
	_, ts := newTestServer(t, cfg)
	req, _ := http.NewRequest("GET", ts.URL+"/api/fake/v2/check", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("first API request status = %d", resp.StatusCode)
	}
	req2, _ := http.NewRequest("GET", ts.URL+"/api/fake/v2/check", nil)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second API request status = %d, want 429", resp2.StatusCode)
	}
	if resp2.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("API 429 missing CORS header")
	}
	if !strings.Contains(string(data), "rate_limit_exceeded") {
		t.Fatalf("API 429 body = %q", data)
	}
}

func TestLoginLimiterNeverEvictsLockedEntry(t *testing.T) {
	ll := NewLoginLimiter(1, time.Hour)
	now := time.Now()
	if ok, _ := ll.Allow([]string{"u:locked"}, now.Add(-2*time.Minute)); !ok {
		t.Fatal("first attempt for locked key rejected")
	}
	for i := 0; i < 5000; i++ {
		ll.Allow([]string{"ip:fill" + strconv.Itoa(i)}, now)
	}
	if ok, _ := ll.Allow([]string{"u:locked"}, now); ok {
		t.Fatal("locked key was evicted and became admissible")
	}
	if len(ll.entries) > 4096 {
		t.Fatalf("login limiter entries exceeded bound: %d", len(ll.entries))
	}
}
