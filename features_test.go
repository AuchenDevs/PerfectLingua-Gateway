package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func startGoogleWithQuery(t *testing.T, client *http.Client, ts *httptest.Server, query string) (string, *http.Cookie) {
	t.Helper()
	resp, err := client.Get(ts.URL + "/auth/google/start" + query)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("start status %d", resp.StatusCode)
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
	return state, c
}

func TestGooglePopupOnboardingAndLanguage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	m := newMockGoogle(t)
	cfg := googleTestConfig(t, upstream.URL, m)
	cfg.LoginMaxFails = 20
	_, ts := newTestServer(t, cfg)
	client := newJarClient(t, true)

	loginResp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readRespBody(t, loginResp)
	for _, want := range []string{"/i18n.js", "/static/i18n-dom.js", "/privacy", "google-btn"} {
		if !strings.Contains(loginBody, want) {
			t.Fatalf("login page missing %q", want)
		}
	}

	state, _ := startGoogleWithQuery(t, client, ts, "?popup=1")
	if !strings.HasPrefix(state, googlePopupStatePrefix) {
		t.Fatalf("popup state prefix missing: %q", state)
	}
	resp := googleCallback(t, client, ts, state, "mock-code")
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `data-oauth-result="ok"`) || !strings.Contains(body, `data-oauth-target="/auth/complete"`) {
		t.Fatalf("popup result wrong: status=%d body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, `action="/auth/complete"`) {
		t.Fatal("onboarding form rendered inside popup")
	}
	if findRespCookie(resp, "gw_session") == nil {
		t.Fatal("session cookie missing after popup callback")
	}
	langCookie := findRespCookie(resp, langCookie)
	if langCookie == nil || langCookie.Value != "ca" {
		t.Fatalf("TecnoCampus user not switched to Catalan: %#v", langCookie)
	}

	r, err := client.Get(ts.URL + "/auth/complete")
	if err != nil {
		t.Fatal(err)
	}
	completeBody := readRespBody(t, r)
	for _, want := range []string{`lang="ca"`, "Hola, Test User! Benvingut/da a PerfectLingua", "Minimum 8 characters.", `minlength="8"`, "/privacy", "/i18n.js"} {
		if !strings.Contains(completeBody, want) {
			t.Fatalf("complete page missing %q: %s", want, completeBody)
		}
	}

	r, err = client.Get(ts.URL + "/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	i18nJS := readRespBody(t, r)
	if !strings.Contains(i18nJS, `window.PL_LANG="ca"`) || !strings.Contains(i18nJS, "Inicia sessió") {
		t.Fatalf("Catalan i18n dictionary missing: %s", i18nJS[:min(len(i18nJS), 300)])
	}

	// Switching to Spanish keeps the current page and renders the Spanish welcome.
	r, err = client.Get(ts.URL + "/lang/es?next=/auth/complete")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/auth/complete" {
		t.Fatalf("language switch redirect wrong: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	r, err = client.Get(ts.URL + "/auth/complete")
	if err != nil {
		t.Fatal(err)
	}
	esBody := readRespBody(t, r)
	if !strings.Contains(esBody, `lang="es"`) || !strings.Contains(esBody, "¡Hola, Test User! Te damos la bienvenida a PerfectLingua") || !strings.Contains(esBody, "Minimum 8 characters.") {
		t.Fatalf("Spanish onboarding page wrong: %s", esBody)
	}
}

func TestGooglePopupDomainRejection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	m := newMockGoogle(t)
	m.setIdentity("eve@gmail.com")
	cfg := googleTestConfig(t, upstream.URL, m)
	cfg.LoginMaxFails = 20
	srv, ts := newTestServer(t, cfg)
	client := newJarClient(t, true)

	state, _ := startGoogleWithQuery(t, client, ts, "?popup=1")
	resp := googleCallback(t, client, ts, state, "mock-code")
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, `data-oauth-result="error"`) {
		t.Fatalf("popup error result wrong: status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "This Google account is not allowed to register.") {
		t.Fatalf("domain rejection message missing: %s", body)
	}
	if findRespCookie(resp, "gw_session") != nil {
		t.Fatal("session cookie set for rejected domain")
	}
	if len(srv.store.ListUsers()) != 1 {
		t.Fatalf("rejected domain created user: %#v", srv.store.ListUsers())
	}
}

func TestPrivacyPolicyAndBrowserLanguage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	cfg := testConfig(t, upstream.URL)
	_, ts := newTestServer(t, cfg)

	client := newJarClient(t, false)
	r, err := client.Get(ts.URL + "/privacy")
	if err != nil {
		t.Fatal(err)
	}
	enBody := readRespBody(t, r)
	for _, want := range []string{"Privacy policy", "Switzerland", "FADP", "EDÖB", "Google Ireland"} {
		if !strings.Contains(enBody, want) {
			t.Fatalf("privacy page missing %q", want)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/privacy", nil)
	req.Header.Set("Accept-Language", "es-ES,es;q=0.9")
	esResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	esBody := readRespBody(t, esResp)
	for _, want := range []string{"Política de privacidad", "Suiza", "LPD", "RGPD"} {
		if !strings.Contains(esBody, want) {
			t.Fatalf("Spanish privacy page missing %q", want)
		}
	}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/privacy", nil)
	req.Header.Set("Accept-Language", "ca-ES,ca;q=0.9")
	caResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	caBody := readRespBody(t, caResp)
	for _, want := range []string{"Política de privadesa", "Suïssa", "LPD", "RGPD"} {
		if !strings.Contains(caBody, want) {
			t.Fatalf("Catalan privacy page missing %q", want)
		}
	}
}

func TestPasswordMinimumEight(t *testing.T) {
	if err := validateNewPassword("12345678"); err != nil {
		t.Fatalf("8-character password rejected: %v", err)
	}
	if err := validateNewPassword("1234567"); err == nil {
		t.Fatal("7-character password accepted")
	}
}

func TestSetAdminPasswordRevokesAccess(t *testing.T) {
	st, err := LoadStore(t.TempDir() + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	phc, err := hashPassword("old-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("alice", phc); err != nil {
		t.Fatal(err)
	}
	if err := st.LinkGoogle("alice", "alice@example.org", "sub-1"); err != nil {
		t.Fatal(err)
	}
	_, secret, err := st.CreateToken("alice", "Phone", 30)
	if err != nil {
		t.Fatal(err)
	}
	newPHC, _ := hashPassword("new-password-123")
	if created, err := st.SetAdminPassword("alice", newPHC); err != nil || created {
		t.Fatalf("reset failed: created=%v err=%v", created, err)
	}
	if st.IsGoogleLinked("alice") || st.UserEmail("alice") != "" {
		t.Fatal("linked Google survived admin password reset")
	}
	if _, status := st.ValidateAndUse(secret, time.Now()); status != TokenRevoked {
		t.Fatalf("token survived admin password reset: %v", status)
	}
}

func TestReplaceTokenRestoresStateOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	st, err := LoadStore(dir + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec, secret, err := st.CreateToken("admin", "Laptop", 30)
	if err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	good := st.path
	st.path = good + "/not-a-directory/state.json"
	st.mu.Unlock()
	if _, _, err := st.ReplaceToken("admin", rec.ID, 10); err == nil {
		t.Fatal("replace unexpectedly succeeded with unwritable path")
	}
	st.mu.Lock()
	st.path = good
	tokens := append([]TokenRecord(nil), st.state.Tokens...)
	st.mu.Unlock()
	if len(tokens) != 1 || tokens[0].RevokedAt != nil || tokens[0].ReplacedBy != "" {
		t.Fatalf("token state corrupted after failed save: %+v", tokens)
	}
	if _, status := st.ValidateAndUse(secret, time.Now()); status != TokenActive {
		t.Fatalf("old token no longer active: %v", status)
	}
}

func TestRootEditorUsesSelectedLanguageAndLangMenu(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	_, ts := newTestServer(t, testConfig(t, upstream.URL))
	client := newJarClient(t, false)
	loginAdmin(t, ts, client)

	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	editorBody := readRespBody(t, resp)
	for _, want := range []string{`/i18n.js`, `/static/i18n-dom.js`, `/static/editor.js?v=6`, `class="lang-menu"`, `href="/lang/en"`, `href="/lang/ca"`} {
		if !strings.Contains(editorBody, want) {
			t.Fatalf("editor page missing %q", want)
		}
	}
	if !strings.Contains(editorBody, `<html lang="en"`) {
		t.Fatalf("default editor lang wrong: %s", editorBody[:min(len(editorBody), 200)])
	}
	// Switch to Catalan and verify root editor renders the Catalan document language.
	resp, err = client.Get(ts.URL + "/lang/ca?next=/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	caBody := readRespBody(t, resp)
	if !strings.Contains(caBody, `<html lang="ca"`) || !strings.Contains(caBody, `lang-code">CA`) {
		t.Fatalf("root editor ignored language: %s", caBody[:min(len(caBody), 300)])
	}
	resp, err = client.Get(ts.URL + "/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	if js := readRespBody(t, resp); !strings.Contains(js, `window.PL_LANG="ca"`) || !strings.Contains(js, "Corrector") {
		t.Fatalf("root i18n dictionary not Catalan")
	}
}

func TestDebugExcludedAndExtensionChecksCountInStats(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"language\":{\"code\":\"es-ES\"},\"matches\":[{\"message\":\"m\",\"shortMessage\":\"short\",\"offset\":0,\"length\":4,\"rule\":{\"id\":\"TEST_RULE\",\"description\":\"Test\"},\"replacements\":[]}]}"))
	}))
	defer upstream.Close()
	srv, ts := newTestServer(t, testConfig(t, upstream.URL))
	client := newJarClient(t, false)
	csrf, _ := loginAdmin(t, ts, client)
	check := func(body string) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/dashboard/playground/check", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := check("{\"language\":\"es-ES\",\"text\":\"hola mundo\",\"source\":\"debug\"}"); code != 200 {
		t.Fatalf("debug check status=%d", code)
	}
	sum := srv.store.UserStatsSummary("admin", 30, time.Now())
	if sum.TotalChecks != 0 || sum.TotalWords != 0 {
		t.Fatalf("debug check counted in stats: %+v", sum)
	}
	if code := check("{\"language\":\"es-ES\",\"text\":\"hola mundo\",\"source\":\"editor\"}"); code != 200 {
		t.Fatalf("editor check status=%d", code)
	}
	sum = srv.store.UserStatsSummary("admin", 30, time.Now())
	if sum.TotalChecks != 1 || sum.TotalWords != 2 || sum.TotalErrors != 1 {
		t.Fatalf("editor check stats wrong: %+v", sum)
	}

	_, secret, err := srv.store.CreateToken("admin", "Extension", 30)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"language": {"es-ES"}, "text": {"hola mundo"}}
	resp, err := client.PostForm(ts.URL+"/api/"+secret+"/v2/check", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("extension check status=%d", resp.StatusCode)
	}
	sum = srv.store.UserStatsSummary("admin", 30, time.Now())
	if sum.TotalChecks != 2 {
		t.Fatalf("extension check not counted: %+v", sum)
	}
}

func TestPrivacyHeaderAndNoFooter(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	_, ts := newTestServer(t, testConfig(t, upstream.URL))
	resp, err := http.Get(ts.URL + "/privacy")
	if err != nil {
		t.Fatal(err)
	}
	body := readRespBody(t, resp)
	if !strings.Contains(body, "class=\"back-link\"") || !strings.Contains(body, "class=\"lang-menu\"") || strings.Contains(body, "class=\"privacy-foot\"") {
		t.Fatalf("privacy header/footer wrong")
	}
	if strings.Index(body, "back-link") > strings.Index(body, "lang-menu") {
		t.Fatal("back arrow should be left of language menu")
	}
	resp, err = http.Get(ts.URL + "/static/style.css?v=11")
	if err != nil {
		t.Fatal(err)
	}
	css := readRespBody(t, resp)
	if !strings.Contains(css, ".privacy-head .lang-menu { margin-left: auto; }") {
		t.Fatal("privacy language menu is not right-aligned")
	}
}

func TestDebugCompareOfficialLanguageTool(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"language\":{\"code\":\"es-ES\"},\"matches\":[{\"message\":\"primary\",\"shortMessage\":\"p\",\"offset\":0,\"length\":4,\"rule\":{\"id\":\"PRIMARY_RULE\"},\"replacements\":[]}]}"))
	}))
	defer primary.Close()
	var gotLanguage, gotText, gotPath string
	compare := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = r.ParseForm()
		gotLanguage = r.PostForm.Get("language")
		gotText = r.PostForm.Get("text")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"language\":{\"code\":\"es\"},\"matches\":[{\"message\":\"official\",\"shortMessage\":\"o\",\"offset\":0,\"length\":5,\"rule\":{\"id\":\"OFFICIAL_RULE\"},\"replacements\":[]}]}"))
	}))
	defer compare.Close()
	cfg := testConfig(t, primary.URL)
	compareURL, _ := url.Parse(compare.URL)
	cfg.CompareUpstream = compareURL
	srv, ts := newTestServer(t, cfg)
	client := newJarClient(t, false)
	csrf, _ := loginAdmin(t, ts, client)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/dashboard/playground/check", strings.NewReader("{\"language\":\"es-ES\",\"text\":\"hola mundo\",\"source\":\"debug\",\"compare\":true}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "PRIMARY_RULE") || !strings.Contains(body, "OFFICIAL_RULE") || !strings.Contains(body, "\"compare\":{") {
		t.Fatalf("compare response wrong: %d %s", resp.StatusCode, body)
	}
	if gotPath != "/v2/check" || gotLanguage != "es-ES" || gotText != "hola mundo" {
		t.Fatalf("compare request wrong: path=%q language=%q text=%q", gotPath, gotLanguage, gotText)
	}
	if sum := srv.store.UserStatsSummary("admin", 30, time.Now()); sum.TotalChecks != 0 {
		t.Fatalf("debug compare counted in stats: %+v", sum)
	}
	resp, err = client.Get(ts.URL + "/debug")
	if err != nil {
		t.Fatal(err)
	}
	page := readRespBody(t, resp)
	if !strings.Contains(page, "id=\"pg-compare\"") || !strings.Contains(page, "Compare with official LanguageTool 6.8") {
		t.Fatal("debug compare checkbox missing")
	}
}
