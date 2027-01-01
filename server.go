package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Server struct {
	cfg          Config
	store        *Store
	auth         *Auth
	sessions     *SessionManager
	loginLimiter *LoginLimiter
	rateLimiter  *TokenLimiter
	client       *http.Client
	sem          chan struct{}
	loginTmpl    *template.Template
	dashTmpl     *template.Template
	editorTmpl   *template.Template
	debugTmpl    *template.Template
	dangerTmpl   *template.Template
	adminTmpl    *template.Template
	completeTmpl *template.Template
	popupTmpl    *template.Template
	privacyTmpl  *template.Template
	staticFS     http.Handler
}

func NewServer(cfg Config, store *Store, auth *Auth) (*Server, error) {
	if err := normalizeGoogleConfig(&cfg); err != nil {
		return nil, err
	}
	if err := store.BootstrapUsers(cfg.Admins); err != nil {
		return nil, err
	}
	loginTmpl, dashTmpl, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	editorTmpl, err := loadPageTemplate("editor.html")
	if err != nil {
		return nil, err
	}
	debugTmpl, err := loadPageTemplate("debug.html")
	if err != nil {
		return nil, err
	}
	dangerTmpl, err := loadPageTemplate("danger.html")
	if err != nil {
		return nil, err
	}
	adminTmpl, err := loadPageTemplate("admin.html")
	if err != nil {
		return nil, err
	}
	completeTmpl, err := loadPageTemplate("complete.html")
	if err != nil {
		return nil, err
	}
	popupTmpl, err := template.ParseFS(webFS, "templates/oauth_popup.html")
	if err != nil {
		return nil, err
	}
	privacyTmpl, err := template.ParseFS(webFS, "templates/privacy.html")
	if err != nil {
		return nil, err
	}
	sub, err := fs.Sub(webFS, "static")
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{
		Timeout:   cfg.UpstreamTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Server{
		cfg:          cfg,
		store:        store,
		auth:         auth,
		sessions:     NewSessionManager(store, cfg.SessionTTL),
		loginLimiter: NewLoginLimiter(cfg.LoginMaxFails, cfg.LoginWindow),
		rateLimiter:  NewTokenLimiter(cfg.TokenRatePerMin, cfg.TokenBurst),
		client:       client,
		sem:          make(chan struct{}, cfg.Concurrency),
		loginTmpl:    loginTmpl,
		dashTmpl:     dashTmpl,
		editorTmpl:   editorTmpl,
		debugTmpl:    debugTmpl,
		dangerTmpl:   dangerTmpl,
		adminTmpl:    adminTmpl,
		completeTmpl: completeTmpl,
		popupTmpl:    popupTmpl,
		privacyTmpl:  privacyTmpl,
		staticFS:     http.FileServer(http.FS(sub)),
	}, nil
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/auth/google/start", s.handleGoogleStart)
	mux.HandleFunc("/auth/google/callback", s.handleGoogleCallback)
	mux.HandleFunc("/auth/status", s.handleAuthStatus)
	mux.HandleFunc("/lang/", s.handleLanguage)
	mux.HandleFunc("/i18n.js", s.handleI18NJS)
	mux.HandleFunc("/privacy", s.handlePrivacy)
	mux.HandleFunc("/auth/complete", s.handleCompletePassword)
	mux.HandleFunc("/dashboard", s.handleDashboard)
	mux.HandleFunc("/dashboard/tokens/create", s.handleCreateToken)
	mux.HandleFunc("/dashboard/tokens/revoke", s.handleRevokeToken)
	mux.HandleFunc("/dashboard/tokens/replace", s.handleReplaceToken)
	mux.HandleFunc("/debug", s.handleDebug)
	mux.HandleFunc("/danger", s.handleDanger)
	mux.HandleFunc("/danger/password", s.handleChangePassword)
	mux.HandleFunc("/danger/stats", s.handleStatsToggle)
	mux.HandleFunc("/dashboard/admin", s.handleAdmin)
	mux.HandleFunc("/dashboard/account/password", s.handleChangePassword)
	mux.HandleFunc("/dashboard/users/create", s.handleCreateUser)
	mux.HandleFunc("/dashboard/users/update", s.handleUpdateUser)
	mux.HandleFunc("/dashboard/users/delete", s.handleDeleteUser)
	mux.HandleFunc("/dashboard/users/generate-password", s.handleGeneratePassword)
	mux.HandleFunc("/dashboard/playground/check", s.handlePlaygroundCheck)
	staticHandler := http.StripPrefix("/static/", s.staticFS)
	mux.Handle("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		staticHandler.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/api/", s.handleAPI)
	return mux
}

func (s *Server) AccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = 200
		}
		log.Printf("http method=%s path=%s status=%d elapsed_ms=%.1f client_ip=%s bytes=%d",
			r.Method, redactPath(r.URL.Path), status, float64(time.Since(start).Microseconds())/1000.0, s.clientIP(r), rec.bytes)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += n
	return n, err
}

func redactPath(p string) string {
	if !strings.HasPrefix(p, "/api/") {
		return p
	}
	rest := strings.TrimPrefix(p, "/api/")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return "/api/[redacted]" + rest[i:]
	}
	return "/api/[redacted]"
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if s.cfg.TrustCFHeaders && ip != nil && ip.IsLoopback() {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if parsed := net.ParseIP(cf); parsed != nil {
				return parsed.String()
			}
		}
	}
	return host
}

func setPageSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func (s *Server) setSessionCookie(w http.ResponseWriter, sid string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "gw_session",
		Value:    sid,
		Path:     "/",
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "gw_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) currentSession(r *http.Request) *Session {
	c, err := r.Cookie("gw_session")
	if err != nil {
		return nil
	}
	sess := s.sessions.Get(c.Value)
	if sess != nil {
		sess.Lang = requestLang(r)
	}
	return sess
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := s.currentSession(r)
	auth := sess != nil && !sess.PendingPassword
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `{"authenticated":%t}`, auth)
}

type loginPageData struct {
	CSRF          string
	Error         string
	Username      string
	GoogleEnabled bool
	Lang          string
}

func (s *Server) ensureLoginCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("gw_login_csrf"); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	token, err := randomToken(32)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "gw_login_csrf",
		Value:    token,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	return token
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, errMsg, username string) {
	setPageSecurityHeaders(w)
	csrf := s.ensureLoginCSRF(w, r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = s.loginTmpl.ExecuteTemplate(w, "login.html", loginPageData{CSRF: csrf, Error: errMsg, Username: username, GoogleEnabled: s.cfg.GoogleEnabled, Lang: requestLang(r)})
}

type PageData struct {
	Username string
	IsAdmin  bool
	CSRF     string
	Page     string
	Flash    string
	Lang     string
}

func (s *Server) pageData(sess *Session, page string) PageData {
	return PageData{Username: sess.Username, IsAdmin: s.store.IsAdmin(sess.Username), CSRF: sess.CSRF, Page: page, Lang: sess.Lang}
}

type privacyData struct {
	Lang string
}

func (s *Server) handlePrivacy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	setPageSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = s.privacyTmpl.ExecuteTemplate(w, "privacy.html", privacyData{Lang: requestLang(r)})
}

func (s *Server) renderPage(w http.ResponseWriter, tmpl *template.Template, name string, status int, data any) {
	setPageSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = tmpl.ExecuteTemplate(w, name, data)
}

func redirectPending(w http.ResponseWriter, r *http.Request, sess *Session) bool {
	if sess != nil && sess.PendingPassword {
		http.Redirect(w, r, "/auth/complete", http.StatusSeeOther)
		return true
	}
	return false
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := s.currentSession(r)
	if sess == nil {
		s.renderLogin(w, r, http.StatusOK, "", "")
		return
	}
	if redirectPending(w, r, sess) {
		return
	}
	s.store.TouchAccess(sess.Username, time.Now())
	data := s.pageData(sess, "editor")
	if r.URL.Query().Get("password_set") == "1" {
		data.Flash = "Password set. You can now sign in with your password too."
	}
	s.renderPage(w, s.editorTmpl, "editor.html", http.StatusOK, struct{ PageData }{data})
}

func loginLimitKeys(ip, username string) []string {
	return []string{"u:" + ip + "|" + strings.ToLower(username), "ip:" + ip}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		s.renderLogin(w, r, http.StatusBadRequest, "Invalid login request.", "")
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	formCSRF := r.PostFormValue("csrf_token")
	cookie, cerr := r.Cookie("gw_login_csrf")
	if cerr != nil || !constantTimeEqual(cookie.Value, formCSRF) || formCSRF == "" {
		s.renderLogin(w, r, http.StatusForbidden, "Login form expired. Please try again.", username)
		return
	}
	if username == "" || password == "" || len(username) > 128 || len(password) > 1024 {
		s.renderLogin(w, r, http.StatusUnauthorized, "Invalid username or password.", username)
		return
	}
	ip := s.clientIP(r)
	keys := loginLimitKeys(ip, username)
	if allowed, retry := s.loginLimiter.Allow(keys, time.Now()); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		s.renderLogin(w, r, http.StatusTooManyRequests, "Too many login attempts. Try again later.", username)
		return
	}
	if !s.auth.Verify(username, password) {
		s.loginLimiter.Fail(keys, time.Now())
		log.Printf("login failed client_ip=%s", ip)
		s.renderLogin(w, r, http.StatusUnauthorized, "Invalid username or password.", username)
		return
	}
	s.loginLimiter.Success(keys)
	s.store.MarkLogin(username, time.Now())
	sess, err := s.sessions.Create(username)
	if err != nil {
		s.renderLogin(w, r, http.StatusInternalServerError, "Session creation failed.", username)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "gw_login_csrf", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
	s.setSessionCookie(w, sess.ID)
	s.ensureTecnoLanguage(w, r, s.store.UserEmail(username))
	log.Printf("login success username=%s client_ip=%s", username, ip)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) verifyCSRF(r *http.Request, sess *Session) bool {
	if sess == nil {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		_ = r.ParseForm()
		token = r.PostFormValue("csrf_token")
	}
	return token != "" && constantTimeEqual(token, sess.CSRF)
}

type TokenView struct {
	ID          string
	Owner       string
	Label       string
	Status      string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	LastUsedAt  *time.Time
	RevokedAt   *time.Time
	ReplacedBy  string
	CanReplace  bool
	ActiveClass string
}

type UserView struct {
	Username         string
	Email            string
	Admin            bool
	CreatedAt        time.Time
	LastLoginAt      *time.Time
	LastAccessAt     *time.Time
	LastTokenUsedAt  *time.Time
	TokenCount       int
	ActiveTokenCount int
	IsSelf           bool
	CanEdit          bool
	CanDelete        bool
}

type DashboardData struct {
	PageData
	Tokens            []TokenView
	NewTokenURL       string
	NewTokenLabel     string
	Error             string
	Notice            string
	DefaultExpiryDays int
	PublicOrigin      string
	Stats             StatsSummary
	StatsJSON         string
	StatsIntro        string
}

type AdminData struct {
	PageData
	Users             []UserView
	Tokens            []TokenView
	Stats             StatsSummary
	StatsJSON         string
	StatsIntro        string
	GeneratedUsername string
	GeneratedPassword string
}

type DangerData struct {
	PageData
	BasicStatsOnly bool
	Error          string
	Notice         string
}

func statsJSON(sum StatsSummary) string {
	b, err := json.Marshal(sum)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func makeTokenView(rec TokenRecord, now time.Time) TokenView {
	status := "Active"
	cls := "active"
	canReplace := true
	if rec.RevokedAt != nil {
		if rec.ReplacedBy != "" {
			status = "Replaced"
		} else {
			status = "Revoked"
		}
		cls = "revoked"
		canReplace = false
	} else if !now.Before(rec.ExpiresAt) {
		status = "Expired"
		cls = "expired"
	}
	return TokenView{
		ID: rec.ID, Owner: rec.Owner, Label: rec.Label, Status: status, CreatedAt: rec.CreatedAt,
		ExpiresAt: rec.ExpiresAt, LastUsedAt: rec.LastUsedAt, RevokedAt: rec.RevokedAt,
		ReplacedBy: rec.ReplacedBy, CanReplace: canReplace, ActiveClass: cls,
	}
}

func (s *Server) dashboardData(sess *Session, newURL, newLabel, errMsg, notice string) DashboardData {
	now := time.Now()
	records := s.store.ListTokens(sess.Username)
	views := make([]TokenView, 0, len(records))
	for _, rec := range records {
		views = append(views, makeTokenView(rec, now))
	}
	stats := s.store.UserStatsSummary(sess.Username, 30, now)
	isAdmin := s.store.IsAdmin(sess.Username)
	return DashboardData{
		PageData: PageData{Username: sess.Username, IsAdmin: isAdmin, CSRF: sess.CSRF, Page: "dashboard", Lang: sess.Lang},
		Tokens:   views, NewTokenURL: newURL,
		NewTokenLabel: newLabel, Error: errMsg, Notice: notice, DefaultExpiryDays: s.cfg.TokenDefaultDays,
		PublicOrigin: s.cfg.PublicOrigin, Stats: stats, StatsJSON: statsJSON(stats), StatsIntro: statsIntro(sess.Lang, stats),
	}
}

func (s *Server) renderDashboard(w http.ResponseWriter, sess *Session, status int, newURL, newLabel, errMsg string) {
	s.renderDashboardNotice(w, sess, status, newURL, newLabel, errMsg, "")
}

func (s *Server) renderDashboardNotice(w http.ResponseWriter, sess *Session, status int, newURL, newLabel, errMsg, notice string) {
	s.renderPage(w, s.dashTmpl, "dashboard.html", status, s.dashboardData(sess, newURL, newLabel, errMsg, notice))
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := s.currentSession(r)
	if sess == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if redirectPending(w, r, sess) {
		return
	}
	s.store.TouchAccess(sess.Username, time.Now())
	s.renderDashboard(w, sess, http.StatusOK, "", "", "")
}

func (s *Server) handleDebug(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := s.currentSession(r)
	if sess == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if redirectPending(w, r, sess) {
		return
	}
	s.store.TouchAccess(sess.Username, time.Now())
	s.renderPage(w, s.debugTmpl, "debug.html", http.StatusOK, struct{ PageData }{s.pageData(sess, "debug")})
}

func (s *Server) renderDanger(w http.ResponseWriter, sess *Session, status int, errMsg, notice string) {
	s.renderPage(w, s.dangerTmpl, "danger.html", status, DangerData{
		PageData: s.pageData(sess, "danger"), BasicStatsOnly: s.store.IsBasicStatsOnly(sess.Username),
		Error: errMsg, Notice: notice,
	})
}

func (s *Server) handleDanger(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := s.currentSession(r)
	if sess == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if redirectPending(w, r, sess) {
		return
	}
	s.store.TouchAccess(sess.Username, time.Now())
	s.renderDanger(w, sess, http.StatusOK, "", "")
}

func (s *Server) handleStatsToggle(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return
	}
	basicOnly := r.PostFormValue("detailed") == ""
	if err := s.store.SetBasicStatsOnly(sess.Username, basicOnly); err != nil {
		s.renderDanger(w, sess, http.StatusInternalServerError, "Could not update stats settings.", "")
		return
	}
	if basicOnly {
		log.Printf("stats disabled detailed username=%s", sess.Username)
		s.renderDanger(w, sess, http.StatusOK, "", "Detailed stats disabled. Only total words, checks and errors remain.")
	} else {
		log.Printf("stats enabled detailed username=%s", sess.Username)
		s.renderDanger(w, sess, http.StatusOK, "", "Detailed stats enabled.")
	}
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := s.currentSession(r)
	if sess == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if redirectPending(w, r, sess) {
		return
	}
	if !s.store.IsAdmin(sess.Username) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.store.TouchAccess(sess.Username, time.Now())
	s.renderPage(w, s.adminTmpl, "admin.html", http.StatusOK, s.adminData(sess))
}

func (s *Server) adminData(sess *Session) AdminData {
	now := time.Now()
	records := s.store.ListAllTokens()
	tokens := make([]TokenView, 0, len(records))
	lastByOwner := make(map[string]time.Time)
	totalByOwner := make(map[string]int)
	activeByOwner := make(map[string]int)
	for _, rec := range records {
		tv := makeTokenView(rec, now)
		tokens = append(tokens, tv)
		totalByOwner[rec.Owner]++
		if tv.Status == "Active" {
			activeByOwner[rec.Owner]++
		}
		if rec.LastUsedAt != nil {
			if last, ok := lastByOwner[rec.Owner]; !ok || rec.LastUsedAt.After(last) {
				lastByOwner[rec.Owner] = *rec.LastUsedAt
			}
		}
	}
	users := s.store.ListUsers()
	views := make([]UserView, 0, len(users))
	for _, u := range users {
		var lastToken *time.Time
		if t, ok := lastByOwner[u.Username]; ok {
			cp := t
			lastToken = &cp
		}
		isSelf := u.Username == sess.Username
		views = append(views, UserView{
			Username: u.Username, Email: u.Email, Admin: u.Admin, CreatedAt: u.CreatedAt, LastLoginAt: u.LastLoginAt,
			LastAccessAt: u.LastAccessAt, LastTokenUsedAt: lastToken,
			TokenCount: totalByOwner[u.Username], ActiveTokenCount: activeByOwner[u.Username],
			IsSelf: isSelf, CanEdit: !isSelf, CanDelete: !isSelf && len(users) > 1,
		})
	}
	stats := s.store.GlobalStatsSummary(30, now)
	return AdminData{
		PageData: s.pageData(sess, "admin"), Users: views, Tokens: tokens, Stats: stats, StatsJSON: statsJSON(stats), StatsIntro: statsIntro(sess.Lang, stats),
	}
}

func (s *Server) requirePostCSRF(w http.ResponseWriter, r *http.Request) *Session {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil
	}
	sess := s.currentSession(r)
	if sess == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return nil
	}
	if sess.PendingPassword && r.URL.Path != "/logout" && r.URL.Path != "/auth/complete" {
		http.Error(w, "password setup required", http.StatusForbidden)
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if !s.verifyCSRF(r, sess) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return nil
	}
	return sess
}

func (s *Server) requireAdminCSRF(w http.ResponseWriter, r *http.Request) *Session {
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return nil
	}
	if !s.store.IsAdmin(sess.Username) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil
	}
	return sess
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return
	}
	current := r.PostFormValue("current_password")
	password := r.PostFormValue("new_password")
	confirm := r.PostFormValue("new_password_confirm")
	if !s.auth.Verify(sess.Username, current) {
		s.renderDanger(w, sess, http.StatusBadRequest, "Current password is incorrect.", "")
		return
	}
	if password != confirm {
		s.renderDanger(w, sess, http.StatusBadRequest, "New passwords do not match.", "")
		return
	}
	if err := validateNewPassword(password); err != nil {
		s.renderDanger(w, sess, http.StatusBadRequest, "Could not change password: "+err.Error(), "")
		return
	}
	phc, err := hashPassword(password)
	if err != nil {
		s.renderDanger(w, sess, http.StatusInternalServerError, "Could not hash password.", "")
		return
	}
	if _, err := s.store.UpdateUser(sess.Username, sess.Username, phc); err != nil {
		s.renderDanger(w, sess, http.StatusInternalServerError, "Could not change password.", "")
		return
	}
	s.sessions.DeleteUserSessions(sess.Username, sess.ID)
	log.Printf("password changed username=%s", sess.Username)
	s.renderDanger(w, sess, http.StatusOK, "", "Password changed.")
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	sess := s.requireAdminCSRF(w, r)
	if sess == nil {
		return
	}
	username := r.PostFormValue("username")
	password := r.PostFormValue("password")
	confirm := r.PostFormValue("password_confirm")
	if password != confirm {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Passwords do not match.")
		return
	}
	if err := validateNewPassword(password); err != nil {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Could not create user: "+err.Error())
		return
	}
	phc, err := hashPassword(password)
	if err != nil {
		s.renderDashboard(w, sess, http.StatusInternalServerError, "", "", "Could not hash password.")
		return
	}
	rec, err := s.store.CreateUser(username, phc)
	if err != nil {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Could not create user: "+err.Error())
		return
	}
	log.Printf("user created username=%s by=%s", rec.Username, sess.Username)
	http.Redirect(w, r, "/dashboard/admin#users", http.StatusSeeOther)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	sess := s.requireAdminCSRF(w, r)
	if sess == nil {
		return
	}
	oldUsername := r.PostFormValue("old_username")
	newUsername := r.PostFormValue("username")
	if strings.TrimSpace(oldUsername) == sess.Username {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Use Change password for your own account.")
		return
	}
	password := r.PostFormValue("new_password")
	confirm := r.PostFormValue("new_password_confirm")
	if password != confirm {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "New passwords do not match.")
		return
	}
	var phc string
	if password != "" {
		if err := validateNewPassword(password); err != nil {
			s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Could not update user: "+err.Error())
			return
		}
		var err error
		phc, err = hashPassword(password)
		if err != nil {
			s.renderDashboard(w, sess, http.StatusInternalServerError, "", "", "Could not hash password.")
			return
		}
	}
	updated, err := s.store.UpdateUser(oldUsername, newUsername, phc)
	if err != nil {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Could not update user: "+err.Error())
		return
	}
	if updated.Username != oldUsername {
		s.sessions.RenameUser(oldUsername, updated.Username)
	}
	if phc != "" {
		s.sessions.DeleteUserSessions(updated.Username, sess.ID)
	}
	log.Printf("user updated username=%s by=%s", updated.Username, sess.Username)
	http.Redirect(w, r, "/dashboard/admin#users", http.StatusSeeOther)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	sess := s.requireAdminCSRF(w, r)
	if sess == nil {
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	if username == sess.Username {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "You cannot delete the account you are signed in with.")
		return
	}
	if err := s.store.DeleteUser(username); err != nil {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Could not delete user: "+err.Error())
		return
	}
	s.sessions.DeleteUserSessions(username, "")
	log.Printf("user deleted username=%s by=%s", username, sess.Username)
	http.Redirect(w, r, "/dashboard/admin#users", http.StatusSeeOther)
}

func (s *Server) handleGeneratePassword(w http.ResponseWriter, r *http.Request) {
	sess := s.requireAdminCSRF(w, r)
	if sess == nil {
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	if username == "" {
		data := s.adminData(sess)
		s.renderPage(w, s.adminTmpl, "admin.html", http.StatusBadRequest, data)
		return
	}
	if _, ok := s.store.GetUserPHC(username); !ok {
		s.renderPage(w, s.adminTmpl, "admin.html", http.StatusBadRequest, s.adminData(sess))
		return
	}
	password, err := generateStrongPassword()
	if err != nil {
		s.renderPage(w, s.adminTmpl, "admin.html", http.StatusInternalServerError, s.adminData(sess))
		return
	}
	phc, err := hashPassword(password)
	if err != nil {
		s.renderPage(w, s.adminTmpl, "admin.html", http.StatusInternalServerError, s.adminData(sess))
		return
	}
	updated, err := s.store.UpdateUser(username, username, phc)
	if err != nil {
		s.renderPage(w, s.adminTmpl, "admin.html", http.StatusBadRequest, s.adminData(sess))
		return
	}
	s.sessions.DeleteUserSessions(updated.Username, sess.ID)
	log.Printf("password generated username=%s by=%s", updated.Username, sess.Username)
	data := s.adminData(sess)
	data.GeneratedUsername = updated.Username
	data.GeneratedPassword = password
	s.renderPage(w, s.adminTmpl, "admin.html", http.StatusOK, data)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return
	}
	label := r.PostFormValue("label")
	expiryDays := s.cfg.TokenDefaultDays
	if v := strings.TrimSpace(r.PostFormValue("expiry_days")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Expiry days must be a number.")
			return
		}
		expiryDays = n
	}
	rec, secret, err := s.store.CreateToken(sess.Username, label, expiryDays)
	if err != nil {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Could not create token: "+err.Error())
		return
	}
	urlStr := s.cfg.PublicOrigin + "/api/" + secret + "/v2"
	log.Printf("token created id=%s by=%s", rec.ID, sess.Username)
	s.renderDashboard(w, sess, http.StatusOK, urlStr, rec.Label, "")
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return
	}
	id := strings.TrimSpace(r.PostFormValue("id"))
	if err := s.store.RevokeToken(sess.Username, id); err != nil {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Could not revoke token.")
		return
	}
	log.Printf("token revoked id=%s by=%s", id, sess.Username)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (s *Server) handleReplaceToken(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return
	}
	id := strings.TrimSpace(r.PostFormValue("id"))
	expiryDays := s.cfg.TokenDefaultDays
	if v := strings.TrimSpace(r.PostFormValue("expiry_days")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Expiry days must be a number.")
			return
		}
		expiryDays = n
	}
	rec, secret, err := s.store.ReplaceToken(sess.Username, id, expiryDays)
	if err != nil {
		s.renderDashboard(w, sess, http.StatusBadRequest, "", "", "Could not replace token: "+err.Error())
		return
	}
	urlStr := s.cfg.PublicOrigin + "/api/" + secret + "/v2"
	log.Printf("token replaced old_id=%s new_id=%s by=%s", id, rec.ID, sess.Username)
	s.renderDashboard(w, sess, http.StatusOK, urlStr, rec.Label, "")
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return
	}
	if c, err := r.Cookie("gw_session"); err == nil {
		s.sessions.Delete(c.Value)
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type playgroundRequest struct {
	Language string `json:"language"`
	Text     string `json:"text"`
}

type playgroundMatch struct {
	RuleID          string   `json:"rule_id"`
	RuleDescription string   `json:"rule_description,omitempty"`
	Message         string   `json:"message"`
	Short           string   `json:"short_message,omitempty"`
	IssueType       string   `json:"issue_type,omitempty"`
	Category        string   `json:"category,omitempty"`
	CategoryName    string   `json:"category_name,omitempty"`
	Offset          int      `json:"offset"`
	Length          int      `json:"length"`
	Suggestions     []string `json:"suggestions"`
}

type playgroundResponse struct {
	Status    int               `json:"status"`
	ElapsedMS float64           `json:"elapsed_ms"`
	Language  string            `json:"language"`
	Matches   []playgroundMatch `json:"matches"`
}

type upstreamCheckResponse struct {
	Language struct {
		Code string `json:"code"`
	} `json:"language"`
	Matches []struct {
		Message      string `json:"message"`
		ShortMessage string `json:"short_message"`
		Offset       int    `json:"offset"`
		Length       int    `json:"length"`
		Rule         struct {
			ID          string `json:"id"`
			Description string `json:"description"`
			IssueType   string `json:"issueType"`
			Category    struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"category"`
		} `json:"rule"`
		Replacements []struct {
			Value string `json:"value"`
		} `json:"replacements"`
	} `json:"matches"`
}

func (s *Server) handlePlaygroundCheck(w http.ResponseWriter, r *http.Request) {
	sess := s.requirePostCSRF(w, r)
	if sess == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, int64(s.cfg.MaxPlaygroundTextBytes)+16*1024)
	var req playgroundRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	allowedLang := map[string]bool{"auto": true, "es-ES": true, "ca-ES": true, "en-AU": true}
	if !allowedLang[req.Language] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported language"})
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "text is required"})
		return
	}
	if len(req.Text) > s.cfg.MaxPlaygroundTextBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "text is too long"})
		return
	}
	if !s.rateLimiter.Allow("playground:"+sess.ID, time.Now()) {
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}
	if !s.acquire(r.Context()) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway busy"})
		return
	}
	defer s.release()
	start := time.Now()
	form := url.Values{}
	form.Set("language", req.Language)
	form.Set("text", req.Text)
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.cfg.Upstream.String()+"/v2/check", strings.NewReader(form.Encode()))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream request failed"})
		return
	}
	upReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	upReq.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(upReq)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeJSON(w, http.StatusGatewayTimeout, map[string]string{"error": "upstream timeout"})
		} else {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream unavailable"})
		}
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream read failed"})
		return
	}
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream returned an error", "upstream_status": fmt.Sprint(resp.StatusCode)})
		return
	}
	var parsed upstreamCheckResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream response parse failed"})
		return
	}
	out := playgroundResponse{Status: resp.StatusCode, ElapsedMS: float64(time.Since(start).Microseconds()) / 1000.0, Language: parsed.Language.Code, Matches: make([]playgroundMatch, 0, len(parsed.Matches))}
	for _, m := range parsed.Matches {
		pm := playgroundMatch{
			RuleID: m.Rule.ID, RuleDescription: m.Rule.Description, Message: m.Message, Short: m.ShortMessage,
			IssueType: m.Rule.IssueType, Category: m.Rule.Category.ID, CategoryName: m.Rule.Category.Name,
			Offset: m.Offset, Length: m.Length, Suggestions: make([]string, 0, len(m.Replacements)),
		}
		for _, repl := range m.Replacements {
			pm.Suggestions = append(pm.Suggestions, repl.Value)
		}
		out.Matches = append(out.Matches, pm)
	}
	ruleIDs := make([]string, 0, len(out.Matches))
	for _, m := range out.Matches {
		ruleIDs = append(ruleIDs, m.RuleID)
	}
	s.store.RecordStats(sess.Username, countWords(req.Text), len(out.Matches), ruleIDs, time.Now())
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) acquire(ctx context.Context) bool {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case s.sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func (s *Server) release() { <-s.sem }
