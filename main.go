package main

import (
	"bufio"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

//go:embed templates/*.html static/*
var webFS embed.FS

type Config struct {
	ListenAddr             string
	Upstream               *url.URL
	PublicOrigin           string
	StateFile              string
	Admins                 map[string]string
	SessionTTL             time.Duration
	CookieSecure           bool
	TokenDefaultDays       int
	MaxBodyBytes           int64
	MaxPlaygroundTextBytes int
	UpstreamTimeout        time.Duration
	Concurrency            int
	TokenRatePerMin        float64
	TokenBurst             float64
	LoginWindow            time.Duration
	LoginMaxFails          int
	TrustCFHeaders         bool
	GoogleEnabled          bool
	GoogleClientID         string
	GoogleClientSecret     string
	GoogleRedirectURI      string
	GoogleAuthURL          string
	GoogleTokenURL         string
	GoogleUserinfoURL      string
	GoogleAllowedDomains   []string
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
		log.Fatalf("invalid %s: %v", key, err)
	}
	return n
}

func envFloat(key string, def float64) float64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	var n float64
	if _, err := fmt.Sscanf(v, "%f", &n); err != nil {
		log.Fatalf("invalid %s: %v", key, err)
	}
	return n
}

func envBool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "":
		return def
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		log.Fatalf("invalid booleans for %s: %q", key, v)
		return def
	}
}

func parseDurationEnv(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		log.Fatalf("invalid duration %s=%q", key, v)
	}
	return d
}

func splitDomains(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if d := strings.ToLower(strings.TrimSpace(part)); d != "" {
			out = append(out, d)
		}
	}
	return out
}

func parseAdmins() map[string]string {
	admins := make(map[string]string)
	raw := os.Getenv("GATEWAY_ADMINS")
	if strings.TrimSpace(raw) != "" {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			user, phc, ok := strings.Cut(line, ":")
			if !ok || strings.TrimSpace(user) == "" || strings.TrimSpace(phc) == "" {
				log.Fatal("GATEWAY_ADMINS entries must be username:argon2id-hash")
			}
			user = strings.TrimSpace(user)
			if _, err := parsePHC(strings.TrimSpace(phc)); err != nil {
				log.Fatalf("invalid password hash for admin %q: %v", user, err)
			}
			admins[user] = strings.TrimSpace(phc)
		}
	}
	if user := strings.TrimSpace(os.Getenv("GATEWAY_ADMIN_USER")); user != "" {
		phc := strings.TrimSpace(os.Getenv("GATEWAY_ADMIN_PASSWORD_HASH"))
		if phc == "" {
			log.Fatal("GATEWAY_ADMIN_PASSWORD_HASH is required with GATEWAY_ADMIN_USER")
		}
		if _, err := parsePHC(phc); err != nil {
			log.Fatalf("invalid GATEWAY_ADMIN_PASSWORD_HASH: %v", err)
		}
		if _, exists := admins[user]; !exists {
			admins[user] = phc
		}
	}
	if len(admins) == 0 {
		log.Fatal("no administrator configured: set GATEWAY_ADMINS or GATEWAY_ADMIN_USER + GATEWAY_ADMIN_PASSWORD_HASH")
	}
	return admins
}

func loadConfig() Config {
	upstreamRaw := envOr("GATEWAY_UPSTREAM", "http://127.0.0.1:8083")
	upstream, err := url.Parse(upstreamRaw)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		log.Fatalf("invalid GATEWAY_UPSTREAM %q", upstreamRaw)
	}
	if upstream.Path != "" && upstream.Path != "/" || upstream.RawQuery != "" || upstream.User != nil {
		log.Fatal("GATEWAY_UPSTREAM must be a bare scheme://host:port origin")
	}
	host, _, err := net.SplitHostPort(upstream.Host)
	if err != nil {
		host = upstream.Host
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Fatal("GATEWAY_UPSTREAM must point to a loopback address")
	}
	listen := envOr("GATEWAY_LISTEN_ADDR", "127.0.0.1:8090")
	lh, _, err := net.SplitHostPort(listen)
	if err != nil {
		log.Fatalf("invalid GATEWAY_LISTEN_ADDR: %v", err)
	}
	lip := net.ParseIP(strings.Trim(lh, "[]"))
	if lh != "localhost" && (lip == nil || !lip.IsLoopback()) {
		log.Fatal("GATEWAY_LISTEN_ADDR must bind a loopback address")
	}
	publicOrigin := strings.TrimRight(envOr("GATEWAY_PUBLIC_ORIGIN", "http://127.0.0.1:8090"), "/")
	pu, err := url.Parse(publicOrigin)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || pu.Path != "" || pu.RawQuery != "" {
		log.Fatalf("invalid GATEWAY_PUBLIC_ORIGIN %q", publicOrigin)
	}
	maxBody := int64(envInt("GATEWAY_MAX_BODY_BYTES", 2*1024*1024))
	if maxBody < 1024 || maxBody > 16*1024*1024 {
		log.Fatal("GATEWAY_MAX_BODY_BYTES must be between 1024 and 16777216")
	}
	maxPlay := envInt("GATEWAY_MAX_PLAYGROUND_TEXT_BYTES", 20000)
	if maxPlay < 100 || maxPlay > 1_000_000 {
		log.Fatal("GATEWAY_MAX_PLAYGROUND_TEXT_BYTES out of range")
	}
	conc := envInt("GATEWAY_CONCURRENCY", 16)
	if conc < 1 || conc > 256 {
		log.Fatal("GATEWAY_CONCURRENCY out of range")
	}
	defaultDays := envInt("GATEWAY_TOKEN_DEFAULT_DAYS", 90)
	if defaultDays < 1 || defaultDays > 3650 {
		log.Fatal("GATEWAY_TOKEN_DEFAULT_DAYS out of range")
	}
	rate := envFloat("GATEWAY_TOKEN_RATE_PER_MIN", 300)
	burst := envFloat("GATEWAY_TOKEN_BURST", 60)
	if rate <= 0 || burst < 1 {
		log.Fatal("token rate/burst must be positive")
	}
	maxFails := envInt("GATEWAY_LOGIN_MAX_FAILS", 5)
	if maxFails < 1 || maxFails > 100 {
		log.Fatal("GATEWAY_LOGIN_MAX_FAILS out of range")
	}
	googleID := strings.TrimSpace(os.Getenv("GATEWAY_GOOGLE_CLIENT_ID"))
	googleSecret := strings.TrimSpace(os.Getenv("GATEWAY_GOOGLE_CLIENT_SECRET"))
	googleEnabled := envBool("GATEWAY_GOOGLE_ENABLED", true)
	if googleID == "" || googleSecret == "" {
		googleEnabled = false
	}
	return Config{
		ListenAddr:             listen,
		Upstream:               upstream,
		PublicOrigin:           publicOrigin,
		StateFile:              envOr("GATEWAY_STATE_FILE", "./state.json"),
		Admins:                 parseAdmins(),
		SessionTTL:             parseDurationEnv("GATEWAY_SESSION_TTL", 8*time.Hour),
		CookieSecure:           envBool("GATEWAY_COOKIE_SECURE", true),
		TokenDefaultDays:       defaultDays,
		MaxBodyBytes:           maxBody,
		MaxPlaygroundTextBytes: maxPlay,
		UpstreamTimeout:        parseDurationEnv("GATEWAY_UPSTREAM_TIMEOUT", 30*time.Second),
		Concurrency:            conc,
		TokenRatePerMin:        rate,
		TokenBurst:             burst,
		LoginWindow:            parseDurationEnv("GATEWAY_LOGIN_WINDOW", 15*time.Minute),
		LoginMaxFails:          maxFails,
		TrustCFHeaders:         envBool("GATEWAY_TRUST_CF_HEADERS", true),
		GoogleEnabled:          googleEnabled,
		GoogleClientID:         googleID,
		GoogleClientSecret:     googleSecret,
		GoogleRedirectURI:      envOr("GATEWAY_GOOGLE_REDIRECT_URI", publicOrigin+"/auth/google/callback"),
		GoogleAuthURL:          envOr("GATEWAY_GOOGLE_AUTH_URL", defaultGoogleAuthURL),
		GoogleTokenURL:         envOr("GATEWAY_GOOGLE_TOKEN_URL", defaultGoogleTokenURL),
		GoogleUserinfoURL:      envOr("GATEWAY_GOOGLE_USERINFO_URL", defaultGoogleUserinfoURL),
		GoogleAllowedDomains:   splitDomains(envOr("GATEWAY_GOOGLE_ALLOWED_DOMAINS", "tecnocampus.cat")),
	}
}

func hashPasswordCLI() {
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		log.Fatalf("read password: %v", err)
	}
	password := strings.TrimRight(line, "\r\n")
	if password == "" {
		log.Fatal("empty password")
	}
	phc, err := hashPassword(password)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(phc)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-hash-password" {
		hashPasswordCLI()
		return
	}
	cfg := loadConfig()
	store, err := LoadStore(cfg.StateFile)
	if err != nil {
		log.Fatalf("open state: %v", err)
	}
	auth := NewAuth(store)
	srv, err := NewServer(cfg, store, auth)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	mux := srv.Routes()
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.AccessLog(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	log.Printf("gateway listening on %s upstream=%s public_origin=%s state=%s", cfg.ListenAddr, cfg.Upstream.String(), cfg.PublicOrigin, cfg.StateFile)
	err = httpServer.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("server error: %v", err)
		_ = store.Close()
		os.Exit(1)
	}
	if err := store.Close(); err != nil {
		log.Printf("state flush error: %v", err)
	}
}

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"fmtTime": func(t *time.Time) string {
			if t == nil || t.IsZero() {
				return "Never"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"fmtTimeVal": func(t time.Time) string {
			if t.IsZero() {
				return "Never"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
	}
}

func loadTemplates() (*template.Template, *template.Template, error) {
	login, err := template.ParseFS(webFS, "templates/login.html")
	if err != nil {
		return nil, nil, err
	}
	dashboard, err := template.New("dashboard.html").Funcs(templateFuncs()).ParseFS(webFS, "templates/topbar.html", "templates/stats.html", "templates/dashboard.html")
	if err != nil {
		return nil, nil, err
	}
	return login, dashboard, nil
}

func loadPageTemplate(name string) (*template.Template, error) {
	return template.New(name).Funcs(templateFuncs()).ParseFS(webFS, "templates/topbar.html", "templates/stats.html", "templates/"+name)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
