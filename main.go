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
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed templates/*.html static/*
var webFS embed.FS

type Config struct {
	ListenAddr             string
	Upstream               *url.URL
	CompareUpstream        *url.URL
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
	IPRatePerMin           float64
	IPBurst                float64
	LoginWindow            time.Duration
	LoginMaxFails          int
	TrustCFHeaders         bool
	TrustForwardedFor      bool
	AllowNonLoopback       bool
	GoogleEnabled          bool
	GoogleClientID         string
	GoogleClientSecret     string
	GoogleRedirectURI      string
	GoogleAuthURL          string
	GoogleTokenURL         string
	GoogleUserinfoURL      string
	GoogleAllowedDomains   []string
	GoogleRequireWorkspace bool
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
	n, err := strconv.Atoi(v)
	if err != nil {
		log.Fatalf("invalid %s: %v", key, err)
	}
	return n
}

func envFloat(key string, def float64) float64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil {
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
	// Containers have to listen on all interfaces and reach the engine by name.
	allowNonLoopback := envBool("GATEWAY_ALLOW_NON_LOOPBACK", false)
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
	if !allowNonLoopback && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Fatal("GATEWAY_UPSTREAM must point to a loopback address (or set GATEWAY_ALLOW_NON_LOOPBACK=true)")
	}
	var compareUpstream *url.URL
	if compareRaw := strings.TrimSpace(os.Getenv("GATEWAY_COMPARE_UPSTREAM")); compareRaw != "" {
		compareUpstream, err = url.Parse(compareRaw)
		if err != nil || (compareUpstream.Scheme != "http" && compareUpstream.Scheme != "https") || compareUpstream.Host == "" {
			log.Fatalf("invalid GATEWAY_COMPARE_UPSTREAM %q", compareRaw)
		}
		if compareUpstream.Path != "" && compareUpstream.Path != "/" || compareUpstream.RawQuery != "" || compareUpstream.User != nil {
			log.Fatal("GATEWAY_COMPARE_UPSTREAM must be a bare scheme://host:port origin")
		}
	}
	listen := envOr("GATEWAY_LISTEN_ADDR", "127.0.0.1:8090")
	lh, _, err := net.SplitHostPort(listen)
	if err != nil {
		log.Fatalf("invalid GATEWAY_LISTEN_ADDR: %v", err)
	}
	lip := net.ParseIP(strings.Trim(lh, "[]"))
	if !allowNonLoopback && lh != "localhost" && (lip == nil || !lip.IsLoopback()) {
		log.Fatal("GATEWAY_LISTEN_ADDR must bind a loopback address (or set GATEWAY_ALLOW_NON_LOOPBACK=true)")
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
	ipRate := envFloat("GATEWAY_IP_RATE_PER_MIN", 600)
	ipBurst := envFloat("GATEWAY_IP_BURST", 120)
	if ipRate < 0 || ipBurst < 0 || (ipRate > 0 && ipBurst < 1) {
		log.Fatal("IP rate/burst must be non-negative, with burst >= 1 when enabled")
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
	trustCF := envBool("GATEWAY_TRUST_CF_HEADERS", false)
	trustXFF := envBool("GATEWAY_TRUST_FORWARDED_FOR", false)
	if trustCF && trustXFF {
		log.Fatal("set only one of GATEWAY_TRUST_CF_HEADERS and GATEWAY_TRUST_FORWARDED_FOR")
	}
	if !trustCF && !trustXFF && pu.Scheme == "https" {
		log.Print("warning: public origin is https but no proxy header is trusted, so every visitor shares one sign-in limit; see GATEWAY_TRUST_CF_HEADERS and GATEWAY_TRUST_FORWARDED_FOR")
	}
	return Config{
		ListenAddr:             listen,
		Upstream:               upstream,
		CompareUpstream:        compareUpstream,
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
		IPRatePerMin:           ipRate,
		IPBurst:                ipBurst,
		LoginWindow:            parseDurationEnv("GATEWAY_LOGIN_WINDOW", 15*time.Minute),
		LoginMaxFails:          maxFails,
		TrustCFHeaders:         trustCF,
		TrustForwardedFor:      trustXFF,
		AllowNonLoopback:       allowNonLoopback,
		GoogleEnabled:          googleEnabled,
		GoogleClientID:         googleID,
		GoogleClientSecret:     googleSecret,
		GoogleRedirectURI:      envOr("GATEWAY_GOOGLE_REDIRECT_URI", publicOrigin+"/auth/google/callback"),
		GoogleAuthURL:          envOr("GATEWAY_GOOGLE_AUTH_URL", defaultGoogleAuthURL),
		GoogleTokenURL:         envOr("GATEWAY_GOOGLE_TOKEN_URL", defaultGoogleTokenURL),
		GoogleUserinfoURL:      envOr("GATEWAY_GOOGLE_USERINFO_URL", defaultGoogleUserinfoURL),
		GoogleAllowedDomains:   splitDomains(os.Getenv("GATEWAY_GOOGLE_ALLOWED_DOMAINS")),
		GoogleRequireWorkspace: envBool("GATEWAY_GOOGLE_REQUIRE_WORKSPACE", false),
	}
}

func readPasswordStdin() string {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		log.Fatalf("read password: %v", err)
	}
	password := strings.TrimRight(line, "\r\n")
	if password == "" {
		log.Fatal("empty password")
	}
	return password
}

func hashPasswordCLI() {
	phc, err := hashPassword(readPasswordStdin())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(phc)
}

// setAdminCLI creates an administrator or resets one that is locked out. The
// running gateway keeps its state in memory and would overwrite the change, so
// it has to be stopped first.
func setAdminCLI(username string) error {
	password := readPasswordStdin()
	if err := validateNewPassword(password); err != nil {
		return err
	}
	phc, err := hashPassword(password)
	if err != nil {
		return err
	}
	store, err := LoadStore(envOr("GATEWAY_STATE_FILE", "./state.json"))
	if err != nil {
		return fmt.Errorf("open state: %w", err)
	}
	defer store.Close()
	created, err := store.SetAdminPassword(username, phc)
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("administrator %s created\n", username)
	} else {
		fmt.Printf("password of administrator %s reset\n", username)
	}
	return nil
}

// writeTimeout has to outlast the slowest valid request: reading the body,
// waiting for a slot, and the upstream's own timeout.
func writeTimeout(readTimeout, upstreamTimeout time.Duration) time.Duration {
	return readTimeout + acquireTimeout + upstreamTimeout + 10*time.Second
}

func main() {
	if len(os.Args) > 1 {
		switch {
		case os.Args[1] == "-hash-password":
			hashPasswordCLI()
		case os.Args[1] == "-set-admin" && len(os.Args) == 3:
			if err := setAdminCLI(os.Args[2]); err != nil {
				log.Fatal(err)
			}
		default:
			log.Fatal("usage: perfectlingua-gateway [-hash-password | -set-admin <username>], password on stdin")
		}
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
	const readTimeout = 20 * time.Second
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.AccessLog(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout(readTimeout, cfg.UpstreamTimeout),
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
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
	// ListenAndServe returns as soon as Shutdown starts; wait for open requests.
	<-drained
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
	login, err := loadPageTemplate("login.html")
	if err != nil {
		return nil, nil, err
	}
	dashboard, err := template.New("dashboard.html").Funcs(templateFuncs()).ParseFS(webFS, "templates/langmenu.html", "templates/topbar.html", "templates/stats.html", "templates/dashboard.html")
	if err != nil {
		return nil, nil, err
	}
	return login, dashboard, nil
}

func loadPageTemplate(name string) (*template.Template, error) {
	return template.New(name).Funcs(templateFuncs()).ParseFS(webFS, "templates/langmenu.html", "templates/topbar.html", "templates/stats.html", "templates/"+name)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
