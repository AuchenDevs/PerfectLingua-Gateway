package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory  = 64 * 1024
	argonTime    = 3
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

type parsedPHC struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	hash    []byte
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

func parsePHC(encoded string) (*parsedPHC, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return nil, errors.New("expected $argon2id$v=19$m=...,t=...,p=...$salt$hash")
	}
	if parts[2] != "v=19" {
		return nil, errors.New("unsupported argon2 version")
	}
	var mem, tm, threads uint32
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, errors.New("invalid argon2 parameters")
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return nil, errors.New("invalid argon2 parameters")
		}
		switch k {
		case "m":
			mem = uint32(n)
		case "t":
			tm = uint32(n)
		case "p":
			threads = uint32(n)
		default:
			return nil, errors.New("unknown argon2 parameter")
		}
	}
	if mem < 8*1024 || mem > 512*1024 || tm < 1 || tm > 10 || threads < 1 || threads > 8 {
		return nil, errors.New("argon2 parameters out of range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return nil, errors.New("invalid argon2 salt")
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) < 16 || len(hash) > 64 {
		return nil, errors.New("invalid argon2 hash")
	}
	return &parsedPHC{memory: mem, time: tm, threads: uint8(threads), salt: salt, hash: hash}, nil
}

func verifyPassword(password, encoded string) bool {
	p, err := parsePHC(encoded)
	if err != nil {
		return false
	}
	key := argon2.IDKey([]byte(password), p.salt, p.time, p.memory, p.threads, uint32(len(p.hash)))
	return subtle.ConstantTimeCompare(key, p.hash) == 1
}

type Auth struct {
	store     *Store
	dummyHash string
}

func NewAuth(store *Store) *Auth {
	dummySalt := make([]byte, argonSaltLen)
	_, _ = rand.Read(dummySalt)
	dummyKey := argon2.IDKey([]byte("dummy-password-for-timing"), dummySalt, argonTime, argonMemory, argonThreads, argonKeyLen)
	dummy := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(dummySalt), base64.RawStdEncoding.EncodeToString(dummyKey))
	return &Auth{store: store, dummyHash: dummy}
}

func (a *Auth) Verify(username, password string) bool {
	phc, ok := a.store.GetUserPHC(username)
	if !ok || phc == "" {
		_ = verifyPassword(password, a.dummyHash)
		return false
	}
	return verifyPassword(password, phc)
}

type Session struct {
	ID              string
	Username        string
	CSRF            string
	Expires         time.Time
	PendingPassword bool
	Lang            string
}

type SessionManager struct {
	store *Store
	ttl   time.Duration
}

func NewSessionManager(store *Store, ttl time.Duration) *SessionManager {
	return &SessionManager{store: store, ttl: ttl}
}

func randomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func generateStrongPassword() (string, error) {
	// 18 random bytes encode to 24 URL-safe characters.
	return randomToken(18)
}

func (m *SessionManager) Create(username string) (*Session, error) {
	return m.create(username, false)
}

func (m *SessionManager) CreatePending(username string) (*Session, error) {
	return m.create(username, true)
}

func (m *SessionManager) create(username string, pending bool) (*Session, error) {
	id, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	expires := now.Add(m.ttl).UTC().Truncate(time.Second)
	if pending {
		err = m.store.CreatePendingSession(sha256Token(id), username, csrf, expires)
	} else {
		err = m.store.CreateSession(sha256Token(id), username, csrf, expires)
	}
	if err != nil {
		return nil, err
	}
	return &Session{ID: id, Username: username, CSRF: csrf, Expires: expires, PendingPassword: pending}, nil
}

func (m *SessionManager) Get(id string) *Session {
	if id == "" {
		return nil
	}
	rec, ok := m.store.GetSession(sha256Token(id), time.Now())
	if !ok {
		return nil
	}
	return &Session{ID: id, Username: rec.Username, CSRF: rec.CSRF, Expires: rec.Expires, PendingPassword: rec.PendingPassword}
}

func (m *SessionManager) Delete(id string) {
	if id == "" {
		return
	}
	_ = m.store.DeleteSession(sha256Token(id))
}

func (m *SessionManager) RenameUser(oldUsername, newUsername string) {
	_ = m.store.RenameUserSessions(oldUsername, newUsername)
}

func (m *SessionManager) DeleteUserSessions(username, exceptID string) {
	exceptHash := ""
	if exceptID != "" {
		exceptHash = sha256Token(exceptID)
	}
	_ = m.store.DeleteUserSessions(username, exceptHash)
}

type loginEntry struct {
	failures    int
	first       time.Time
	last        time.Time
	lockedUntil time.Time
}

type LoginLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginEntry
	max     int
	window  time.Duration
	lock    time.Duration
}

func NewLoginLimiter(max int, window time.Duration) *LoginLimiter {
	return &LoginLimiter{entries: make(map[string]*loginEntry), max: max, window: window, lock: window}
}

// Allow returns allowed and retry-after seconds.
func (l *LoginLimiter) Allow(keys []string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		e := l.entries[k]
		if e == nil {
			continue
		}
		if now.After(e.last.Add(l.window)) && now.After(e.lockedUntil) {
			delete(l.entries, k)
			continue
		}
		if now.Before(e.lockedUntil) {
			secs := int(e.lockedUntil.Sub(now).Seconds()) + 1
			return false, secs
		}
	}
	return true, 0
}

func (l *LoginLimiter) Fail(keys []string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		e := l.entries[k]
		if e == nil || now.After(e.last.Add(l.window)) {
			e = &loginEntry{first: now}
			l.entries[k] = e
		}
		e.failures++
		e.last = now
		if e.failures >= l.max {
			e.lockedUntil = now.Add(l.lock)
		}
	}
}

func (l *LoginLimiter) Success(keys []string) {
	l.mu.Lock()
	for _, k := range keys {
		delete(l.entries, k)
	}
	l.mu.Unlock()
}

func sha256Token(token string) string {
	sum := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%x", sum[:])
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
