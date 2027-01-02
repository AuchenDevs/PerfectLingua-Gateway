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

// argonSlots caps concurrent Argon2 runs (64 MiB each) so a burst of sign-ins
// cannot exhaust memory.
var argonSlots = make(chan struct{}, 4)

func deriveKey(password string, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	return argon2.IDKey([]byte(password), salt, time, memory, threads, keyLen)
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := deriveKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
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
	key := deriveKey(password, p.salt, p.time, p.memory, p.threads, uint32(len(p.hash)))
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

func (m *SessionManager) DeleteUserSessions(username, exceptID string) error {
	exceptHash := ""
	if exceptID != "" {
		exceptHash = sha256Token(exceptID)
	}
	return m.store.DeleteUserSessions(username, exceptHash)
}

type loginEntry struct {
	attempts int
	until    time.Time
}

// LoginLimiter counts attempts, not failures: Allow reserves one attempt under
// the lock, so parallel requests cannot all slip in before the first failure is
// recorded. Success refunds the reservation.
type LoginLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginEntry
	max     int
	window  time.Duration
}

// ipLimitFactor keeps people behind one NAT or proxy from locking each other
// out: an address gets this many times the attempts of one user on it.
const ipLimitFactor = 10

func NewLoginLimiter(max int, window time.Duration) *LoginLimiter {
	return &LoginLimiter{entries: make(map[string]*loginEntry), max: max, window: window}
}

func (l *LoginLimiter) limit(key string) int {
	if strings.HasPrefix(key, "ip:") {
		return l.max * ipLimitFactor
	}
	return l.max
}

// Allow reserves one attempt on every key, or returns false and the seconds to
// wait if any key is exhausted.
func (l *LoginLimiter) Allow(keys []string, now time.Time) (bool, int) {
	const maxEntries = 4096
	l.mu.Lock()
	defer l.mu.Unlock()
	needed := make(map[string]struct{}, len(keys))
	missing := 0
	for _, k := range keys {
		if _, seen := needed[k]; seen {
			continue
		}
		needed[k] = struct{}{}
		if l.entries[k] == nil {
			missing++
		}
	}
	if len(l.entries)+missing > maxEntries {
		for k, e := range l.entries {
			if !now.Before(e.until) {
				delete(l.entries, k)
			}
		}
		missing = 0
		for k := range needed {
			if l.entries[k] == nil {
				missing++
			}
		}
		// Bounded approximate limiter: evict the earliest-expiring counter that
		// is still below its limit (never a requested key or an exhausted lock).
		// If every candidate is exhausted, preserve the locks and fail closed for
		// the unseen keys rather than resetting active lockouts.
		evict := len(l.entries) + missing - maxEntries
		eligible := 0
		for k, e := range l.entries {
			if _, keep := needed[k]; keep {
				continue
			}
			if e.attempts < l.limit(k) {
				eligible++
			}
		}
		if eligible < evict {
			return false, int(l.window.Seconds()) + 1
		}
		for len(l.entries)+missing > maxEntries {
			victim := ""
			var victimUntil time.Time
			for k, e := range l.entries {
				if _, keep := needed[k]; keep {
					continue
				}
				if e.attempts >= l.limit(k) {
					continue
				}
				if victim == "" || e.until.Before(victimUntil) {
					victim, victimUntil = k, e.until
				}
			}
			if victim == "" {
				return false, int(l.window.Seconds()) + 1
			}
			delete(l.entries, victim)
		}
	}
	for _, k := range keys {
		e := l.entries[k]
		if e == nil {
			continue
		}
		if !now.Before(e.until) {
			delete(l.entries, k)
			continue
		}
		if e.attempts >= l.limit(k) {
			return false, int(e.until.Sub(now).Seconds()) + 1
		}
	}
	for _, k := range keys {
		e := l.entries[k]
		if e == nil {
			e = &loginEntry{until: now.Add(l.window)}
			l.entries[k] = e
		}
		e.attempts++
	}
	return true, 0
}

// Success clears the per-user counters. Address counters only get their
// reservation back, so a valid account cannot be used to reset them.
func (l *LoginLimiter) Success(keys []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		e := l.entries[k]
		if e == nil {
			continue
		}
		e.attempts--
		if e.attempts <= 0 || !strings.HasPrefix(k, "ip:") {
			delete(l.entries, k)
		}
	}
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
