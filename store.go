package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxTokenExpiryDays = 3650
	MinTokenExpiryDays = 1
)

type UserRecord struct {
	Username       string                `json:"username"`
	Name           string                `json:"name,omitempty"` // Google profile display name
	PasswordHash   string                `json:"passwordHash"`
	Email          string                `json:"email,omitempty"`
	Admin          bool                  `json:"admin,omitempty"`
	BasicStatsOnly bool                  `json:"basicStatsOnly,omitempty"`
	LastLoginAt    *time.Time            `json:"lastLoginAt,omitempty"`
	LastAccessAt   *time.Time            `json:"lastAccessAt,omitempty"`
	Stats          map[string]DailyStats `json:"stats,omitempty"`
	CreatedAt      time.Time             `json:"createdAt"`
	UpdatedAt      time.Time             `json:"updatedAt"`
}

type TokenRecord struct {
	ID         string     `json:"id"`
	Owner      string     `json:"owner"`
	Label      string     `json:"label"`
	TokenHash  string     `json:"tokenHash"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
	ReplacedBy string     `json:"replacedBy,omitempty"`
}

type State struct {
	Version  int             `json:"version"`
	Users    []UserRecord    `json:"users,omitempty"`
	Tokens   []TokenRecord   `json:"tokens"`
	Sessions []SessionRecord `json:"sessions,omitempty"`
}

type Store struct {
	mu       sync.Mutex
	path     string
	state    State
	dirty    bool
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func LoadStore(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("empty state path")
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	s := &Store{path: path, state: State{Version: 1}, stopCh: make(chan struct{})}
	raw, err := os.ReadFile(path)
	if err == nil {
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &s.state); err != nil {
				return nil, fmt.Errorf("parse state: %w", err)
			}
		}
		if s.state.Version == 0 {
			s.state.Version = 1
		}
		seenEmails := make(map[string]string)
		emailsChanged := false
		for i := range s.state.Users {
			u := &s.state.Users[i]
			if _, err := validateUsername(u.Username); err != nil {
				return nil, fmt.Errorf("invalid user in state: %w", err)
			}
			// OAuth-only accounts may exist before onboarding without a password.
			if u.PasswordHash != "" {
				if _, err := parsePHC(u.PasswordHash); err != nil {
					return nil, fmt.Errorf("invalid password hash for user %q: %w", u.Username, err)
				}
			}
			email := strings.ToLower(strings.TrimSpace(u.Email))
			if email != u.Email {
				u.Email = email
				emailsChanged = true
			}
			if email != "" {
				if prev, dup := seenEmails[email]; dup {
					return nil, fmt.Errorf("duplicate email for users %q and %q", prev, u.Username)
				}
				seenEmails[email] = u.Username
			}
		}
		if emailsChanged {
			s.dirty = true
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	s.wg.Add(1)
	go s.persistenceLoop()
	return s, nil
}

func (s *Store) persistenceLoop() {
	defer s.wg.Done()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-t.C:
			s.mu.Lock()
			if s.dirty {
				_ = s.saveLocked()
				s.dirty = false
			}
			s.mu.Unlock()
		}
	}
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := s.path + ".tmp." + hex.EncodeToString(rnd[:])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	ok = true
	s.dirty = false
	return nil
}

func (s *Store) Close() error {
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirty {
		return s.saveLocked()
	}
	return nil
}

func (s *Store) userIndexLocked(username string) int {
	for i := range s.state.Users {
		if s.state.Users[i].Username == username {
			return i
		}
	}
	return -1
}

func (s *Store) usernameTakenLocked(username string, except int) bool {
	for i := range s.state.Users {
		if i != except && strings.EqualFold(s.state.Users[i].Username, username) {
			return true
		}
	}
	return false
}

func (s *Store) BootstrapUsers(admins map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(admins) == 0 {
		return errors.New("no users configured")
	}
	now := time.Now().UTC().Truncate(time.Second)
	changed := false
	if len(s.state.Users) == 0 {
		names := make([]string, 0, len(admins))
		for name := range admins {
			names = append(names, name)
		}
		sort.Strings(names)
		users := make([]UserRecord, 0, len(names))
		seen := make(map[string]bool, len(names))
		for _, rawName := range names {
			name, err := validateUsername(rawName)
			if err != nil {
				return err
			}
			key := strings.ToLower(name)
			if seen[key] {
				return errors.New("duplicate username in bootstrap configuration")
			}
			seen[key] = true
			phc := admins[rawName]
			if _, err := parsePHC(phc); err != nil {
				return fmt.Errorf("invalid password hash for user %q: %w", name, err)
			}
			users = append(users, UserRecord{Username: name, PasswordHash: phc, Admin: true, CreatedAt: now, UpdatedAt: now})
		}
		s.state.Users = users
		changed = true
	} else {
		// GATEWAY_ADMINS is the bootstrap owner list. Existing accounts keep
		// their own password hashes, but matching names are marked admin.
		for rawName := range admins {
			name, err := validateUsername(rawName)
			if err != nil {
				return err
			}
			for i := range s.state.Users {
				if strings.EqualFold(s.state.Users[i].Username, name) && !s.state.Users[i].Admin {
					s.state.Users[i].Admin = true
					s.state.Users[i].UpdatedAt = now
					changed = true
				}
			}
		}
	}
	adminName := ""
	for _, u := range s.state.Users {
		if u.Admin {
			adminName = u.Username
			break
		}
	}
	if adminName == "" {
		return errors.New("no administrator account configured")
	}
	// Tokens created before per-user ownership existed belong to the admin.
	for i := range s.state.Tokens {
		if s.state.Tokens[i].Owner == "" {
			s.state.Tokens[i].Owner = adminName
			changed = true
		}
	}
	if changed {
		if err := s.saveLocked(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetUserPHC(username string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	if i < 0 {
		return "", false
	}
	return s.state.Users[i].PasswordHash, true
}

func (s *Store) UserHasPassword(username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	return i >= 0 && s.state.Users[i].PasswordHash != ""
}

func (s *Store) FindUserByEmail(email string) (UserRecord, bool) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return UserRecord{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Users {
		if strings.EqualFold(strings.TrimSpace(s.state.Users[i].Email), email) {
			return s.state.Users[i], true
		}
	}
	return UserRecord{}, false
}

func deriveUsernameFromEmail(email string) string {
	local := email
	if i := strings.LastIndex(local, "@"); i >= 0 {
		local = local[:i]
	}
	var b strings.Builder
	prevDash := false
	for _, r := range local {
		allowed := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if allowed {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	name := strings.Trim(b.String(), "._-")
	if name == "" {
		name = "user"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

func (s *Store) uniqueUsernameLocked(base string) string {
	if !s.usernameTakenLocked(base, -1) {
		return base
	}
	for n := 2; ; n++ {
		suffix := "-" + strconv.Itoa(n)
		prefix := base
		if max := 64 - len(suffix); len(prefix) > max {
			prefix = prefix[:max]
		}
		cand := prefix + suffix
		if !s.usernameTakenLocked(cand, -1) {
			return cand
		}
	}
}

// FindOrCreateOAuthUser links an existing account by email or creates a
// regular, passwordless account with a unique username derived from the email.
func (s *Store) FindOrCreateOAuthUser(email string) (UserRecord, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return UserRecord{}, false, errors.New("valid email required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Users {
		if strings.EqualFold(strings.TrimSpace(s.state.Users[i].Email), email) {
			return s.state.Users[i], false, nil
		}
	}
	name := s.uniqueUsernameLocked(deriveUsernameFromEmail(email))
	now := time.Now().UTC().Truncate(time.Second)
	rec := UserRecord{Username: name, Email: email, CreatedAt: now, UpdatedAt: now}
	s.state.Users = append(s.state.Users, rec)
	if err := s.saveLocked(); err != nil {
		s.state.Users = s.state.Users[:len(s.state.Users)-1]
		return UserRecord{}, false, err
	}
	return rec, true, nil
}

func (s *Store) UserEmail(username string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.userIndexLocked(username); i >= 0 {
		return s.state.Users[i].Email
	}
	return ""
}

func (s *Store) UserDisplayName(username string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.userIndexLocked(username); i >= 0 && s.state.Users[i].Name != "" {
		return s.state.Users[i].Name
	}
	return username
}

func (s *Store) SetDisplayName(username, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 100 || strings.ContainsAny(name, "\x00\r\n") {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	if i < 0 || s.state.Users[i].Name == name {
		return nil
	}
	s.state.Users[i].Name = name
	s.state.Users[i].UpdatedAt = time.Now().UTC().Truncate(time.Second)
	s.dirty = true
	return nil
}

func (s *Store) IsAdmin(username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	return i >= 0 && s.state.Users[i].Admin
}

func (s *Store) ListUsers() []UserRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]UserRecord, len(s.state.Users))
	copy(out, s.state.Users)
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Username) < strings.ToLower(out[j].Username)
	})
	return out
}

func (s *Store) CreateUser(username, phc string) (UserRecord, error) {
	name, err := validateUsername(username)
	if err != nil {
		return UserRecord{}, err
	}
	if _, err := parsePHC(phc); err != nil {
		return UserRecord{}, errors.New("invalid password hash")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usernameTakenLocked(name, -1) {
		return UserRecord{}, errors.New("username already exists")
	}
	now := time.Now().UTC().Truncate(time.Second)
	rec := UserRecord{Username: name, PasswordHash: phc, CreatedAt: now, UpdatedAt: now}
	s.state.Users = append(s.state.Users, rec)
	if err := s.saveLocked(); err != nil {
		s.state.Users = s.state.Users[:len(s.state.Users)-1]
		return UserRecord{}, err
	}
	return rec, nil
}

func (s *Store) UpdateUser(oldUsername, newUsername, newPHC string) (UserRecord, error) {
	newName, err := validateUsername(newUsername)
	if err != nil {
		return UserRecord{}, err
	}
	if newPHC != "" {
		if _, err := parsePHC(newPHC); err != nil {
			return UserRecord{}, errors.New("invalid password hash")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.userIndexLocked(strings.TrimSpace(oldUsername))
	if idx < 0 {
		return UserRecord{}, errors.New("user not found")
	}
	if s.usernameTakenLocked(newName, idx) {
		return UserRecord{}, errors.New("username already exists")
	}
	old := s.state.Users[idx]
	oldTokens := append([]TokenRecord(nil), s.state.Tokens...)
	updated := old
	updated.Username = newName
	if newPHC != "" {
		updated.PasswordHash = newPHC
	}
	updated.UpdatedAt = time.Now().UTC().Truncate(time.Second)
	s.state.Users[idx] = updated
	if newName != old.Username {
		for i := range s.state.Tokens {
			if s.state.Tokens[i].Owner == old.Username {
				s.state.Tokens[i].Owner = newName
			}
		}
	}
	if err := s.saveLocked(); err != nil {
		s.state.Users[idx] = old
		s.state.Tokens = oldTokens
		return UserRecord{}, err
	}
	return updated, nil
}

func (s *Store) DeleteUser(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.userIndexLocked(strings.TrimSpace(username))
	if idx < 0 {
		return errors.New("user not found")
	}
	if len(s.state.Users) <= 1 {
		return errors.New("cannot delete the last user")
	}
	if s.state.Users[idx].Admin {
		adminCount := 0
		for _, u := range s.state.Users {
			if u.Admin {
				adminCount++
			}
		}
		if adminCount <= 1 {
			return errors.New("cannot delete the last administrator")
		}
	}
	removed := s.state.Users[idx]
	oldTokens := append([]TokenRecord(nil), s.state.Tokens...)
	now := time.Now().UTC().Truncate(time.Second)
	for i := range s.state.Tokens {
		if s.state.Tokens[i].Owner == removed.Username && s.state.Tokens[i].RevokedAt == nil {
			t := now
			s.state.Tokens[i].RevokedAt = &t
		}
	}
	s.state.Users = append(s.state.Users[:idx], s.state.Users[idx+1:]...)
	if err := s.saveLocked(); err != nil {
		// Restore the removed record and token state on persistence failure.
		rest := append([]UserRecord{removed}, s.state.Users[idx:]...)
		s.state.Users = append(s.state.Users[:idx], rest...)
		s.state.Tokens = oldTokens
		return err
	}
	return nil
}

func validateUsername(username string) (string, error) {
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 64 {
		return "", errors.New("username must be 1 to 64 characters")
	}
	for _, r := range username {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			continue
		}
		return "", errors.New("username may use only letters, digits, dot, underscore and hyphen")
	}
	return username, nil
}

func validateNewPassword(password string) error {
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len(password) > 1024 {
		return errors.New("password must be at most 1024 characters")
	}
	return nil
}

func validateLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return "", errors.New("device label is required")
	}
	if !utf8.ValidString(label) || utf8.RuneCountInString(label) > 80 {
		return "", errors.New("device label must be at most 80 characters")
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return "", errors.New("device label must not contain control characters")
		}
	}
	return label, nil
}

func validateExpiryDays(days int) error {
	if days < MinTokenExpiryDays || days > MaxTokenExpiryDays {
		return fmt.Errorf("expiry must be between %d and %d days", MinTokenExpiryDays, MaxTokenExpiryDays)
	}
	return nil
}

func newTokenMaterial() (id string, secret string, hash string, err error) {
	idBytes := make([]byte, 8)
	if _, err = rand.Read(idBytes); err != nil {
		return
	}
	id = hex.EncodeToString(idBytes)
	secretBytes := make([]byte, 32)
	if _, err = rand.Read(secretBytes); err != nil {
		return
	}
	secret = base64.RawURLEncoding.EncodeToString(secretBytes)
	hash = sha256Token(secret)
	return
}

func (s *Store) CreateToken(owner, label string, expiryDays int) (TokenRecord, string, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return TokenRecord{}, "", errors.New("token owner is required")
	}
	label, err := validateLabel(label)
	if err != nil {
		return TokenRecord{}, "", err
	}
	if err := validateExpiryDays(expiryDays); err != nil {
		return TokenRecord{}, "", err
	}
	id, secret, hash, err := newTokenMaterial()
	if err != nil {
		return TokenRecord{}, "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	rec := TokenRecord{
		ID:        id,
		Owner:     owner,
		Label:     label,
		TokenHash: hash,
		CreatedAt: now,
		ExpiresAt: now.AddDate(0, 0, expiryDays),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Tokens = append(s.state.Tokens, rec)
	if err := s.saveLocked(); err != nil {
		s.state.Tokens = s.state.Tokens[:len(s.state.Tokens)-1]
		return TokenRecord{}, "", err
	}
	return rec, secret, nil
}

func (s *Store) RevokeToken(owner, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	for i := range s.state.Tokens {
		if s.state.Tokens[i].ID == id && s.state.Tokens[i].Owner == owner {
			if s.state.Tokens[i].RevokedAt == nil {
				s.state.Tokens[i].RevokedAt = &now
				return s.saveLocked()
			}
			return nil
		}
	}
	return errors.New("token not found")
}

func (s *Store) ReplaceToken(owner, oldID string, expiryDays int) (TokenRecord, string, error) {
	if err := validateExpiryDays(expiryDays); err != nil {
		return TokenRecord{}, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	index := -1
	for i := range s.state.Tokens {
		if s.state.Tokens[i].ID == oldID && s.state.Tokens[i].Owner == owner {
			index = i
			break
		}
	}
	if index < 0 {
		return TokenRecord{}, "", errors.New("token not found")
	}
	old := &s.state.Tokens[index]
	if old.RevokedAt != nil {
		return TokenRecord{}, "", errors.New("token is already revoked")
	}
	id, secret, hash, err := newTokenMaterial()
	if err != nil {
		return TokenRecord{}, "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	rec := TokenRecord{
		ID:        id,
		Owner:     owner,
		Label:     old.Label,
		TokenHash: hash,
		CreatedAt: now,
		ExpiresAt: now.AddDate(0, 0, expiryDays),
	}
	old.RevokedAt = &now
	old.ReplacedBy = rec.ID
	s.state.Tokens = append(s.state.Tokens, rec)
	// Keep slice append even if save fails; restore on error.
	if err := s.saveLocked(); err != nil {
		s.state.Tokens = s.state.Tokens[:len(s.state.Tokens)-1]
		old.RevokedAt = nil
		old.ReplacedBy = ""
		return TokenRecord{}, "", err
	}
	return rec, secret, nil
}

type TokenStatus int

const (
	TokenInvalid TokenStatus = iota
	TokenActive
	TokenExpired
	TokenRevoked
)

func validateTokenSyntax(secret string) bool {
	if len(secret) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(decoded) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(decoded) == secret
}

// ValidateAndUse validates a token secret, updates LastUsedAt in memory for
// active tokens, and returns a copy of the record plus its status.
func (s *Store) ValidateAndUse(secret string, now time.Time) (TokenRecord, TokenStatus) {
	if !validateTokenSyntax(secret) {
		return TokenRecord{}, TokenInvalid
	}
	hash := sha256Token(secret)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Tokens {
		rec := &s.state.Tokens[i]
		if !constantTimeEqual(rec.TokenHash, hash) {
			continue
		}
		cp := *rec
		if rec.RevokedAt != nil {
			return cp, TokenRevoked
		}
		if !now.Before(rec.ExpiresAt) {
			return cp, TokenExpired
		}
		used := now.UTC().Truncate(time.Second)
		rec.LastUsedAt = &used
		cp.LastUsedAt = &used
		s.dirty = true
		return cp, TokenActive
	}
	return TokenRecord{}, TokenInvalid
}

func (s *Store) ListTokens(owner string) []TokenRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]TokenRecord, 0, len(s.state.Tokens))
	for i := range s.state.Tokens {
		if s.state.Tokens[i].Owner == owner {
			out = append(out, s.state.Tokens[i])
		}
	}
	// newest first
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (s *Store) ListAllTokens() []TokenRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]TokenRecord, len(s.state.Tokens))
	copy(out, s.state.Tokens)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// SaveNow flushes dirty metadata (used by tests and shutdown).
func (s *Store) SaveNow() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}
