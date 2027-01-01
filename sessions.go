package main

import "time"

type SessionRecord struct {
	IDHash          string    `json:"idHash"`
	Username        string    `json:"username"`
	CSRF            string    `json:"csrf"`
	Expires         time.Time `json:"expires"`
	PendingPassword bool      `json:"pendingPassword,omitempty"`
}

func (s *Store) CreateSession(idHash, username, csrf string, expires time.Time) error {
	return s.createSession(idHash, username, csrf, expires, false)
}

func (s *Store) CreatePendingSession(idHash, username, csrf string, expires time.Time) error {
	return s.createSession(idHash, username, csrf, expires, true)
}

func (s *Store) createSession(idHash, username, csrf string, expires time.Time, pending bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	old := append([]SessionRecord(nil), s.state.Sessions...)
	kept := s.state.Sessions[:0]
	for _, rec := range s.state.Sessions {
		if now.Before(rec.Expires) {
			kept = append(kept, rec)
		}
	}
	s.state.Sessions = append(kept, SessionRecord{IDHash: idHash, Username: username, CSRF: csrf, Expires: expires.UTC().Truncate(time.Second), PendingPassword: pending})
	if err := s.saveLocked(); err != nil {
		s.state.Sessions = old
		return err
	}
	return nil
}

func (s *Store) GetSession(idHash string, now time.Time) (SessionRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, rec := range s.state.Sessions {
		if rec.IDHash != idHash {
			continue
		}
		if !now.Before(rec.Expires) {
			s.state.Sessions = append(s.state.Sessions[:i], s.state.Sessions[i+1:]...)
			_ = s.saveLocked()
			return SessionRecord{}, false
		}
		return rec, true
	}
	return SessionRecord{}, false
}

func (s *Store) DeleteSession(idHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, rec := range s.state.Sessions {
		if rec.IDHash == idHash {
			old := append([]SessionRecord(nil), s.state.Sessions...)
			s.state.Sessions = append(s.state.Sessions[:i], s.state.Sessions[i+1:]...)
			if err := s.saveLocked(); err != nil {
				s.state.Sessions = old
				return err
			}
			return nil
		}
	}
	return nil
}

func (s *Store) RenameUserSessions(oldUsername, newUsername string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := append([]SessionRecord(nil), s.state.Sessions...)
	changed := false
	for i := range s.state.Sessions {
		if s.state.Sessions[i].Username == oldUsername {
			s.state.Sessions[i].Username = newUsername
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := s.saveLocked(); err != nil {
		s.state.Sessions = old
		return err
	}
	return nil
}

func (s *Store) DeleteUserSessions(username, exceptIDHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := append([]SessionRecord(nil), s.state.Sessions...)
	out := s.state.Sessions[:0]
	for _, rec := range s.state.Sessions {
		if rec.Username == username && (exceptIDHash == "" || rec.IDHash != exceptIDHash) {
			continue
		}
		out = append(out, rec)
	}
	if len(out) == len(old) {
		return nil
	}
	s.state.Sessions = out
	if err := s.saveLocked(); err != nil {
		s.state.Sessions = old
		return err
	}
	return nil
}
