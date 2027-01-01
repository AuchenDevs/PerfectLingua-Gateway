package main

import (
	"sync"
	"time"
)

// flash carries a result across the redirect that follows a form post, so that
// reloading the page does not repeat the action. Secrets shown once (token URLs,
// generated passwords) live here in memory until the next page view.
type flash struct {
	Notice            string
	Error             string
	TokenURL          string
	TokenLabel        string
	GeneratedUsername string
	GeneratedPassword string
	expires           time.Time
}

type flashStore struct {
	mu sync.Mutex
	m  map[string]flash
}

func (s *Server) setFlash(sess *Session, f flash) { s.putFlash(sess.ID, f) }

func (s *Server) takeFlash(sess *Session) flash { return s.popFlash(sess.ID, true) }

// linkKey marks a session that has just confirmed its password and may attach a
// Google account. Without it, a stolen session could add a second way in that
// outlives a password change.
func linkKey(sess *Session) string { return "link:" + sess.ID }

func (s *Server) putFlash(key string, f flash) {
	now := time.Now()
	f.expires = now.Add(5 * time.Minute)
	s.flashes.mu.Lock()
	defer s.flashes.mu.Unlock()
	for id, old := range s.flashes.m {
		if now.After(old.expires) {
			delete(s.flashes.m, id)
		}
	}
	s.flashes.m[key] = f
}

// popFlash returns the live entry for key, whose expiry is zero if there is none.
func (s *Server) popFlash(key string, remove bool) flash {
	s.flashes.mu.Lock()
	defer s.flashes.mu.Unlock()
	f := s.flashes.m[key]
	if remove {
		delete(s.flashes.m, key)
	}
	if time.Now().After(f.expires) {
		return flash{}
	}
	return f
}
