package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The editor and the browser extension re-send the whole text every few
// seconds. checkTracker recognises those repeats so stats count what is new in
// a document instead of its full length on every check.
//
// It compares short edges of the text, held in memory only and never saved.
// ponytail: edge matching is a heuristic; replacing both ends of a text at once
// counts it as a new document.
const (
	edgeBytes     = 48
	docsPerSource = 8
	docIdle       = time.Hour
)

type checkedDoc struct {
	head, tail string
	words      int
	rules      map[string]int
	at         time.Time
}

func (d checkedDoc) sameAs(head, tail string) bool {
	return strings.HasPrefix(d.head, head) || strings.HasPrefix(head, d.head) ||
		strings.HasSuffix(d.tail, tail) || strings.HasSuffix(tail, d.tail)
}

type checkTracker struct {
	mu   sync.Mutex
	docs map[string][]checkedDoc
}

func newCheckTracker() *checkTracker {
	return &checkTracker{docs: make(map[string][]checkedDoc)}
}

// add returns the words and rule hits in text that source had not sent before.
func (t *checkTracker) add(source, text string, ruleIDs []string, now time.Time) (words int, newRules []string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, nil
	}
	head, tail := text[:min(edgeBytes, len(text))], text[max(0, len(text)-edgeBytes):]
	doc := checkedDoc{head: head, tail: tail, words: countWords(text), rules: make(map[string]int), at: now}
	for _, id := range ruleIDs {
		doc.rules[id]++
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.docs) > 1024 {
		for k, docs := range t.docs {
			if now.Sub(docs[len(docs)-1].at) > docIdle {
				delete(t.docs, k)
			}
		}
	}
	var prev checkedDoc
	docs := t.docs[source]
	for i, d := range docs {
		if now.Sub(d.at) <= docIdle && d.sameAs(head, tail) {
			prev = d
			docs = append(docs[:i], docs[i+1:]...)
			break
		}
	}
	for id, n := range doc.rules {
		for i := prev.rules[id]; i < n; i++ {
			newRules = append(newRules, id)
		}
	}
	words = max(0, doc.words-prev.words)
	doc.words = max(doc.words, prev.words)
	docs = append(docs, doc)
	if len(docs) > docsPerSource {
		docs = docs[1:]
	}
	t.docs[source] = docs
	return words, newRules
}

func (s *Server) recordCheck(username, source, text string, ruleIDs []string) {
	now := time.Now()
	words, rules := s.checks.add(source, text, ruleIDs, now)
	s.store.RecordStats(username, words, len(rules), rules, now)
}

// checkedText extracts the prose from a /v2/check request, which carries it
// either as text or as annotated data, in the query or in the form body.
func checkedText(rawQuery string, body []byte) string {
	for _, raw := range []string{string(body), rawQuery} {
		form, err := url.ParseQuery(raw)
		if err != nil {
			continue
		}
		if text := form.Get("text"); text != "" {
			return text
		}
		var data struct {
			Text       string `json:"text"`
			Annotation []struct {
				Text string `json:"text"`
			} `json:"annotation"`
		}
		if json.Unmarshal([]byte(form.Get("data")), &data) != nil {
			continue
		}
		var b strings.Builder
		b.WriteString(data.Text)
		for _, a := range data.Annotation {
			b.WriteString(a.Text)
		}
		if b.Len() > 0 {
			return b.String()
		}
	}
	return ""
}
