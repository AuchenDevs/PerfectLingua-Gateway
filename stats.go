package main

import (
	"fmt"
	"regexp"
	"sort"
	"time"
)

type DailyStats struct {
	Checks     int            `json:"checks,omitempty"`
	Words      int            `json:"words,omitempty"`
	Errors     int            `json:"errors,omitempty"`
	RuleCounts map[string]int `json:"ruleCounts,omitempty"`
}

type RuleCount struct {
	Rule  string `json:"rule"`
	Count int    `json:"count"`
}

type DayStat struct {
	Date   string `json:"date"`
	Words  int    `json:"words"`
	Errors int    `json:"errors"`
	Checks int    `json:"checks"`
}

type StatsSummary struct {
	Detailed    bool        `json:"detailed"`
	TotalWords  int         `json:"totalWords"`
	TotalErrors int         `json:"totalErrors"`
	TotalChecks int         `json:"totalChecks"`
	TopMistakes []RuleCount `json:"topMistakes"`
	Days        []DayStat   `json:"days"`
}

var wordRe = regexp.MustCompile(`[\p{L}\p{N}]+(?:['’\-][\p{L}\p{N}]+)*`)

func countWords(text string) int {
	return len(wordRe.FindAllStringIndex(text, -1))
}

func (s *Store) MarkLogin(username string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	if i < 0 {
		return
	}
	t := now.UTC().Truncate(time.Second)
	s.state.Users[i].LastLoginAt = &t
	s.state.Users[i].LastAccessAt = &t
	s.dirty = true
}

func (s *Store) TouchAccess(username string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	if i < 0 {
		return
	}
	t := now.UTC().Truncate(time.Second)
	last := s.state.Users[i].LastAccessAt
	if last == nil || t.Sub(*last) >= 30*time.Second {
		s.state.Users[i].LastAccessAt = &t
		s.dirty = true
	}
}

func (s *Store) RecordStats(username string, words, errors int, ruleIDs []string, now time.Time) {
	if words < 0 {
		words = 0
	}
	if errors < 0 {
		errors = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	if i < 0 {
		return
	}
	u := &s.state.Users[i]
	if u.Stats == nil {
		u.Stats = make(map[string]DailyStats)
	}
	key := now.UTC().Format("2006-01-02")
	day := u.Stats[key]
	day.Checks++
	day.Words += words
	day.Errors += errors
	if !u.BasicStatsOnly && len(ruleIDs) > 0 {
		if day.RuleCounts == nil {
			day.RuleCounts = make(map[string]int)
		}
		for _, id := range ruleIDs {
			if id != "" {
				day.RuleCounts[id]++
			}
		}
	}
	u.Stats[key] = day
	s.dirty = true
}

func (s *Store) SetBasicStatsOnly(username string, basicOnly bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	if i < 0 {
		return nil
	}
	old := s.state.Users[i]
	oldStats := make(map[string]DailyStats, len(old.Stats))
	for k, v := range old.Stats {
		cp := v
		if v.RuleCounts != nil {
			cp.RuleCounts = make(map[string]int, len(v.RuleCounts))
			for rk, rv := range v.RuleCounts {
				cp.RuleCounts[rk] = rv
			}
		}
		oldStats[k] = cp
	}
	s.state.Users[i].BasicStatsOnly = basicOnly
	s.state.Users[i].UpdatedAt = time.Now().UTC().Truncate(time.Second)
	if basicOnly {
		for key, day := range s.state.Users[i].Stats {
			if len(day.RuleCounts) > 0 {
				day.RuleCounts = nil
				s.state.Users[i].Stats[key] = day
			}
		}
	}
	if err := s.saveLocked(); err != nil {
		s.state.Users[i] = old
		s.state.Users[i].Stats = oldStats
		return err
	}
	return nil
}

func summarizeStats(detailed bool, totals map[string]DailyStats, days int, now time.Time) StatsSummary {
	sum := StatsSummary{
		Detailed:    detailed,
		TopMistakes: []RuleCount{},
		Days:        make([]DayStat, 0, days),
	}
	rules := make(map[string]int)
	for _, day := range totals {
		sum.TotalWords += day.Words
		sum.TotalErrors += day.Errors
		sum.TotalChecks += day.Checks
		if detailed {
			for rule, count := range day.RuleCounts {
				rules[rule] += count
			}
		}
	}
	for rule, count := range rules {
		sum.TopMistakes = append(sum.TopMistakes, RuleCount{Rule: rule, Count: count})
	}
	sort.Slice(sum.TopMistakes, func(i, j int) bool {
		if sum.TopMistakes[i].Count != sum.TopMistakes[j].Count {
			return sum.TopMistakes[i].Count > sum.TopMistakes[j].Count
		}
		return sum.TopMistakes[i].Rule < sum.TopMistakes[j].Rule
	})
	if len(sum.TopMistakes) > 8 {
		sum.TopMistakes = sum.TopMistakes[:8]
	}
	today := now.UTC()
	for i := days - 1; i >= 0; i-- {
		date := today.AddDate(0, 0, -i).Format("2006-01-02")
		day := totals[date]
		sum.Days = append(sum.Days, DayStat{Date: date, Words: day.Words, Errors: day.Errors, Checks: day.Checks})
	}
	return sum
}

func (s *Store) IsBasicStatsOnly(username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	return i >= 0 && s.state.Users[i].BasicStatsOnly
}

func (s *Store) UserStatsSummary(username string, days int, now time.Time) StatsSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.userIndexLocked(username)
	if i < 0 {
		return summarizeStats(true, nil, days, now)
	}
	u := s.state.Users[i]
	return summarizeStats(!u.BasicStatsOnly, u.Stats, days, now)
}

func (s *Store) GlobalStatsSummary(days int, now time.Time) StatsSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := make(map[string]DailyStats)
	detailed := false
	for _, u := range s.state.Users {
		if !u.BasicStatsOnly {
			detailed = true
		}
		for key, day := range u.Stats {
			agg := all[key]
			agg.Checks += day.Checks
			agg.Words += day.Words
			agg.Errors += day.Errors
			if !u.BasicStatsOnly && len(day.RuleCounts) > 0 {
				if agg.RuleCounts == nil {
					agg.RuleCounts = make(map[string]int)
				}
				for rule, count := range day.RuleCounts {
					agg.RuleCounts[rule] += count
				}
			}
			all[key] = agg
		}
	}
	return summarizeStats(detailed, all, days, now)
}

func statsIntro(lang string, st StatsSummary) string {
	if st.TotalChecks == 0 && st.TotalWords == 0 && st.TotalErrors == 0 {
		return ""
	}
	switch lang {
	case "ca":
		return fmt.Sprintf("Has comprovat %d paraules en %d comprovacions i has trobat %d errors.", st.TotalWords, st.TotalChecks, st.TotalErrors)
	case "es":
		return fmt.Sprintf("Has comprobado %d palabras en %d comprobaciones y has encontrado %d errores.", st.TotalWords, st.TotalChecks, st.TotalErrors)
	default:
		return fmt.Sprintf("You checked %d words in %d checks and found %d mistakes.", st.TotalWords, st.TotalChecks, st.TotalErrors)
	}
}
