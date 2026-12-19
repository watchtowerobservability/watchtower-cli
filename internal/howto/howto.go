// Package howto finds the setting, command or endpoint behind a symptom ("service is silent on
// purpose", "nobody paged") by token overlap with a static table. No network.
package howto

import (
	"sort"
	"strings"
)

// Entry is one thing a user may want to change.
type Entry struct {
	ID, Keys, Fix, Cmd, Doc string
}

func tokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	})
}

// Score counts query tokens found in the entry; an exact id match counts 5.
func Score(e Entry, query string) int {
	words := map[string]bool{}
	for _, w := range tokens(e.ID + " " + e.Keys) {
		words[w] = true
	}
	n := 0
	for _, q := range tokens(query) {
		switch {
		case q == e.ID:
			n += 5
		case words[q]:
			n += 2
		case len(q) > 3 && strings.Contains(e.Keys, q):
			n++ // prefix/inflection ("deployed", "paging")
		}
	}
	return n
}

// Find returns up to limit entries with a positive score, best first.
func Find(query string, limit int) []Entry {
	type hit struct {
		e Entry
		s int
	}
	var hits []hit
	for _, e := range Table {
		if s := Score(e, query); s > 0 {
			hits = append(hits, hit{e, s})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].s > hits[j].s })
	var out []Entry
	for i := 0; i < len(hits) && i < limit; i++ {
		out = append(out, hits[i].e)
	}
	return out
}
