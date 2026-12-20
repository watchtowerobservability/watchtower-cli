package ascode

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// What `wtctl status` adds to the plan and what `export --since` selects by: the recorded applies
// and the open config_drift conditions.

// applyPages walks the applies newest first until visit returns false.
func (c *Client) applyPages(ctx context.Context, visit func(map[string]any) bool) error {
	cursor := ""
	for {
		var page struct {
			Data       []map[string]any `json:"data"`
			NextCursor *string          `json:"next_cursor"`
		}
		q := "applies?limit=100"
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		if err := c.do(ctx, http.MethodGet, q, nil, &page); err != nil {
			return err
		}
		for _, a := range page.Data {
			if !visit(a) {
				return nil
			}
		}
		if page.NextCursor == nil || *page.NextCursor == "" {
			return nil
		}
		cursor = *page.NextCursor
	}
}

// applyState is the status of a listed apply; a server that does not report one (before the
// server-side apply) only knows whether it was rolled back.
func applyState(a map[string]any) string {
	if s, _ := a["status"].(string); s != "" {
		return s
	}
	if a["rolled_back_at"] != nil {
		return "rolled_back"
	}
	return "recorded"
}

// driftKeys are the keys of the open config_drift conditions, `config_drift:<collection>/<id>`
// without the prefix: managed objects edited outside their config since the last apply of them.
func (c *Client) driftKeys(ctx context.Context) ([]string, error) {
	var keys []string
	cursor := ""
	for {
		var page struct {
			Data []struct {
				Key string `json:"key"`
			} `json:"data"`
			NextCursor *string `json:"next_cursor"`
		}
		q := "conditions?kind=config_drift&state=open&limit=200"
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		if err := c.do(ctx, http.MethodGet, q, nil, &page); err != nil {
			return nil, err
		}
		for _, d := range page.Data {
			if k, ok := strings.CutPrefix(d.Key, "config_drift:"); ok {
				keys = append(keys, k)
			}
		}
		if page.NextCursor == nil || *page.NextCursor == "" {
			return keys, nil
		}
		cursor = *page.NextCursor
	}
}

// LastApply is the newest recorded apply of the project.
type LastApply struct {
	ID        string `json:"id"`
	Commit    string `json:"commit"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
	AgeS      int64  `json:"age_s"`
}

// ProjectStatus is the part of `wtctl status` that needs no manifest files.
type ProjectStatus struct {
	Project   string     `json:"project"`
	LastApply *LastApply `json:"last_apply"` // null: nothing was ever applied
	// Drift is the number of open config_drift conditions; DriftWatched says whether the project
	// turned the built-in condition on (off = the count is 0 because nothing looks).
	Drift        int  `json:"drift"`
	DriftWatched bool `json:"drift_watched"`
	// RateLimit is filled by the caller from the CLI's own counter file (ReadRateHits).
	RateLimit RateHits `json:"rate_limit_hits_24h"`
	// Notes say what could not be read (a key without the scope): the rest is still shown.
	Notes []string `json:"notes,omitempty"`
}

// Status reads the last apply and the open drift. A part the key may not read becomes a note.
func (c *Client) Status(ctx context.Context) ProjectStatus {
	st := ProjectStatus{Project: c.Project}
	rows, err := c.Applies(ctx, 1)
	switch {
	case err != nil:
		st.Notes = append(st.Notes, "last apply: "+err.Error())
	case len(rows) > 0:
		a := rows[0]
		la := &LastApply{Status: applyState(a)}
		la.ID, _ = a["id"].(string)
		la.Commit, _ = a["commit"].(string)
		la.CreatedAt, _ = a["created_at"].(string)
		if t, err := time.Parse(time.RFC3339, la.CreatedAt); err == nil {
			la.AgeS = max(int64(c.clock().Sub(t)/time.Second), 0)
		}
		st.LastApply = la
	}
	if keys, err := c.driftKeys(ctx); err != nil {
		st.Notes = append(st.Notes, "config drift: "+err.Error())
	} else {
		st.Drift = len(keys)
	}
	var built struct {
		Data []struct {
			Key     string `json:"key"`
			Enabled bool   `json:"enabled"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "builtin-conditions", nil, &built); err == nil {
		for _, b := range built.Data {
			st.DriftWatched = st.DriftWatched || b.Key == "config_drift" && b.Enabled
		}
	}
	return st
}

// Age renders seconds as the largest whole unit: 42s, 5m, 3h, 12d.
func Age(s int64) string {
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm", s/60)
	case s < 86400:
		return fmt.Sprintf("%dh", s/3600)
	}
	return fmt.Sprintf("%dd", s/86400)
}

// Text renders the status for a terminal.
func (s ProjectStatus) Text() string {
	var sb strings.Builder
	if a := s.LastApply; a != nil {
		commit := a.Commit
		if commit == "" {
			commit = "-"
		}
		fmt.Fprintf(&sb, "last apply   %s  commit %s  %s ago  %s\n", a.ID, commit, Age(a.AgeS), a.Status)
	} else {
		sb.WriteString("last apply   none recorded\n")
	}
	fmt.Fprintf(&sb, "config drift %d open", s.Drift)
	if !s.DriftWatched {
		sb.WriteString(" (the config_drift condition is off: PUT builtin-conditions/config_drift {\"enabled\": true})")
	}
	sb.WriteString("\n")
	fmt.Fprintf(&sb, "rate limit   %d hit(s) in the last 24 h", s.RateLimit.Count)
	if s.RateLimit.Last != nil {
		sb.WriteString(", last " + s.RateLimit.Last.Format(time.RFC3339))
	}
	sb.WriteString(" (this machine's wtctl)\n")
	for _, n := range s.Notes {
		sb.WriteString("note: " + n + "\n")
	}
	return sb.String()
}

// Since is what `export --since <apply-id>` found.
type Since struct {
	Applies int      // applies recorded after the named one (rolled-back ones not counted)
	Edited  int      // objects changed outside any later apply (audit events: the console, a plain API call)
	Drifted int      // objects with an open config_drift condition
	Deleted []string // "Kind/id" deleted since: nothing to export
}

func auditNoun(s string) string {
	s = strings.NewReplacer("-", "_", "/", "_").Replace(s)
	switch {
	case strings.HasSuffix(s, "ies"):
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss"):
		return s[:len(s)-1]
	}
	return s
}

var camelEdge = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// auditNames are the names an audit event may call the kind by, as its `target_type` or as the
// noun of its action (`alert_settings.updated`): the kind in snake case and its collection path,
// whole and last segment, singular and as written.
func auditNames(k *Kind) []string {
	rel := strings.TrimPrefix(strings.TrimPrefix(k.Path, "/v1/orgs/{org}/"), "/v1/")
	whole := strings.NewReplacer("-", "_", "/", "_").Replace(rel)
	return []string{strings.ToLower(camelEdge.ReplaceAllString(k.Name, "${1}_${2}")), auditNoun(rel), auditNoun(rel[strings.LastIndex(rel, "/")+1:]), whole}
}

// kindsByAudit maps every audit name to its kinds; kindByPath a collection path to its first kind.
func kindsByAudit() (byName map[string][]*Kind, byPath map[string]*Kind) {
	byName, byPath = map[string][]*Kind{}, map[string]*Kind{}
	for _, k := range Kinds {
		if byPath[k.Path] == nil {
			byPath[k.Path] = k
		}
		for _, n := range auditNames(k) {
			if !slices.Contains(byName[n], k) {
				byName[n] = append(byName[n], k)
			}
		}
	}
	return byName, byPath
}

// sinceKey names an object across applies, audit events and Export: "Kind/<id or name>", and
// "Kind/" for a document of the project (routing, a settings singleton).
func sinceKey(k *Kind, id string) string {
	if k.Singleton {
		return k.Name + "/"
	}
	return k.Name + "/" + id
}

// auditEvent is one audit event of the project.
type auditEvent struct {
	Action     string `json:"action"`
	TargetType string `json:"target_type"`
	TargetID   string `json:"target_id"`
	ActorType  string `json:"actor_type"`
	ActorID    string `json:"actor_id"`
	At         string `json:"at"`
	Metadata   struct {
		ApplyID string `json:"apply_id"`
	} `json:"metadata"`
}

// auditSince reads the project's audit events from `from` on, oldest first.
func (c *Client) auditSince(ctx context.Context, from string) ([]auditEvent, error) {
	var all []auditEvent
	cursor := ""
	for {
		var page struct {
			Data       []auditEvent `json:"data"`
			NextCursor *string      `json:"next_cursor"`
		}
		q := "audit-events?limit=200&from=" + url.QueryEscape(from)
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		if err := c.do(ctx, http.MethodGet, q, nil, &page); err != nil {
			return nil, fmt.Errorf("export --since reads the project's audit events (GET audit-events?from=, a key with audit read; an older server does not take from=): %w", err)
		}
		all = append(all, page.Data...)
		if page.NextCursor == nil || *page.NextCursor == "" {
			slices.Reverse(all) // the API lists newest first
			return all, nil
		}
		cursor = *page.NextCursor
	}
}

// applyGap is how long an apply may pause between two of its writes (it waits out a rate limit for
// up to RetryCLIMax per call). On a server that does not say when an apply ended, a write by the
// apply's actor later than this after its previous one is no longer the apply's.
const applyGap = RetryCLIMax + 5*time.Minute

// applyWindow is what one recorded apply wrote: audit events of its actor on these objects, from
// its start on, are the apply's own writes and not edits.
type applyWindow struct {
	actor string          // "type:id"; "" = anyone (the restores of a rollback run as its caller)
	start time.Time       // events before it are not this apply's
	last  time.Time       // its newest write so far (the events come oldest first)
	end   time.Time       // when it ended, if the server says so
	keys  map[string]bool // sinceKey of its objects
	names map[string]bool // their ids and names, whatever kind an event calls them
}

// resolveObject maps a recorded write (the request path below the project, split at its last
// slash into kind and id) to the kind and the object: a document of the project (`redaction` +
// `detectors`, “ + `alert-settings`), an item of a collection (`monitors` + `mon_1`,
// `catalog/services` + `checkout`), or a document of an item (`services/checkout` + `settings`).
func resolveObject(kind, id string) (*Kind, string) {
	full := strings.Trim(kind+"/"+id, "/")
	var best *Kind
	for _, k := range Kinds {
		if k.Org {
			continue
		}
		if k.Singleton && k.Path == full {
			return k, ""
		}
		if !k.Singleton && strings.HasPrefix(full, k.Path+"/") && (best == nil || len(k.Path) > len(best.Path)) {
			best = k
		}
	}
	if best == nil {
		return nil, ""
	}
	name, _, _ := strings.Cut(full[len(best.Path)+1:], "/")
	return best, name
}

// newApplyWindow builds the apply's window from its list entry; keys also gets every object key.
func newApplyWindow(a map[string]any, start string, anyActor bool) *applyWindow {
	w := &applyWindow{keys: map[string]bool{}, names: map[string]bool{}}
	if !anyActor {
		w.actor, _ = a["actor"].(string)
	}
	w.start, _ = time.Parse(time.RFC3339, start)
	w.last = w.start
	for _, f := range []string{"ended_at", "finished_at"} {
		if v, _ := a[f].(string); v != "" {
			w.end, _ = time.Parse(time.RFC3339, v)
		}
	}
	objs, _ := a["objects"].([]any)
	for _, o := range objs {
		m, _ := o.(map[string]any)
		kind, _ := m["kind"].(string)
		id, _ := m["id"].(string)
		w.names[id] = true
		if k, name := resolveObject(kind, id); k != nil {
			w.keys[sinceKey(k, name)] = true
			w.names[name] = true
		}
	}
	delete(w.names, "")
	return w
}

// owns reports whether the event is one of the apply's own writes: by its actor, on one of its
// objects (the resolved keys, or the same id or name under whatever type the event uses), not
// before it began and not after it ended.
func (w *applyWindow) owns(e auditEvent, at time.Time, keys []string) bool {
	// the apply records its actor as `pat:<uuid>` while audit events carry the token's own id
	// (`pat_41ds…`): only the type is comparable; the time window and the objects do the rest
	if t, _, _ := strings.Cut(w.actor, ":"); t != "" && e.ActorType != t {
		return false
	}
	hit := w.names[e.TargetID]
	for _, k := range keys {
		hit = hit || w.keys[k]
	}
	// the event of a write is recorded just before the apply's own row: a second of slack at the start
	if !hit || at.IsZero() || at.Before(w.start.Add(-time.Second)) {
		return false
	}
	if !w.end.IsZero() {
		return !at.After(w.end.Add(time.Second))
	}
	if at.Sub(w.last) > applyGap {
		return false
	}
	w.last = at
	return true
}

// ExportSince exports only the objects changed since the apply: those written by a later apply
// that was not rolled back, those the project's audit events show a write for that no apply made
// (an edit in the console or by a plain API call), and those with an open config_drift condition.
// A write is an apply's own when its audit event names that apply or a later one
// (`metadata.apply_id`, feature `audit_apply_id`); any other write is an edit, whoever made it. A
// server without the feature is read by time: the apply's actor, on the apply's objects, while the
// apply ran. Objects deleted since are
// named, not exported.
func (c *Client) ExportSince(ctx context.Context, kinds []string, applyID string) ([]Doc, Since, error) {
	var info Since
	byName, _ := kindsByAudit()
	only, deleted := map[string]bool{}, map[string]bool{}
	var windows []*applyWindow
	from := ""
	applyIDs := map[string]bool{} // the named apply and every later one
	err := c.applyPages(ctx, func(a map[string]any) bool {
		if id, _ := a["id"].(string); id != "" {
			applyIDs[id] = true
		}
		created, _ := a["created_at"].(string)
		w := newApplyWindow(a, created, false)
		windows = append(windows, w)
		if a["id"] == applyID {
			from = created
			return false
		}
		if back, _ := a["rolled_back_at"].(string); applyState(a) == "rolled_back" {
			if back != "" { // its restores put the objects back as they were: no edit either
				windows = append(windows, newApplyWindow(a, back, true))
			}
			return true
		}
		info.Applies++
		objs, _ := a["objects"].([]any)
		for _, o := range objs {
			m, _ := o.(map[string]any)
			kind, _ := m["kind"].(string)
			id, _ := m["id"].(string)
			k, name := resolveObject(kind, id)
			if k == nil {
				continue
			}
			// newest first: the newest write of an object decides whether it still exists
			if key := sinceKey(k, name); !only[key] && !deleted[key] {
				if m["method"] == http.MethodDelete {
					deleted[key] = true
				} else {
					only[key] = true
				}
			}
		}
		return true
	})
	if err != nil {
		return nil, info, err
	}
	if from == "" {
		return nil, info, fmt.Errorf("no apply %s in project %s (ids: wtctl history)", applyID, c.Project)
	}
	events, err := c.auditSince(ctx, from)
	if err != nil {
		return nil, info, err
	}
	// a server that stamps each write with its apply answers exactly; an older one is guessed from
	// actor, object and time
	stamped := c.HasFeature(ctx, "audit_apply_id")
	slices.Reverse(windows)   // oldest apply first, like the events
	gone := map[string]bool{} // key -> the newest edit of the object is its delete
	for _, e := range events {
		noun, verb, _ := strings.Cut(e.Action, ".")
		ks := byName[e.TargetType]
		if len(ks) == 0 || e.TargetType == "project" { // a settings document is audited on the project, named by the action
			ks = byName[noun]
		}
		keys := make([]string, 0, len(ks))
		for _, k := range ks {
			keys = append(keys, sinceKey(k, e.TargetID))
		}
		own := applyIDs[e.Metadata.ApplyID]
		if !stamped {
			at, _ := time.Parse(time.RFC3339, e.At)
			for _, w := range windows {
				own = own || w.owns(e, at, keys)
			}
		}
		if own {
			continue
		}
		for _, key := range keys {
			gone[key] = strings.Contains(verb, "delete") || strings.Contains(verb, "remove")
		}
	}
	var edited []string // found by audit events alone
	for key, del := range gone {
		switch {
		case only[key] || deleted[key]: // already known from a later apply
		case del:
			deleted[key] = true
		default:
			only[key] = true
			edited = append(edited, key)
		}
	}
	if keys, err := c.driftKeys(ctx); err == nil { // drift needs its own scope; the audit events already name these objects
		for _, dk := range keys {
			kind, id := "", dk
			if n := strings.LastIndex(dk, "/"); n >= 0 {
				kind, id = dk[:n], dk[n+1:]
			}
			if k, name := resolveObject(kind, id); k != nil && !only[sinceKey(k, name)] {
				only[sinceKey(k, name)] = true
				delete(deleted, sinceKey(k, name))
				info.Drifted++
			}
		}
	}
	for k := range deleted {
		info.Deleted = append(info.Deleted, k)
	}
	sort.Strings(info.Deleted)
	c.exportOnly, c.exportHit = only, map[string]bool{}
	docs, err := c.Export(ctx, kinds)
	for _, key := range edited { // an event may name something that is no object of these kinds (an alert)
		if c.exportHit[key] {
			info.Edited++
		}
	}
	c.exportOnly, c.exportHit = nil, nil
	return docs, info, err
}

// exported reports whether Export keeps the item: always without a filter, else when ExportSince
// found a write of it (by id, or by name for an object the API names in its path).
func (c *Client) exported(k *Kind, name string, it Item) bool {
	if c.exportOnly == nil {
		return true
	}
	for _, key := range []string{sinceKey(k, it.Ref), sinceKey(k, name)} {
		if c.exportOnly[key] {
			c.exportHit[key] = true
			return true
		}
	}
	return false
}
