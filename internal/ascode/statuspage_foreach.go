package ascode

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// forEachPrefix marks a StatusPage route whose monitors come from tags (F16): its one matcher's
// value is `$forEach:<json tag selector>` until Plan lists the project's monitors.
const forEachPrefix = "$forEach:"

var pageTemplate = regexp.MustCompile(`\{\{\s*([^}]*?)\s*\}\}`)

// forEachRoute checks `forEach: {monitors: {tag: ...}}` and the component's templates, and
// returns the placeholder route for receiver.
func forEachRoute(fe map[string]any, templates []string, receiver string) (map[string]any, error) {
	tags, err := forEachTags(fe)
	if err != nil {
		return nil, err
	}
	for _, t := range templates {
		for _, m := range pageTemplate.FindAllStringSubmatch(t, -1) {
			if m[1] != "monitor.name" && !strings.HasPrefix(m[1], "monitor.tags.") {
				return nil, fmt.Errorf("forEach: unknown placeholder {{%s}} (use {{monitor.name}} or {{monitor.tags.<key>}})", m[1])
			}
		}
	}
	sel, _ := json.Marshal(tags)
	return map[string]any{"matchers": []any{map[string]any{"name": "monitor", "op": "eq", "value": forEachPrefix + string(sel)}},
		"receiver": receiver, "continue": true}, nil
}

// forEachTags reads the selector's tags: `tag: public`, `tag: [public, web]`, or `tag: {k: v}`
// (the tag `k:v`; also the key k=v of a heartbeat monitor's config.tags).
func forEachTags(fe map[string]any) ([]string, error) {
	for k := range fe {
		if k != "monitors" {
			return nil, fmt.Errorf("forEach: unknown key %q (allowed: monitors)", k)
		}
	}
	mon, ok := fe["monitors"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("forEach: needs monitors: {tag: <tag or list of tags>}")
	}
	for k := range mon {
		if k != "tag" {
			return nil, fmt.Errorf("forEach.monitors: unknown key %q (allowed: tag)", k)
		}
	}
	var tags []string
	switch t := mon["tag"].(type) {
	case string:
		if t != "" {
			tags = []string{t}
		}
	case []any:
		for _, v := range t {
			tags = append(tags, fmt.Sprint(v))
		}
	case map[string]any:
		for k, v := range t {
			tags = append(tags, k+":"+fmt.Sprint(v)) // `public: true` and `public: "true"` match the same tag
		}
		sort.Strings(tags)
	}
	if len(tags) == 0 {
		return nil, fmt.Errorf("forEach.monitors.tag: needs at least one tag")
	}
	return tags, nil
}

// tagFields are the two places a monitor carries tags: its `tags` list, and the `config.tags` map
// that MonitorDefaults sets on heartbeat monitors.
type tagFields struct{ list, config any }

// with returns f overlaid by what spec declares; a manifest that says nothing about tags keeps the live ones.
func (f tagFields) with(spec map[string]any) tagFields {
	if v, ok := spec["tags"]; ok {
		f.list = v
	}
	if cfg, ok := spec["config"].(map[string]any); ok {
		if v, ok := cfg["tags"]; ok {
			f.config = v
		}
	}
	return f
}

func (f tagFields) has(want []string) bool {
	have := map[string]bool{}
	list, _ := f.list.([]any)
	for _, v := range list {
		have[fmt.Sprint(v)] = true
	}
	m, _ := f.config.(map[string]any)
	for k, v := range m {
		have[k+":"+fmt.Sprint(v)] = true
	}
	for _, t := range want {
		if !have[t] {
			return false
		}
	}
	return true
}

// expandForEach replaces each `$forEach:` route with one `$monitor:<name>` route (alerts carry the
// monitor id; the name resolves at plan time) per matching monitor: the
// manifest's own Monitor docs and the project's live monitors, sorted by name so a re-plan is stable.
func expandForEach(docs []Doc, live map[string]Item) ([]Doc, error) {
	tagged := map[string]tagFields{}
	for n, it := range live {
		tagged[n] = tagFields{}.with(it.Body)
	}
	for _, d := range docs {
		if d.Kind == "Monitor" {
			tagged[d.Metadata.Name] = tagged[d.Metadata.Name].with(d.Spec)
		}
	}
	for i := range docs {
		if docs[i].Kind != "Routing" {
			continue
		}
		routes, _ := docs[i].Spec["routes"].([]any)
		var out []any
		for _, r := range routes {
			m, _ := r.(map[string]any)
			ms, _ := m["matchers"].([]any)
			var v string
			if len(ms) == 1 {
				mm, _ := ms[0].(map[string]any)
				v, _ = mm["value"].(string)
			}
			sel, ok := strings.CutPrefix(v, forEachPrefix)
			if !ok {
				out = append(out, r)
				continue
			}
			var want []string
			if err := json.Unmarshal([]byte(sel), &want); err != nil {
				return nil, fmt.Errorf("StatusPage forEach: %w", err)
			}
			var names []string
			for n, tags := range tagged {
				if tags.has(want) {
					names = append(names, n)
				}
			}
			sort.Strings(names)
			for _, n := range names {
				out = append(out, map[string]any{"matchers": []any{map[string]any{"name": "monitor", "op": "eq", "value": "$monitor:" + n}},
					"receiver": m["receiver"], "continue": true})
			}
		}
		docs[i].Spec["routes"] = out
	}
	return docs, nil
}

// resolveForEach lists the project's monitors when a StatusPage used forEach (Plan calls it).
func (c *Client) resolveForEach(ctx context.Context, docs []Doc) ([]Doc, error) {
	used := false
	for _, d := range docs {
		if d.Kind == "Routing" && strings.Contains(fmt.Sprint(d.Spec["routes"]), forEachPrefix) {
			used = true
		}
	}
	if !used {
		return docs, nil
	}
	live, err := c.List(ctx, ByKind("Monitor"))
	if err != nil {
		return nil, fmt.Errorf("list monitors for StatusPage forEach: %w", err)
	}
	return expandForEach(docs, live)
}
