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

// forEachRoute checks `forEach: {monitors: {tag: {k: v}}}` and the component's templates, and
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

func forEachTags(fe map[string]any) (map[string]string, error) {
	for k := range fe {
		if k != "monitors" {
			return nil, fmt.Errorf("forEach: unknown key %q (allowed: monitors)", k)
		}
	}
	mon, ok := fe["monitors"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("forEach: needs monitors: {tag: {key: value}}")
	}
	for k := range mon {
		if k != "tag" {
			return nil, fmt.Errorf("forEach.monitors: unknown key %q (allowed: tag)", k)
		}
	}
	raw, ok := mon["tag"].(map[string]any)
	if !ok || len(raw) == 0 {
		return nil, fmt.Errorf("forEach.monitors.tag: needs at least one key: value")
	}
	tags := map[string]string{}
	for k, v := range raw {
		tags[k] = fmt.Sprint(v) // `public: true` and `public: "true"` match the same tag
	}
	return tags, nil
}

// monitorTags reads a monitor's tags from its config.tags object.
func monitorTags(spec map[string]any) map[string]any {
	cfg, _ := spec["config"].(map[string]any)
	t, _ := cfg["tags"].(map[string]any)
	return t
}

// expandForEach replaces each `$forEach:` route with one `$monitor:<name>` route (alerts carry the
// monitor id; the name resolves at plan time) per matching monitor: the
// manifest's own Monitor docs and the project's live monitors, sorted by name so a re-plan is stable.
func expandForEach(docs []Doc, live map[string]Item) ([]Doc, error) {
	tagged := map[string]map[string]any{}
	for n, it := range live {
		tagged[n] = monitorTags(it.Body)
	}
	for _, d := range docs {
		if d.Kind == "Monitor" {
			tagged[d.Metadata.Name] = monitorTags(d.Spec)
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
			var want map[string]string
			if err := json.Unmarshal([]byte(sel), &want); err != nil {
				return nil, fmt.Errorf("StatusPage forEach: %w", err)
			}
			var names []string
			for n, tags := range tagged {
				if tagsMatch(tags, want) {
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

func tagsMatch(have map[string]any, want map[string]string) bool {
	for k, v := range want {
		h, ok := have[k]
		if !ok || fmt.Sprint(h) != v {
			return false
		}
	}
	return true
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
