package ascode

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// statusPage is `kind: StatusPage` (or an item of a bundle's `status_pages:`). It desugars into a
// status_page Receiver plus routes in the project's Routing tree; apply never calls the receiver's
// test endpoint (a :test would open a real incident on the page).
type statusPage struct {
	Name     string `yaml:"name"`
	Provider string `yaml:"provider"`
	Space    string `yaml:"space"` // informational: the hook url/secret already identify the space
	URL      string `yaml:"url"`   // ${ENV} ref; default ${WT_STATUSPAGE_<NAME>_URL}
	Secret   string `yaml:"secret"`
	// Receiver names an existing status_page Receiver (the incident webhook) instead of creating status-<name>.
	Receiver string `yaml:"receiver"`
	// AllAlerts false: the page sees only its components' alerts (no catch-all route); default true.
	AllAlerts  *bool `yaml:"all_alerts"`
	Components []struct {
		Monitor string         `yaml:"monitor"`
		ForEach map[string]any `yaml:"forEach"` // {monitors: {tag: t | [t] | {k: v}}}: every tagged monitor (statuspage_foreach.go)
		Name    string         `yaml:"name"`    // the component on the page (Forumulate maps the monitor label to it)
		Label   string         `yaml:"label"`   // older spelling of name
		Group   string         `yaml:"group"`   // informational: the page groups components itself
	} `yaml:"components"`
}

// splitStatusPages takes the StatusPage documents and `status_pages` sections out of a YAML stream.
func splitStatusPages(src []byte) ([]byte, []statusPage, error) {
	if !bytes.Contains(src, []byte("tatusPage")) && !bytes.Contains(src, []byte("status_pages")) {
		return src, nil, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	var pages []statusPage
	for {
		var n yaml.Node
		if err := dec.Decode(&n); err != nil {
			if errors.Is(err, io.EOF) {
				if out.Len() == 0 {
					return nil, pages, nil // Close on an empty stream is an error
				}
				return out.Bytes(), pages, enc.Close()
			}
			return nil, nil, err
		}
		root := &n
		if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
			root = root.Content[0]
		}
		var head struct {
			Kind     string
			Metadata struct{ Name string }
			Spec     statusPage
		}
		if root.Kind == yaml.MappingNode {
			if err := root.Decode(&head); err == nil && head.Kind == "StatusPage" {
				head.Spec.Name = head.Metadata.Name
				pages = append(pages, head.Spec)
				continue
			}
			for i := 0; i+1 < len(root.Content); i += 2 {
				key := root.Content[i].Value
				if key != "status_pages" && key != "statusPages" && key != "statusPage" {
					continue
				}
				var ps []statusPage
				if root.Content[i+1].Kind == yaml.MappingNode { // statusPage: one page
					var one statusPage
					err := root.Content[i+1].Decode(&one)
					ps = append(ps, one)
					if err != nil {
						return nil, nil, fmt.Errorf("%s: %w", key, err)
					}
				} else if err := root.Content[i+1].Decode(&ps); err != nil {
					return nil, nil, fmt.Errorf("status_pages: %w", err)
				}
				pages = append(pages, ps...)
				root.Content = slices.Delete(root.Content, i, i+2)
				break
			}
			if len(root.Content) == 0 {
				continue
			}
		}
		if err := enc.Encode(&n); err != nil {
			return nil, nil, err
		}
	}
}

// expandStatusPages turns each page into a Receiver and routes (continue: true, so the page sees
// alerts without taking them from the rest of the tree), merged ahead of any Routing doc.
func expandStatusPages(docs []Doc, pages []statusPage) ([]Doc, error) {
	var routes []any
	var recv []map[string]any
	root := ""
	for _, p := range pages {
		if p.Name == "" || len(p.Components) == 0 {
			return nil, fmt.Errorf("StatusPage %q: name and at least one component are required", p.Name)
		}
		if p.Provider == "" {
			p.Provider = "forumulate"
		}
		env := "WT_STATUSPAGE_" + strings.Trim(nonEnv.ReplaceAllString(strings.ToUpper(p.Name), "_"), "_")
		// The API keeps `provider` among the secrets, and secrets must be ${ENV} references.
		os.Setenv(env+"_PROVIDER", p.Provider)
		ref := func(v, suffix string) string {
			if v != "" {
				return v
			}
			return "${" + env + suffix + "}"
		}
		name := "status-" + p.Name
		if p.Receiver != "" {
			name = p.Receiver
		} else {
			recv = append(recv, map[string]any{"apiVersion": APIVersion, "kind": "Receiver", "metadata": map[string]any{"name": name},
				"spec": map[string]any{"kind": "status_page", "secrets": map[string]any{
					"provider": "${" + env + "_PROVIDER}", "url": ref(p.URL, "_URL"), "secret": ref(p.Secret, "_SECRET")}}})
		}
		for _, c := range p.Components {
			if c.ForEach != nil {
				r, err := forEachRoute(c.ForEach, []string{c.Name, c.Label, c.Group}, name)
				if err != nil {
					return nil, fmt.Errorf("StatusPage %s: %w", p.Name, err)
				}
				routes = append(routes, r)
				continue
			}
			if c.Monitor == "" {
				return nil, fmt.Errorf("StatusPage %s: a component needs a monitor", p.Name)
			}
			mon := c.Monitor
			if !strings.HasPrefix(mon, "mon_") { // alerts carry the monitor id: a name resolves at plan time
				mon = "$monitor:" + mon
			}
			routes = append(routes, map[string]any{"matchers": []any{map[string]any{"name": "monitor", "op": "eq", "value": mon}}, "receiver": name, "continue": true})
		}
		if p.AllAlerts == nil || *p.AllAlerts {
			routes = append(routes, map[string]any{"matchers": []any{}, "receiver": name, "continue": true})
		}
		if root == "" {
			root = name
		}
	}
	if len(pages) == 0 {
		return docs, nil
	}
	if len(recv) > 0 { // every page may use an existing receiver
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		for _, r := range recv {
			if err := enc.Encode(r); err != nil {
				return nil, err
			}
		}
		if err := enc.Close(); err != nil {
			return nil, err
		}
		rdocs, err := ParseDocs(buf.Bytes())
		if err != nil {
			return nil, err
		}
		docs = append(docs, rdocs...)
	}
	for i := range docs {
		if docs[i].Kind == "Routing" {
			old, _ := docs[i].Spec["routes"].([]any)
			docs[i].Spec["routes"] = append(routes, old...)
			return docs, nil
		}
	}
	return append(docs, Doc{APIVersion: APIVersion, Kind: "Routing", Metadata: Metadata{Name: "routing"},
		Spec: map[string]any{"receiver": root, "routes": routes}}), nil
}

// foldStatusPages is expandStatusPages backwards, for export: every status_page Receiver whose
// routes are only the page's own (`continue: true`, one `monitor` matcher or none) becomes one
// StatusPage naming that receiver, and those routes leave the Routing doc. The Receiver stays, so
// its secrets keep their secretRef placeholders and the page applies with `receiver:`.
func foldStatusPages(docs []Doc) []Doc {
	ri := slices.IndexFunc(docs, func(d Doc) bool { return d.Kind == "Routing" })
	if ri < 0 {
		return docs
	}
	routes, _ := docs[ri].Spec["routes"].([]any)
	var pages []Doc
	for _, d := range docs {
		if d.Kind != "Receiver" || d.Spec["kind"] != "status_page" {
			continue
		}
		var comps []any
		all := false
		kept := routes[:0:0]
		for _, r := range routes {
			m, _ := r.(map[string]any)
			if mon, ok := pageRoute(m, d.Metadata.Name); ok {
				if mon != "" {
					comps = append(comps, map[string]any{"monitor": mon})
				}
				all = all || mon == ""
				continue
			}
			kept = append(kept, r)
		}
		if len(comps) == 0 {
			continue // a page needs a component; leave the routes as they are
		}
		routes = kept
		pages = append(pages, Doc{APIVersion: APIVersion, Kind: "StatusPage",
			Metadata: Metadata{Name: strings.TrimPrefix(d.Metadata.Name, "status-")},
			Spec:     map[string]any{"receiver": d.Metadata.Name, "components": comps, "all_alerts": all}})
	}
	if len(pages) == 0 {
		return docs
	}
	docs[ri].Spec["routes"] = routes
	return append(docs, pages...)
}

// pageRoute reports whether route is one a StatusPage makes for receiver, with its monitor ("" for
// the catch-all route).
func pageRoute(route map[string]any, receiver string) (string, bool) {
	if route["receiver"] != receiver || route["continue"] != true {
		return "", false
	}
	for f, v := range route {
		empty := v == nil || v == false || v == "" || fmt.Sprint(v) == "[]" || fmt.Sprint(v) == "map[]"
		if f != "receiver" && f != "continue" && f != "matchers" && f != "id" && !empty { // id: the live route's own
			return "", false
		}
	}
	ms, _ := route["matchers"].([]any)
	switch len(ms) {
	case 0:
		return "", true
	case 1:
		m, _ := ms[0].(map[string]any)
		if v, _ := m["value"].(string); m["name"] == "monitor" && (m["op"] == "eq" || m["op"] == nil) && v != "" {
			return strings.TrimPrefix(v, "$monitor:"), true // export names the monitor (B3)
		}
	}
	return "", false
}
