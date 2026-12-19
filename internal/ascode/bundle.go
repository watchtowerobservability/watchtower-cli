package ascode

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// legacySections are the hand-picked section names older watchtower.yaml/json files use; every kind
// also gets its generated names (see sectionNames), so the single file knows every kind -f knows.
var legacySections = map[string]string{
	"services": "ServiceCatalog", "alert_rules": "AlertRule", "routing": "Routing",
	"report_schedules": "ReportSchedule", "quality_gates": "QualityGate", "time_intervals": "TimeInterval",
	"escalation_policies": "EscalationPolicy", "inhibit_rules": "InhibitRule", "incident_types": "IncidentType",
	"security_rules": "SecurityRule", "agent_configs": "AgentConfig", "shaping_rules": "ShapingRule",
	"maintenance_windows": "MaintenanceWindow",
}

// partAliases are the short section names `wtctl apply --part` also takes.
var partAliases = map[string]string{"alerts": "AlertRule", "catalog": "ServiceCatalog"}

// sectionKinds maps every accepted section name onto its kind: the kind name itself (Monitor), its
// lowerCamel singular and plural (monitor, monitors, alertRules), its snake plural (alert_rules) and
// the legacy names. Built once from Kinds, so a new kind is a new section with no edit here.
var sectionKinds = func() map[string]string {
	m := map[string]string{}
	for s, k := range legacySections {
		m[s] = k
	}
	for _, k := range Kinds {
		camel := string(unicode.ToLower(rune(k.Name[0]))) + k.Name[1:]
		for _, s := range []string{k.Name, camel, plural(camel), plural(snake(k.Name))} {
			if _, taken := m[s]; !taken {
				m[s] = k.Name
			}
		}
	}
	return m
}()

func plural(s string) string {
	switch {
	case strings.HasSuffix(s, "s"):
		return s
	case strings.HasSuffix(s, "y") && !strings.ContainsRune("aeiou", rune(s[len(s)-2])):
		return s[:len(s)-1] + "ies"
	}
	return s + "s"
}

func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if unicode.IsUpper(r) && i > 0 {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// PartKind maps a section name (alert_rules, alertRules, monitors, Monitor, ...) or a short alias
// (alerts, catalog) to its kind; "" when it is neither. `--part` and `--kinds` both use it.
func PartKind(part string) string {
	if k := partAliases[part]; k != "" {
		return k
	}
	return sectionKind(part)
}

// sectionKind is the kind of a section name; the names 0.12 and older derived wrongly (apiKeies,
// ingestKeies) are still accepted, never listed (B4).
func sectionKind(s string) string {
	if fixed, ok := strings.CutSuffix(s, "eies"); ok {
		s = fixed + "eys"
	}
	return sectionKinds[s]
}

// SectionNames lists every section name a watchtower.yaml accepts, sorted (for error messages and docs).
func SectionNames() []string {
	out := make([]string, 0, len(sectionKinds))
	for s := range sectionKinds {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Ignored reports keys a manifest may carry for its own use (`$schema`, `$comment`, `x-owner`):
// never sent, never compared (E7). Only checked at the file, section and object level, because
// deeper maps hold user data such as webhook headers (`x-api-key`).
func Ignored(key string) bool { return strings.HasPrefix(key, "$") || strings.HasPrefix(key, "x-") }

// expandBundle turns a watchtower.yaml document (no `kind`, only sections) into manifests: the
// single file is a container of the same objects the -f directory holds. ok is false for an
// ordinary manifest document. Top level: `defaults` (per section or kind, merged under each object,
// A5), `generate` (forEach templates), `version`/`apiVersion`, ignored `$`/`x-` keys, and sections.
func expandBundle(n *yaml.Node) (docs []Doc, ok bool, err error) {
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	if n.Kind != yaml.MappingNode {
		return nil, false, nil
	}
	var top map[string]any
	if err := n.Decode(&top); err != nil {
		return nil, false, err
	}
	if _, isManifest := top["kind"]; isManifest {
		return nil, false, nil
	}
	defaults, err := bundleDefaults(top["defaults"])
	if err != nil {
		return nil, false, err
	}
	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	byKind := map[string][]map[string]any{}
	var kindOrder []string
	for _, key := range keys {
		if key == "version" || key == "apiVersion" || key == "defaults" || key == "generate" || Ignored(key) {
			continue
		}
		kind := sectionKind(key)
		if kind == "" {
			return nil, false, fmt.Errorf("unknown section %q (valid sections: %s; or the kinds: %s)",
				key, strings.Join(shortSections(), ", "), strings.Join(KindNames(), ", "))
		}
		items, err := sectionItems(key, ByKind(kind), top[key])
		if err != nil {
			return nil, false, err
		}
		if _, seen := byKind[kind]; !seen {
			kindOrder = append(kindOrder, kind)
		}
		byKind[kind] = append(byKind[kind], items...)
	}
	gen, err := generate(top["generate"], byKind["ServiceCatalog"])
	if err != nil {
		return nil, false, err
	}
	for _, g := range gen {
		if _, seen := byKind[g.kind]; !seen {
			kindOrder = append(kindOrder, g.kind)
		}
		byKind[g.kind] = append(byKind[g.kind], g.item)
	}
	for _, kind := range kindOrder {
		k := ByKind(kind)
		for _, it := range byKind[kind] {
			docs = append(docs, itemDoc(k, mergeDefaults(defaults[kind], it)))
		}
	}
	return docs, true, nil
}

// itemDoc makes the manifest of one section entry: its name field (or the kind's key) names it.
func itemDoc(k *Kind, it map[string]any) Doc {
	name, _ := it[k.NameKey()].(string)
	if name == "" {
		name, _ = it["name"].(string)
	}
	if name == "" && k.IntKey {
		name = fmt.Sprint(it[k.NameKey()])
	}
	if name == "" && k.Singleton {
		name = strings.ToLower(k.Name)
	}
	delete(it, "name")
	if k.NameKey() != "name" {
		delete(it, k.NameKey())
	}
	for key := range it {
		if Ignored(key) {
			delete(it, key)
		}
	}
	return Doc{APIVersion: APIVersion, Kind: k.Name, Metadata: Metadata{Name: name}, Spec: it}
}

// shortSections are the plural lowerCamel names, the ones the docs use.
func shortSections() []string {
	var out []string
	for s, k := range sectionKinds {
		if s == k || unicode.IsUpper(rune(s[0])) || strings.Contains(s, "_") {
			continue
		}
		if s == plural(s) || ByKind(k).Singleton {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// sectionItems reads one section: a list of objects, a mapping name -> object, or, for a singleton
// kind, the object itself. An entry may also be a full manifest {metadata: {name}, spec: {...}}.
func sectionItems(key string, k *Kind, v any) ([]map[string]any, error) {
	var out []map[string]any
	switch t := v.(type) {
	case nil:
	case []any:
		for i, e := range t {
			m, isMap := e.(map[string]any)
			if !isMap {
				return nil, fmt.Errorf("%s[%d] must be a mapping", key, i)
			}
			out = append(out, fromManifest(m))
		}
	case map[string]any:
		if k.Singleton {
			return []map[string]any{t}, nil
		}
		names := make([]string, 0, len(t))
		for nm := range t {
			if !Ignored(nm) {
				names = append(names, nm)
			}
		}
		sort.Strings(names)
		for _, nm := range names {
			m, _ := t[nm].(map[string]any)
			if m == nil {
				m = map[string]any{}
			}
			m = fromManifest(m)
			m["name"] = nm
			out = append(out, m)
		}
	default:
		return nil, fmt.Errorf("%s must be a list or a mapping by name", key)
	}
	return out, nil
}

// fromManifest flattens {metadata: {name}, spec} into {name, ...spec}; other entries are returned as is.
func fromManifest(m map[string]any) map[string]any {
	md, okM := m["metadata"].(map[string]any)
	spec, okS := m["spec"].(map[string]any)
	if !okM || !okS {
		return m
	}
	out := map[string]any{}
	for k, v := range spec {
		out[k] = v
	}
	out["name"] = md["name"]
	return out
}

// bundleDefaults reads `defaults:` keyed by section or kind name into kind -> object.
func bundleDefaults(v any) (map[string]map[string]any, error) {
	out := map[string]map[string]any{}
	if v == nil {
		return out, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("defaults must map a section or kind to an object")
	}
	for key, d := range m {
		kind := sectionKind(key)
		dm, isMap := d.(map[string]any)
		if kind == "" || !isMap {
			return nil, fmt.Errorf("defaults.%s: must be a known section or kind (%s) mapping to an object", key, strings.Join(shortSections(), ", "))
		}
		out[kind] = dm
	}
	return out, nil
}

// mergeDefaults lays obj over def: maps merge recursively, anything else (lists too) the object wins.
func mergeDefaults(def, obj map[string]any) map[string]any {
	if def == nil {
		return obj
	}
	out := map[string]any{}
	for k, v := range def {
		out[k] = v
	}
	for k, v := range obj {
		dm, okD := out[k].(map[string]any)
		om, okO := v.(map[string]any)
		if okD && okO {
			out[k] = mergeDefaults(dm, om)
			continue
		}
		out[k] = v
	}
	return out
}

type generated struct {
	kind string
	item map[string]any
}

var placeholder = regexp.MustCompile(`\{\{\s*(item|service)\s*\}\}`)

// generate expands `generate: [{forEach: services | [a, b], kind: Monitor, template: {...}}]`: one
// object per value, `{{item}}` (or `{{service}}`) replaced in every string of the template.
// forEach: services takes the service names of this file's services section.
func generate(v any, services []map[string]any) ([]generated, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("generate must be a list of {forEach, kind, template}")
	}
	var out []generated
	for i, e := range list {
		g, _ := e.(map[string]any)
		kindName, _ := g["kind"].(string)
		kind := sectionKind(kindName)
		tmpl, okT := g["template"].(map[string]any)
		if kind == "" || !okT {
			return nil, fmt.Errorf("generate[%d]: needs kind (a kind or section name) and a template object", i)
		}
		var values []string
		switch fe := g["forEach"].(type) {
		case string:
			if fe != "services" {
				return nil, fmt.Errorf("generate[%d].forEach: %q is not services or a list", i, fe)
			}
			for _, s := range services {
				if n, _ := s["name"].(string); n != "" {
					values = append(values, n)
				} else if n, _ := s["service"].(string); n != "" {
					values = append(values, n)
				}
			}
			if len(values) == 0 {
				return nil, fmt.Errorf("generate[%d].forEach: services, but the file has no services section", i)
			}
		case []any:
			for _, x := range fe {
				values = append(values, fmt.Sprint(x))
			}
		default:
			return nil, fmt.Errorf("generate[%d].forEach: must be services or a list", i)
		}
		for _, val := range values {
			item, _ := substitute(tmpl, val).(map[string]any)
			out = append(out, generated{kind: kind, item: item})
		}
	}
	return out, nil
}

func substitute(v any, val string) any {
	switch t := v.(type) {
	case string:
		return placeholder.ReplaceAllString(t, val)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = substitute(e, val)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[placeholder.ReplaceAllString(k, val)] = substitute(e, val)
		}
		return out
	}
	return v
}
