package ascode

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// SectionName is the section a kind is written under in a single file: plural lowerCamel
// (monitors, alertRules), singular for singletons (routing, issueSettings).
func SectionName(kind string) string {
	camel := string(unicode.ToLower(rune(kind[0]))) + kind[1:]
	if k := ByKind(kind); k != nil && k.Singleton {
		return camel
	}
	return plural(camel)
}

// MarshalFile renders manifests as one watchtower.yaml (`wtctl export --as-file`): sections in apply
// order, entries sorted by name, and per kind a `defaults:` block holding, for each top-level field
// every object sets (nested maps key by key), its most common value when at least two objects share
// it; objects keep only what differs. Parsing the result gives back the same manifests.
func MarshalFile(docs []Doc) ([]byte, error) {
	byKind := map[string][]Doc{}
	for _, d := range docs {
		byKind[d.Kind] = append(byKind[d.Kind], d)
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.SliceStable(kinds, func(i, j int) bool { return kindRank(kinds[i]) < kindRank(kinds[j]) })
	defaults := map[string]any{}
	sections := map[string]any{}
	for _, kind := range kinds {
		list := byKind[kind]
		sort.SliceStable(list, func(i, j int) bool { return list[i].Metadata.Name < list[j].Metadata.Name })
		if k := ByKind(kind); k != nil && k.Singleton {
			sections[SectionName(kind)] = list[0].Spec
			continue
		}
		var def map[string]any
		if sectionKind(SectionName(kind)) != "" { // StatusPage is sugar, not a kind: `defaults:` rejects it
			def = commonFields(list)
		}
		if len(def) > 0 {
			defaults[SectionName(kind)] = def
		}
		var items []any
		for _, d := range list {
			it := map[string]any{"name": d.Metadata.Name}
			for f, v := range d.Spec {
				if dv, ok := def[f]; !ok {
					it[f] = v
				} else if r, keep := strip(dv, v); keep {
					it[f] = r
				}
			}
			items = append(items, it)
		}
		sections[SectionName(kind)] = items
	}
	top := &yaml.Node{Kind: yaml.MappingNode}
	add := func(key string, v any) error {
		var n yaml.Node
		if err := n.Encode(v); err != nil {
			return err
		}
		top.Content = append(top.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, &n)
		return nil
	}
	if err := add("apiVersion", APIVersion); err != nil {
		return nil, err
	}
	if len(defaults) > 0 {
		if err := add("defaults", defaults); err != nil {
			return nil, err
		}
	}
	for _, kind := range kinds {
		if err := add(SectionName(kind), sections[SectionName(kind)]); err != nil {
			return nil, err
		}
	}
	return yaml.Marshal(top)
}

// commonFields is the shared default of each top-level field all objects set (see factor). A field
// some object lacks is never a default: merging would add it.
func commonFields(list []Doc) map[string]any {
	if len(list) < 2 {
		return map[string]any{}
	}
	specs := make([]any, len(list))
	for i, d := range list {
		specs[i] = d.Spec
	}
	def, _ := factor(specs)
	m, _ := def.(map[string]any)
	if m == nil {
		m = map[string]any{}
	}
	return m
}

// factor is the default for vals, one per object, that mergeDefaults turns back into each value
// exactly. Maps are factored key by key (mergeDefaults merges them deeply), a key only when every map
// has it; other values take the most common one shared by two or more objects. ok is false when
// nothing is shared.
func factor(vals []any) (any, bool) {
	maps := make([]map[string]any, 0, len(vals))
	for _, v := range vals {
		if m, ok := v.(map[string]any); ok {
			maps = append(maps, m)
		}
	}
	if len(maps) == len(vals) {
		out := map[string]any{}
		for f := range maps[0] {
			sub := make([]any, 0, len(maps))
			for _, m := range maps {
				v, ok := m[f]
				if !ok {
					break
				}
				sub = append(sub, v)
			}
			if len(sub) < len(maps) {
				continue
			}
			if d, ok := factor(sub); ok {
				out[f] = d
			}
		}
		return out, len(out) > 0
	}
	if len(maps) > 0 {
		return nil, false // a map default would merge into the objects' differing maps
	}
	count, first := map[string]int{}, map[string]any{}
	for _, v := range vals {
		b, _ := json.Marshal(v)
		count[string(b)]++
		first[string(b)] = v
	}
	best, bestN := "", 1
	for key, n := range count {
		if n > bestN || (n == bestN && key < best) {
			best, bestN = key, n
		}
	}
	if best == "" {
		return nil, false
	}
	return first[best], true
}

// strip is v without what def supplies: nil and false when def gives v back whole.
func strip(def, v any) (any, bool) {
	dm, okD := def.(map[string]any)
	vm, okV := v.(map[string]any)
	if !okD || !okV {
		return v, !sameJSON(def, v)
	}
	out := map[string]any{}
	for f, x := range vm {
		if d, ok := dm[f]; ok {
			if r, keep := strip(d, x); keep {
				out[f] = r
			}
			continue
		}
		out[f] = x
	}
	return out, len(out) > 0
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// Fmt rewrites a manifest file with a stable key order (`wtctl fmt`), keeping comments: in YAML,
// apiVersion, kind, metadata, defaults and generate first, then sections in apply order, and inside
// objects `name` first and the rest alphabetical. JSON (src starting with `{`) is re-indented with
// sorted keys.
func Fmt(src []byte) ([]byte, error) {
	if t := bytes.TrimSpace(src); len(t) > 0 && t[0] == '{' {
		var v any
		if err := json.Unmarshal(t, &v); err != nil {
			return nil, err
		}
		b, err := json.MarshalIndent(v, "", "  ")
		return append(b, '\n'), err
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	for {
		var n yaml.Node
		if err := dec.Decode(&n); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		sortNode(&n, true)
		if err := enc.Encode(&n); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), enc.Close()
}

var leadKeys = []string{"apiVersion", "name", "kind", "metadata", "defaults", "generate", "spec"}

func keyRank(key string, top bool) (int, int) {
	for i, k := range leadKeys {
		if k == key {
			return 0, i
		}
	}
	if top {
		if kind := sectionKind(key); kind != "" {
			return 1, kindRank(kind)
		}
	}
	return 2, 0
}

func sortNode(n *yaml.Node, top bool) {
	if n.Kind == yaml.DocumentNode {
		for _, c := range n.Content {
			sortNode(c, top)
		}
		return
	}
	if n.Kind == yaml.SequenceNode {
		for _, c := range n.Content {
			sortNode(c, false)
		}
		return
	}
	if n.Kind != yaml.MappingNode {
		return
	}
	type pair struct{ k, v *yaml.Node }
	pairs := make([]pair, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		sortNode(n.Content[i+1], false)
		pairs = append(pairs, pair{n.Content[i], n.Content[i+1]})
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		gi, ri := keyRank(pairs[i].k.Value, top)
		gj, rj := keyRank(pairs[j].k.Value, top)
		if gi != gj || ri != rj {
			return gi < gj || (gi == gj && ri < rj)
		}
		return strings.Compare(pairs[i].k.Value, pairs[j].k.Value) < 0
	})
	n.Content = n.Content[:0]
	for _, p := range pairs {
		n.Content = append(n.Content, p.k, p.v)
	}
}
