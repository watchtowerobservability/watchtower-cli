package ascode

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// refAliases maps the short name of a reference (`policyRef: oncall`, `"$policy:oncall"`) to the
// kind it names (A3). Crossly's form `$policy:Name` and the `<alias>Ref` keys work in every id field.
var refAliases = map[string]string{
	"policy":   "EscalationPolicy",
	"receiver": "Receiver",
	"monitor":  "Monitor",
	"team":     "Team",
	"schedule": "Schedule",
	"service":  "ServiceCatalog",
	"env":      "Environment",
	"rule":     "AlertRule",
	"slo":      "Slo",  // a burn alert's `query.slo_burn.slo` (slo ids differ per project)
	"user":     "User", // an org member, named by email (B2: user ids differ per org)
}

// bareAliases: a `<alias>Ref` key the kind does not declare reads back as the field `<alias>` (an
// alert rule's `notify.receiverRef`), not as `<alias>_id`.
var bareAliases = map[string]bool{"receiver": true, "monitor": true, "schedule": true, "user": true}

var sigil = regexp.MustCompile(`^\$([a-z]+):(.+)$`)

func init() { Resolvers = append(Resolvers, refKeys) }

// parseSigil returns the "Kind/name" a `$alias:Name` string points at.
func parseSigil(v any) (string, bool) {
	s, _ := v.(string)
	m := sigil.FindStringSubmatch(s)
	if m == nil || refAliases[m[1]] == "" {
		return "", false
	}
	return refAliases[m[1]] + "/" + m[2], true
}

// declaredLeaves maps a target kind to the field a kind's declared Ref reads (Receiver: policy).
func declaredLeaves(k *Kind) map[string]string {
	out := map[string]string{}
	for _, r := range k.Refs {
		f := r.From
		if i := strings.LastIndexAny(f, "."); i >= 0 {
			f = f[i+1:]
		}
		out[r.Kind] = f
	}
	return out
}

// refKeys is the Resolver for `<alias>Ref: Name` keys: a kind's declared reference field takes the
// name (`policyRef` on a Receiver becomes `policy`); any other becomes `<alias>_id: $alias:Name`,
// resolved to the id at plan and apply time.
func refKeys(docs []Doc) ([]Doc, error) {
	for i := range docs {
		k := ByKind(docs[i].Kind)
		if k == nil {
			continue
		}
		if err := rewriteRefKeys(docs[i].Spec, declaredLeaves(k)); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", docs[i].Kind, docs[i].Metadata.Name, err)
		}
	}
	return docs, nil
}

func rewriteRefKeys(v any, leaves map[string]string) error {
	switch t := v.(type) {
	case []any:
		for _, el := range t {
			if err := rewriteRefKeys(el, leaves); err != nil {
				return err
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for key := range t {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			val := t[key]
			alias, isRef := strings.CutSuffix(key, "Ref")
			kind := refAliases[alias]
			if !isRef || kind == "" {
				if leaf := leaves[refAliasKind(val)]; leaf == key { // declared field holding `$policy:x`
					_, name, _ := strings.Cut(val.(string), ":")
					t[key] = name
				}
				if err := rewriteRefKeys(val, leaves); err != nil {
					return err
				}
				continue
			}
			name, _ := val.(string)
			if name == "" {
				return fmt.Errorf("%s must be the name of a %s", key, kind)
			}
			delete(t, key)
			if leaf := leaves[kind]; leaf != "" {
				t[leaf] = name
			} else if bareAliases[alias] {
				t[alias] = "$" + alias + ":" + name
			} else {
				t[alias+"_id"] = "$" + alias + ":" + name
			}
		}
	}
	return nil
}

func refAliasKind(v any) string {
	t, ok := parseSigil(v)
	if !ok {
		return ""
	}
	kind, _, _ := strings.Cut(t, "/")
	return kind
}

// sigilTargets lists the "Kind/name" of every `$alias:Name` string in v.
func sigilTargets(v any) (out []string) {
	switch t := v.(type) {
	case []any:
		for _, el := range t {
			out = append(out, sigilTargets(el)...)
		}
	case map[string]any:
		for _, el := range t {
			out = append(out, sigilTargets(el)...)
		}
	default:
		if s, ok := parseSigil(v); ok {
			out = append(out, s)
		}
	}
	return out
}

// resolveSigils replaces every `$alias:Name` in m (in place) by the target's id. Unknown: an error
// with strict, else the field is dropped (the target is created later in this apply).
func (c *Client) resolveSigils(v any, strict bool) error {
	switch t := v.(type) {
	case []any:
		for i, el := range t {
			if tgt, ok := parseSigil(el); ok {
				id, known := c.ids[tgt]
				if !known && strict {
					return fmt.Errorf("unresolved reference %s", el)
				}
				if known {
					t[i] = id
				}
				continue
			}
			if err := c.resolveSigils(el, strict); err != nil {
				return err
			}
		}
	case map[string]any:
		for key, el := range t {
			if tgt, ok := parseSigil(el); ok {
				id, known := c.ids[tgt]
				switch {
				case !known && strict:
					return fmt.Errorf("%s: unresolved reference %s", key, el)
				case known:
					t[key] = id
				default:
					delete(t, key)
				}
				continue
			}
			if err := c.resolveSigils(el, strict); err != nil {
				return err
			}
		}
	}
	return nil
}

// unresolved lists the references of the manifests that name nothing live and nothing the same
// apply creates: plan stops on them before anything is written. A target that is in the files but
// was left out of this run (--kinds; Client.Skipped) is named with the kinds to add.
func (c *Client) unresolved(docs []Doc, want map[string]bool) error {
	var bad, add []string
	for i := range docs {
		d := &docs[i]
		for _, t := range refTargets(ByKind(d.Kind), d.Spec) {
			if _, ok := c.ids[t]; ok || want[t] {
				continue
			}
			bad = append(bad, d.Kind+"/"+d.Metadata.Name+" -> "+t)
			if kind, _, _ := strings.Cut(t, "/"); c.Skipped[t] && !slices.Contains(add, kind) {
				add = append(add, kind)
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	if len(add) > 0 {
		sort.Strings(add)
		return fmt.Errorf("unresolved references: %s\nthe targets are in the files but outside --kinds, and not in the project: add %s to --kinds (or apply those kinds first)",
			strings.Join(bad, ", "), strings.Join(add, ","))
	}
	return fmt.Errorf("unresolved references (declare the target or create it first): %s", strings.Join(bad, ", "))
}

// LeftOut names ("Kind/name") the manifests of all that are not in kept: what a --kinds subset skipped.
func LeftOut(all, kept []Doc) map[string]bool {
	in := map[string]bool{}
	for _, d := range kept {
		in[d.Kind+"/"+d.Metadata.Name] = true
	}
	out := map[string]bool{}
	for _, d := range all {
		if n := d.Kind + "/" + d.Metadata.Name; !in[n] {
			out[n] = true
		}
	}
	return out
}

// namedIDs turns `<alias>_id: <id>` fields an export reads back into `<alias>Ref: Name`.
func namedIDs(spec map[string]any, byID func(kind, id string) string) {
	for key, v := range spec {
		if m, ok := v.(map[string]any); ok {
			namedIDs(m, byID)
			continue
		}
		alias, ok := strings.CutSuffix(key, "_id")
		if s, _ := v.(string); ok && refAliases[alias] != "" && s != "" {
			if n := byID(refAliases[alias], s); n != "" && bareAliases[alias] {
				spec[key] = "$" + alias + ":" + n // `receiverRef` would read back as `receiver`
			} else if n != "" {
				delete(spec, key)
				spec[alias+"Ref"] = n
			}
		}
	}
}
