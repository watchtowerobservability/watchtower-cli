package ascode

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Overlay merges the manifests of a later -f over earlier ones by kind + metadata.name (F12): a spec
// is a JSON merge patch (RFC 7396: maps merge, null deletes, anything else replaces); a document
// with no match is added. from records, per "Kind/name", the file that set each top-level field.
func Overlay(base, over []Doc, file string, from map[string]map[string]string) []Doc {
	idx := map[string]int{}
	for i, d := range base {
		idx[d.Kind+"/"+d.Metadata.Name] = i
	}
	for _, d := range over {
		key := d.Kind + "/" + d.Metadata.Name
		if from[key] == nil {
			from[key] = map[string]string{}
		}
		for f := range d.Spec {
			from[key][f] = file
		}
		i, ok := idx[key]
		if !ok {
			idx[key] = len(base)
			base = append(base, d)
			continue
		}
		merged, _ := mergePatch(base[i].Spec, d.Spec).(map[string]any)
		base[i].Spec = merged
		for l, v := range d.Metadata.Labels {
			if base[i].Metadata.Labels == nil {
				base[i].Metadata.Labels = map[string]string{}
			}
			base[i].Metadata.Labels[l] = v
		}
	}
	return base
}

// mergePatch applies patch to target (RFC 7396), returning a new value.
func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return cloneValue(patch)
	}
	t, _ := target.(map[string]any)
	out := map[string]any{}
	for k, v := range t {
		out[k] = cloneValue(v)
	}
	for k, v := range p {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = mergePatch(out[k], v)
	}
	return out
}

// WithOrigins appends "(set by <file>)" to the field lines an overlay set (F12).
func WithOrigins(plan []Change, from map[string]map[string]string) {
	for i := range plan {
		f := from[plan[i].Kind+"/"+plan[i].Name]
		if f == nil {
			continue
		}
		plan[i].From = f
		for j, line := range plan[i].Fields {
			top, _, _ := strings.Cut(line, ":")
			top, _, _ = strings.Cut(top, ".")
			top, _, _ = strings.Cut(top, "[")
			if file := f[strings.TrimSpace(top)]; file != "" {
				plan[i].Fields[j] = line + " (set by " + file + ")"
			}
		}
	}
}

// UseSecretsFile makes secret references also read KEY=VALUE lines of path (F8; `#` comments and
// blank lines skipped, an optional `export ` prefix and surrounding quotes removed). The
// environment wins over the file. Values are never printed.
func UseSecretsFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	vals := map[string]string{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if !ok || strings.TrimSpace(k) == "" {
			return fmt.Errorf("%s:%d: want KEY=VALUE", path, n) // the line itself may hold a secret: not echoed
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		vals[strings.TrimSpace(k)] = v
	}
	if err := sc.Err(); err != nil {
		return err
	}
	prev := LookupEnv
	LookupEnv = func(name string) (string, bool) {
		if v, ok := prev(name); ok && v != "" {
			return v, true
		}
		v, ok := vals[name]
		return v, ok
	}
	return nil
}

// SecretEnvs lists the environment variables the secret references of docs read, sorted, each with
// the objects that use it (F8: `wtctl secrets list|template`). Store references are not listed.
func SecretEnvs(docs []Doc) (map[string][]string, []string) {
	uses := map[string][]string{}
	for _, d := range docs {
		k := ByKind(d.Kind)
		if k == nil {
			continue
		}
		_ = secretValues(k, d.Spec, func(field string, v any, _ func(string)) error {
			if env, _, err := secretRef(field, v); err == nil && env != "" {
				uses[env] = append(uses[env], d.Kind+"/"+d.Metadata.Name)
			}
			return nil
		})
	}
	names := make([]string, 0, len(uses))
	for n := range uses {
		names = append(names, n)
	}
	sort.Strings(names)
	return uses, names
}
