package ascode

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Doc is one manifest: kind + metadata.name identify it inside a project.
type Doc struct {
	APIVersion string         `yaml:"apiVersion" json:"apiVersion"`
	Kind       string         `yaml:"kind" json:"kind"`
	Metadata   Metadata       `yaml:"metadata" json:"metadata"`
	Spec       map[string]any `yaml:"spec" json:"spec"`
}

// Metadata names the resource.
// Hook for owners (agent B, managed_by/prune): put the owner on Labels["managed-by"] (ManagedByKey),
// never a new top-level field, so every format and the server path carry it unchanged.
type Metadata struct {
	Name   string            `yaml:"name" json:"name"`
	Labels map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
}

// LoadDocs reads a file, or every .yaml/.yml/.json file below a directory (multi-document YAML allowed).
// StatusPage objects and sections become their receiver and routes (see expandStatusPages).
func LoadDocs(path string) ([]Doc, error) {
	docs, pages, err := loadDocs(path)
	if err != nil {
		return nil, err
	}
	return expandStatusPages(docs, pages)
}

// CountStatusPages is how many StatusPage objects (and `status_pages` items) path holds. LoadDocs
// turns each into a receiver and routes, so they are not among its documents; `validate` adds
// them to its count to agree with `export`.
func CountStatusPages(path string) int {
	_, pages, _ := loadDocs(path)
	return len(pages)
}

func loadDocs(path string) ([]Doc, []statusPage, error) {
	var files []string
	st, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if st.IsDir() {
		err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && slices.Contains([]string{".yaml", ".yml", ".json"}, filepath.Ext(p)) {
				files = append(files, p)
			}
			return err
		})
		if err != nil {
			return nil, nil, err
		}
		sort.Strings(files)
	} else {
		files = []string{path}
	}
	var docs []Doc
	var pages []statusPage
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		b, ps, err := splitStatusPages(b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		pages = append(pages, ps...)
		got, err := ParseDocs(b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		docs = append(docs, got...)
	}
	return docs, pages, nil
}

// Resolvers run over the loaded manifests before Plan diffs them (wtctl plan/apply/diff/validate).
// Hook point: reference and secretRef resolution (agent B) appends a func here; each returns the
// docs to plan or an error naming the object.
var Resolvers []func([]Doc) ([]Doc, error)

// Resolve runs every Resolver in order.
func Resolve(docs []Doc) ([]Doc, error) {
	var err error
	for _, r := range Resolvers {
		if docs, err = r(docs); err != nil {
			return nil, err
		}
	}
	return docs, nil
}

// ParseDocs decodes and validates a multi-document YAML (or JSON) stream.
func ParseDocs(src []byte) ([]Doc, error) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var docs []Doc
	seen := map[string]bool{}
	for {
		var n yaml.Node
		if err := dec.Decode(&n); errors.Is(err, io.EOF) {
			return docs, nil
		} else if err != nil {
			return nil, err
		}
		group := []Doc{}
		if b, ok, err := expandBundle(&n); err != nil {
			return nil, err
		} else if ok {
			group = b
		} else {
			var d Doc
			if err := n.Decode(&d); err != nil {
				return nil, err
			}
			if d.Kind == "" && d.Metadata.Name == "" && d.Spec == nil {
				continue // empty document between separators
			}
			group = []Doc{d}
		}
		for _, d := range group {
			if err := validateDoc(&d, seen); err != nil {
				return nil, err
			}
			docs = append(docs, d)
		}
	}
}

func validateDoc(d *Doc, seen map[string]bool) error {
	if d.APIVersion != APIVersion {
		return fmt.Errorf("%s/%s: apiVersion must be %s", d.Kind, d.Metadata.Name, APIVersion)
	}
	k := ByKind(d.Kind)
	if k == nil {
		return fmt.Errorf("unknown kind %q (known: %s)", d.Kind, strings.Join(KindNames(), ", "))
	}
	if d.Metadata.Name == "" {
		return fmt.Errorf("%s: metadata.name is required", d.Kind)
	}
	if id := d.Kind + "/" + d.Metadata.Name; seen[id] {
		return fmt.Errorf("%s is defined twice", id)
	} else {
		seen[id] = true
	}
	for key := range d.Spec {
		if Ignored(key) { // E7: $schema, $comment, x-owner are the author's, never the API's
			delete(d.Spec, key)
		}
	}
	spec, err := normalize(d.Spec)
	if err != nil {
		return fmt.Errorf("%s/%s: %w", d.Kind, d.Metadata.Name, err)
	}
	d.Spec = spec
	if err := checkSecretRefs(k, d.Spec); err != nil {
		return fmt.Errorf("%s/%s: %w", d.Kind, d.Metadata.Name, err)
	}
	return nil
}

// normalize round-trips through JSON so numbers and maps look like the API's.
func normalize(m map[string]any) (map[string]any, error) {
	if m == nil {
		return map[string]any{}, nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(b, &out)
}

var envRef = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)

// secretValues calls f for every secret string of the spec with a setter.
func secretValues(k *Kind, spec map[string]any, f func(field string, v any, set func(string)) error) error {
	for _, field := range k.SecretFields {
		switch v := spec[field].(type) {
		case nil:
		case map[string]any:
			if _, ok := v["secretRef"]; ok && len(v) == 1 { // the field itself is one secretRef
				if err := f(field, v, func(s string) { spec[field] = s }); err != nil {
					return err
				}
				continue
			}
			for sub, x := range v {
				if err := f(field+"."+sub, x, func(s string) { v[sub] = s }); err != nil {
					return err
				}
			}
		default:
			if err := f(field, v, func(s string) { spec[field] = s }); err != nil {
				return err
			}
		}
	}
	return nil
}

// secretRef reads a secret field's reference (A4): `${NAME}` or `{secretRef: env:NAME}` give the
// environment variable; `{secretRef: store:<SecretStore>/<key>}` the wt+secret:// reference the
// server resolves. Anything else (a literal) is rejected.
func secretRef(field string, v any) (env, store string, err error) {
	if s, ok := v.(string); ok {
		if m := envRef.FindStringSubmatch(s); m != nil {
			return m[1], "", nil
		}
	}
	m, _ := v.(map[string]any)
	ref, _ := m["secretRef"].(string)
	if e, ok := strings.CutPrefix(ref, "env:"); ok && envName0.MatchString(e) {
		return e, "", nil
	}
	if st, ok := strings.CutPrefix(ref, "store:"); ok && strings.Contains(st, "/") {
		return "", "wt+secret://" + st, nil
	}
	return "", "", fmt.Errorf("secret field %s must be a ${ENV} or secretRef (env:NAME, store:<SecretStore>/<key>), never a literal value", field)
}

var envName0 = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// checkSecretRefs rejects a secret field that holds anything but a secret reference.
func checkSecretRefs(k *Kind, spec map[string]any) error {
	return secretValues(k, spec, func(field string, v any, _ func(string)) error {
		_, _, err := secretRef(field, v)
		return err
	})
}

// LookupEnv resolves ${ENV} references; tests and the Terraform provider may swap it.
var LookupEnv = os.LookupEnv

// ExpandSecrets returns a copy of spec with its secret references replaced by environment values.
func ExpandSecrets(k *Kind, spec map[string]any) (map[string]any, error) {
	out, err := normalize(spec)
	if err != nil {
		return nil, err
	}
	err = secretValues(k, out, func(field string, v any, set func(string)) error {
		env, store, err := secretRef(field, v)
		if err != nil || store != "" {
			set(store)
			return err
		}
		val, ok := LookupEnv(env)
		if !ok || val == "" {
			return fmt.Errorf("secret field %s: secret not provided (environment variable %s is not set)", field, env)
		}
		set(val)
		return nil
	})
	return out, err
}

// withoutSecrets drops the secret fields: the API never returns them, so they take no part in comparisons.
func withoutSecrets(k *Kind, spec map[string]any) map[string]any {
	out := make(map[string]any, len(spec))
	for f, v := range spec {
		out[f] = v
	}
	for _, f := range k.SecretFields {
		delete(out, f)
	}
	return out
}
