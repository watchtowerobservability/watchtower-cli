package ascodetest

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
)

// Enforce makes the fake refuse (422) what the real API refuses: request bodies are checked against
// the OpenAPI document at path (an unknown field, a missing required one, a wrong type) and against
// the handlers' rules the document does not carry. It also seeds the `production` environment every
// new project has.
func (s *Server) Enforce(t testing.TB, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &s.schema)
	}
	if err != nil {
		t.Fatal(err)
	}
	// contract: a monitor's `tags` (in a snapshot made before the server had them)
	for _, route := range [][2]string{{"POST", "monitors"}, {"PUT", "monitors/{id}"}} {
		schema, _ := s.requestSchema(route[0], route[1])
		for _, m := range []map[string]any{schema, s.component("MonitorSpec")} {
			if props := dig(m, "properties"); props != nil && props["tags"] == nil {
				props["tags"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store["Environment"] = map[string]map[string]any{"env_1": {"id": "env_1", "name": "production"}}
}

// asStored drops what a create reads and a read never returns.
func asStored(kind string, body map[string]any) {
	switch kind {
	case "Receiver":
		delete(body, "secrets")
	case "Dashboard":
		if body["fromTemplate"] != nil {
			body["spec"] = map[string]any{"version": 1}
		}
		delete(body, "fromTemplate")
		delete(body, "service")
	}
}

func dig(m map[string]any, path ...string) map[string]any {
	for _, p := range path {
		m, _ = m[p].(map[string]any)
	}
	return m
}

// requestSchema is the JSON body schema of method on /v1/projects/{prj}/<rel>; a literal path
// segment wins over a `{parameter}`.
func (s *Server) requestSchema(method, rel string) (map[string]any, bool) {
	want := strings.Split("/v1/projects/{prj}/"+rel, "/")
	if strings.HasPrefix(rel, "/v1/") {
		want = strings.Split(rel, "/")
	}
	best, wild := map[string]any(nil), 1<<30
	for p, item := range dig(s.schema, "paths") {
		got := strings.Split(p, "/")
		if len(got) != len(want) {
			continue
		}
		n, ok := 0, true
		for i := range got {
			if strings.HasPrefix(got[i], "{") {
				n++
			} else if got[i] != want[i] {
				ok = false
			}
		}
		m, _ := item.(map[string]any)
		if op := dig(m, strings.ToLower(method)); ok && op != nil && n < wild {
			best, wild = op, n
		}
	}
	return dig(best, "requestBody", "content", "application/json", "schema"), best != nil
}

func (s *Server) component(name string) map[string]any {
	return dig(s.schema, "components", "schemas", name)
}

// check returns the first thing wrong with v. An object schema that names properties is closed:
// the handlers deny unknown fields also where the document does not say so.
func (s *Server) check(schema map[string]any, v any, at string) string {
	if ref, _ := schema["$ref"].(string); ref != "" {
		return s.check(s.component(ref[strings.LastIndex(ref, "/")+1:]), v, at)
	}
	for _, union := range []string{"oneOf", "anyOf"} {
		if all, _ := schema[union].([]any); len(all) > 0 {
			problem := ""
			for _, b := range all {
				m, _ := b.(map[string]any)
				if m["type"] == "null" {
					continue
				}
				if problem = s.check(m, v, at); problem == "" {
					return ""
				}
			}
			if v == nil {
				return ""
			}
			return problem
		}
	}
	var types []any
	switch t := schema["type"].(type) {
	case string:
		types = []any{t}
	case []any:
		types = t
	}
	got := "null"
	switch x := v.(type) {
	case bool:
		got = "boolean"
	case string:
		got = "string"
	case float64:
		got = "number"
		if x == math.Trunc(x) && slices.Contains(types, any("integer")) {
			got = "integer"
		}
	case []any:
		got = "array"
	case map[string]any:
		got = "object"
	}
	if len(types) > 0 && !slices.Contains(types, any(got)) {
		return fmt.Sprintf("%s: %s is not %v", at, got, types)
	}
	switch x := v.(type) {
	case []any:
		items, _ := schema["items"].(map[string]any)
		for i, el := range x {
			if p := s.check(items, el, fmt.Sprintf("%s[%d]", at, i)); p != "" {
				return p
			}
		}
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		req, _ := schema["required"].([]any)
		for _, r := range req {
			if _, ok := x[fmt.Sprint(r)]; !ok {
				return fmt.Sprintf("%s.%v: required", at, r)
			}
		}
		for f, el := range x {
			p, known := props[f].(map[string]any)
			if !known && props != nil && schema["additionalProperties"] != true {
				if p, known = schema["additionalProperties"].(map[string]any); !known {
					return fmt.Sprintf("%s.%s: unknown field", at, f)
				}
			}
			if problem := s.check(p, el, at+"."+f); problem != "" {
				return problem
			}
		}
	}
	return ""
}

func validTags(v any) bool {
	list, ok := v.([]any)
	for i, el := range list {
		t, str := el.(string)
		ok = ok && str && t != "" && len([]rune(t)) <= 100 && strings.TrimSpace(t) == t && !slices.Contains(list[:i], el)
	}
	return ok && len(list) <= 50
}

// refuse is the 422 of one write, "" when the API would take it.
func (s *Server) refuse(method, rel string, body map[string]any) string {
	schema, found := s.requestSchema(method, rel)
	if !found {
		return method + " " + rel + ": no such route"
	}
	kind, _, _ := strings.Cut(rel, "/")
	config, _ := body["config"].(map[string]any)
	if kind == "monitors" { // `config` is one schema per monitor kind, chosen by `kind`
		of := fmt.Sprint(body["kind"])
		if of == "" || body["config"] == nil {
			return "body.config: required"
		}
		variant := s.component("Monitor" + strings.ToUpper(of[:1]) + of[1:] + "Config")
		if variant != nil {
			if p := s.check(variant, config, "body.config"); p != "" {
				return p
			}
		}
		rest := map[string]any{}
		for f, v := range body {
			if f != "config" {
				rest[f] = v
			}
		}
		if v, ok := body["tags"]; ok && !validTags(v) { // monitors.rs `valid_tags`
			return "body.tags: at most 50 unique tags of 1 to 100 characters, no surrounding spaces"
		}
		rest["config"] = map[string]any{}
		if body["env_id"] == nil {
			return "env_id: required"
		}
		if s.store["Environment"][fmt.Sprint(body["env_id"])] == nil {
			return "env_id: not an environment of this project"
		}
		full := s.resolved(schema)
		props, _ := full["properties"].(map[string]any)
		props["config"] = map[string]any{}
		return s.check(full, rest, "body")
	}
	if p := s.check(schema, body, "body"); p != "" {
		return p
	}
	switch kind {
	case "receivers":
		return receiverRules(body, config)
	case "monitor-defaults":
		return defaultsRules(body)
	case "ci-sources":
		m, _ := body["mapping"].(map[string]any)
		_, service := m["service"].(string)
		_, release := m["release"].(string)
		if body["provider"] == "generic" && !(service && release) {
			return "a generic source needs mapping.service and mapping.release"
		}
		for f := range m {
			if !slices.Contains([]string{"service", "release", "status", "env", "success_values"}, f) {
				return "mapping." + f + " is not allowed"
			}
		}
	}
	return ""
}

// resolved is a copy of schema (following its $ref) whose properties may be edited.
func (s *Server) resolved(schema map[string]any) map[string]any {
	if ref, _ := schema["$ref"].(string); ref != "" {
		schema = s.component(ref[strings.LastIndex(ref, "/")+1:])
	}
	var out map[string]any
	b, _ := json.Marshal(schema)
	_ = json.Unmarshal(b, &out)
	return out
}

// receiverRules mirrors receivers_kinds.rs and webhook_secrets: no credential in the public
// `config`, and a webhook needs `secrets.url`.
func receiverRules(body, config map[string]any) string {
	kind := fmt.Sprint(body["kind"])
	urlKinds := []string{"webhook", "slack_webhook", "teams_webhook", "discord", "google_chat", "rocketchat", "dingding",
		"wecom", "squadcast", "mattermost", "incidentio", "sensugo", "alertmanager", "posthog", "kafka_rest"}
	for f := range config {
		if slices.Contains([]string{"secret", "signing_secret", "token", "bot_token", "access_token", "app_token", "password",
			"api_key", "routing_key", "integration_key", "secret_key", "webhook_url"}, f) || f == "url" && slices.Contains(urlKinds, kind) {
			return fmt.Sprintf("config.%s: `%s` is a credential: send it as secrets.%s", f, f, f)
		}
	}
	if kind == "webhook" {
		secrets, _ := body["secrets"].(map[string]any)
		if u, _ := secrets["url"].(string); !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return "webhook secrets need an http(s) url"
		}
	}
	return ""
}

// defaultsRules mirrors wt-store-fleet monitor_defaults::validate.
func defaultsRules(body map[string]any) string {
	one := func(match, set any) string {
		m, ok := match.(map[string]any)
		if !ok {
			return "match: must be an object"
		}
		for f, v := range m {
			if _, str := v.(string); !str || !slices.Contains([]string{"name", "nameGlob", "managedBy", "service"}, f) {
				return "match." + f + ": not allowed"
			}
		}
		st, ok := set.(map[string]any)
		if !ok {
			return "set: must be an object"
		}
		for f := range st {
			if !slices.Contains([]string{"grace_s", "max_runtime_s", "failure_threshold", "recovery_threshold", "severity", "tags", "notify"}, f) {
				return "set." + f + ": unknown key"
			}
		}
		return ""
	}
	if p := one(body["match"], body["set"]); p != "" {
		return p
	}
	list, _ := body["overrides"].([]any)
	for _, o := range list {
		m, _ := o.(map[string]any)
		if p := one(m["match"], m["set"]); p != "" {
			return "overrides." + p
		}
	}
	return ""
}
