package ascode

import (
	"context"
	"strings"
)

// KindSchemas derives a JSON Schema per kind from the API's OpenAPI document (A6): a kind's spec
// accepts exactly what its create endpoint accepts, so a field the API learns (inline `slo` on a
// Monitor, `fromTemplate` on an AlertRule) is valid in a manifest with no edit here. The result is
// one schema document: `$defs` holds each kind's spec, `components.schemas` the referenced API
// schemas (so the OpenAPI `$ref`s resolve), and the top level accepts a manifest of any kind.
// Kinds whose create body the document does not describe get an open object.
func KindSchemas(openapi map[string]any) map[string]any {
	c := &Client{openapi: openapi, openapiTried: true}
	defs := map[string]any{}
	var oneOf []any
	for _, k := range Kinds {
		spec := map[string]any{"type": "object"}
		if k.ops == nil {
			m, t := route(k, OpCreate)
			if s := c.requestSchema(context.Background(), m, t); s != nil {
				spec = s
			}
		}
		defs[k.Name] = spec
		oneOf = append(oneOf, map[string]any{
			"properties": map[string]any{
				"kind": map[string]any{"const": k.Name},
				"spec": map[string]any{"$ref": "#/$defs/" + k.Name},
			},
		})
	}
	comps := map[string]any{}
	all, _ := openapi["components"].(map[string]any)
	schemas, _ := all["schemas"].(map[string]any)
	collectRefs(defs, schemas, comps)
	return map[string]any{
		"$schema":  "https://json-schema.org/draft/2020-12/schema",
		"title":    "Watchtower manifest (" + APIVersion + ")",
		"type":     "object",
		"required": []any{"apiVersion", "kind", "metadata"},
		"properties": map[string]any{
			"apiVersion": map[string]any{"const": APIVersion},
			"kind":       map[string]any{"enum": anyList(KindNames())},
			"metadata": map[string]any{"type": "object", "required": []any{"name"}, "properties": map[string]any{
				"name": map[string]any{"type": "string"}, "labels": map[string]any{"type": "object"},
			}},
		},
		"oneOf":      oneOf,
		"$defs":      defs,
		"components": map[string]any{"schemas": comps},
	}
}

func anyList(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// collectRefs copies every components/schemas entry v references (transitively) into out.
func collectRefs(v any, schemas, out map[string]any) {
	switch t := v.(type) {
	case map[string]any:
		if ref, _ := t["$ref"].(string); strings.HasPrefix(ref, "#/components/schemas/") {
			name := strings.TrimPrefix(ref, "#/components/schemas/")
			if _, done := out[name]; !done && schemas[name] != nil {
				out[name] = schemas[name]
				collectRefs(schemas[name], schemas, out)
			}
		}
		for _, e := range t {
			collectRefs(e, schemas, out)
		}
	case []any:
		for _, e := range t {
			collectRefs(e, schemas, out)
		}
	}
}

// OpenAPI returns the API's OpenAPI document (fetched once), or nil when the server has none.
func (c *Client) OpenAPI(ctx context.Context) map[string]any {
	if !c.openapiTried {
		c.openapiTried = true
		c.openapi = c.fetchOpenAPI(ctx)
	}
	return c.openapi
}
