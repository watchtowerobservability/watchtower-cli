package ascode

import (
	"context"
	"testing"
)

func TestMergeLiveKeepsUnnamedFields(t *testing.T) {
	c := &Client{openapiTried: true, openapi: map[string]any{
		"paths": map[string]any{"/v1/projects/{prj}/alert-rules/{id}": map[string]any{"put": map[string]any{
			"requestBody": map[string]any{"content": map[string]any{"application/json": map[string]any{
				"schema": map[string]any{"$ref": "#/components/schemas/R"}}}}}}},
		"components": map[string]any{"schemas": map[string]any{"R": map[string]any{
			"properties": map[string]any{"name": map[string]any{}, "query": map[string]any{}, "severity": map[string]any{}, "labels": map[string]any{}}}}},
	}}
	k := ByKind("AlertRule")
	body := map[string]any{"name": "r", "query": "new"}
	live := map[string]any{"id": "rul_1", "name": "r", "query": "old", "severity": "warn", "labels": nil, "next_eval_at": "x"}
	c.mergeLive(context.Background(), k, body, live)
	if body["query"] != "new" || body["severity"] != "warn" {
		t.Fatalf("merge: %v", body)
	}
	for _, f := range []string{"id", "next_eval_at", "labels"} {
		if _, ok := body[f]; ok {
			t.Fatalf("%s copied: %v", f, body)
		}
	}
}
