package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// B-D: create and delete say why they failed (a missing flag, the API's answer), never just the usage.
func TestProjectCreateAndDeleteSayWhy(t *testing.T) {
	t.Setenv("WT_API_KEY", "")
	t.Setenv("WT_ORG", "")
	ctx := context.Background()
	var out bytes.Buffer
	for args, want := range map[string]string{
		"create --ephemeral":                      "--name is required",
		"create --name x":                         "--ephemeral is required",
		"create --ephemeral --name x --org org_1": "no API key",
		"delete":                                    "give one project id",
		"delete prj_1 --api http://127.0.0.1:1":     "no API key",
		"create --ephemeral --name x extra --key k": "unexpected argument",
	} {
		if err := projectMain(ctx, strings.Fields(args), &out); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", args, err, want)
		}
	}
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.Method {
		case http.MethodPost:
			http.Error(w, `{"detail":"slug: taken"}`, http.StatusUnprocessableEntity)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	conn := []string{"--api", srv.URL, "--key", "k"}
	err := projectMain(ctx, append([]string{"create", "--ephemeral", "--name", "x", "--org", "org_1"}, conn...), &out)
	if err == nil || !strings.Contains(err.Error(), "slug: taken") || strings.Contains(err.Error(), "usage:") {
		t.Fatalf("create must print the API error: %v", err)
	}
	if err := projectMain(ctx, append([]string{"delete", "prj_1"}, conn...), &out); err != nil || !strings.Contains(out.String(), "deleted prj_1") {
		t.Fatalf("delete with a positional id: %v %s", err, out.String())
	}
	if got := strings.Join(calls, ", "); got != "POST /v1/orgs/org_1/projects, DELETE /v1/projects/prj_1" {
		t.Fatalf("calls: %s", got)
	}
}

func TestScratchBody(t *testing.T) {
	b := scratchBody("Crossly Scratch!", "", 2*time.Hour)
	if b["ttl_s"] != int64(7200) || b["ephemeral"] != true || b["name"] != "Crossly Scratch!" {
		t.Fatalf("body %v", b)
	}
	if s, _ := b["slug"].(string); !strings.HasPrefix(s, "crossly-scratch-") {
		t.Fatalf("slug %q", s)
	}
	if b := scratchBody("x", "mine", time.Hour); b["slug"] != "mine" {
		t.Fatalf("explicit slug lost: %v", b)
	}
}

// Contract A: --rate-limit-low sends rate_limit_test: true, and only to a server that has the feature.
func TestProjectCreateRateLimitLow(t *testing.T) {
	features, body := `["rate_limit_test"]`, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/meta" {
			_, _ = w.Write([]byte(`{"features":` + features + `}`))
			return
		}
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = w.Write([]byte(`{"id":"prj_1","slug":"x","ephemeral":{"expires_at":"t","token":"wtk_1"}}`))
	}))
	defer srv.Close()
	args := []string{"create", "--ephemeral", "--rate-limit-low", "--name", "x", "--org", "org_1", "--api", srv.URL, "--key", "k"}
	var out bytes.Buffer
	if err := projectMain(context.Background(), args, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `"rate_limit_test":true`) || !strings.Contains(body, `"ephemeral":true`) {
		t.Fatalf("body %s", body)
	}
	features, body = `["batch"]`, ""
	err := projectMain(context.Background(), args, &out)
	if err == nil || !strings.Contains(err.Error(), "rate_limit_test") || body != "" {
		t.Fatalf("an older server must be refused before the create: %v, body %q", err, body)
	}
}
