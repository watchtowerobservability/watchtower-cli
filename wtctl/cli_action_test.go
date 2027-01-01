package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func actionServer(t *testing.T, got *[]string, bodies *[]map[string]any) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = append(*got, r.Method+" "+r.URL.RequestURI())
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		*bodies = append(*bodies, m)
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/projects/p/actions":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":"rca_1","name":"x","secret_names":["token"]}`))
		case r.URL.Path == "/v1/projects/p/actions/rca_1/test":
			_, _ = w.Write([]byte(`{"sent":false,"request":{"method":"POST","url":"https://c/api/v1/deploy?uuid=abc","header_names":["Authorization"],"body_bytes":0},"status":null,"elapsed_ms":null,"error":null}`))
		case r.Method == "DELETE":
			w.WriteHeader(204)
		case r.URL.Path == "/v1/projects/p/actions":
			_, _ = w.Write([]byte(`{"data":[{"id":"rca_1","name":"x","preset":"coolify_deploy"}],"next_cursor":null}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestActionCreateSendsSecretsFromEnvOnly(t *testing.T) {
	var got []string
	var bodies []map[string]any
	api := actionServer(t, &got, &bodies)
	t.Setenv("WT_TEST_COOLIFY", "tok-123")
	t.Setenv("WT_TEST_HDR", "hv")
	common := []string{"--api", api, "--key", "k", "--project", "p"}
	var out bytes.Buffer
	args := append([]string{"create", "redeploy", "--monitor", "mon_1", "--preset", "coolify_deploy", "--param", "base_url=https://c", "--param", "uuid=abc",
		"--token-env", "WT_TEST_COOLIFY", "--secret-header", "X-Key=WT_TEST_HDR", "--cooldown", "900"}, common...)
	if err := actionMain(context.Background(), args, &out); err != nil {
		t.Fatal(err)
	}
	b := bodies[0]
	s, _ := b["secrets"].(map[string]any)
	p, _ := b["params"].(map[string]any)
	if b["monitor_id"] != "mon_1" || b["preset"] != "coolify_deploy" || p["uuid"] != "abc" || s["token"] != "tok-123" || s["X-Key"] != "hv" || b["cooldown_s"] != float64(900) {
		t.Fatalf("body %v", b)
	}
	if _, set := b["max_attempts"]; set || b["rule_id"] != nil || b["url"] != nil {
		t.Fatalf("only the flags given are sent: %v", b)
	}
	if strings.Contains(out.String(), "tok-123") {
		t.Fatal("a secret was printed")
	}
}

func TestActionCreateRejects(t *testing.T) {
	t.Setenv("WT_TEST_EMPTY", "")
	common := []string{"--api", "http://127.0.0.1:1", "--key", "k", "--project", "p"}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no target":      {[]string{"create", "a", "--preset", "x"}, "exactly one of --monitor"},
		"two targets":    {[]string{"create", "a", "--monitor", "m", "--alert-rule", "r", "--preset", "x"}, "exactly one of --monitor"},
		"no call":        {[]string{"create", "a", "--monitor", "m"}, "exactly one of --preset"},
		"preset and url": {[]string{"create", "a", "--monitor", "m", "--preset", "x", "--url", "https://h"}, "exactly one of --preset"},
		"unset token":    {[]string{"create", "a", "--monitor", "m", "--preset", "x", "--token-env", "WT_TEST_EMPTY"}, "WT_TEST_EMPTY"},
		"bad param":      {[]string{"create", "a", "--monitor", "m", "--preset", "x", "--param", "novalue"}, "NAME=value"},
	} {
		err := actionMain(context.Background(), append(c.args, common...), io.Discard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want %q", name, err, c.want)
		}
	}
}

func TestActionTestListDelete(t *testing.T) {
	var got []string
	var bodies []map[string]any
	api := actionServer(t, &got, &bodies)
	common := []string{"--api", api, "--key", "k", "--project", "p"}
	var out bytes.Buffer
	if err := actionMain(context.Background(), append([]string{"test", "rca_1"}, common...), &out); err != nil {
		t.Fatal(err)
	}
	if bodies[0]["send"] != false || !strings.Contains(out.String(), "POST https://c/api/v1/deploy?uuid=abc") || !strings.Contains(out.String(), "Authorization") || !strings.Contains(out.String(), "nothing was sent") {
		t.Fatalf("sent %v out %s", bodies[0], out.String())
	}
	out.Reset()
	if err := actionMain(context.Background(), append([]string{"test", "rca_1", "--send"}, common...), &out); err != nil || bodies[1]["send"] != true {
		t.Fatalf("err %v body %v", err, bodies[1])
	}
	out.Reset()
	if err := actionMain(context.Background(), append([]string{"list", "--monitor", "mon_1"}, common...), &out); err != nil || !strings.Contains(out.String(), "rca_1") {
		t.Fatalf("err %v out %s", err, out.String())
	}
	if !strings.Contains(got[2], "/actions?limit=200&monitor=mon_1") && !strings.Contains(got[2], "monitor=mon_1") {
		t.Fatalf("filter not sent: %v", got)
	}
	if err := actionMain(context.Background(), append([]string{"delete", "rca_1"}, common...), io.Discard); err != nil || got[len(got)-1] != "DELETE /v1/projects/p/actions/rca_1" {
		t.Fatalf("err %v calls %v", err, got)
	}
}
