package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestDeployMarkDefaultsServicesAndPrintsReleaseURL(t *testing.T) {
	clearDeployEnv(t)
	t.Setenv("WT_WEB_URL", "")
	var mu sync.Mutex
	var deployed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/environments"):
			_, _ = w.Write([]byte(`{"data":[{"id":"env_1","name":"production"}]}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/services"):
			if r.URL.Query().Get("env_id") != "env_1" {
				t.Errorf("env_id = %q", r.URL.Query().Get("env_id"))
			}
			if r.URL.Query().Get("cursor") == "" {
				_, _ = w.Write([]byte(`{"data":[{"service":"api","kind":"app"},{"service":"postgres","kind":"infra"}],"next_cursor":"c2"}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"service":"worker","kind":"job"}],"next_cursor":null}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/deployments"):
			var d struct{ Service, Version string }
			_ = json.NewDecoder(r.Body).Decode(&d)
			mu.Lock()
			deployed = append(deployed, d.Service+"@"+d.Version)
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	var out bytes.Buffer
	args := []string{"mark", "--sha", "abc1234", "--dir", t.TempDir(), "--api", srv.URL, "--key", "k", "--project", "prj_1"}
	if err := deployMain(context.Background(), args, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Join(deployed, ",") != "api@abc1234,worker@abc1234" {
		t.Fatalf("deployed %v", deployed)
	}
	if want := "release: " + srv.URL + "/releases?project=prj_1&release=abc1234\n"; !strings.HasSuffix(out.String(), want) {
		t.Fatalf("output %q lacks %q", out.String(), want)
	}
}

func TestReleaseURLWebOverride(t *testing.T) {
	t.Setenv("WT_WEB_URL", "https://app.example/")
	if got := releaseURL("https://api.example", "a~b", "web@1.2"); got != "https://app.example/releases?project=a~b&release=web%401.2" {
		t.Fatal(got)
	}
}
