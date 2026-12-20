package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogMatchAttrsAndLoggerGlob(t *testing.T) {
	o := queryOpts{attrs: repeated{"platform=ebay", "user.id:exists"}, logger: "ebay:*"}
	if got := strings.Join(o.apiAttrs(), " "); got != "platform:eq:ebay user.id:exists logger.name:contains:ebay:" {
		t.Fatalf("apiAttrs = %q", got)
	}
	row := func(attrs map[string]any) map[string]any { return map[string]any{"attrs": attrs} }
	if !o.match(row(map[string]any{"platform": "ebay", "user.id": "u1", "logger.name": "ebay:sync"})) {
		t.Fatal("matching row rejected")
	}
	if o.match(row(map[string]any{"platform": "ebay", "user.id": "u1", "logger.name": "etsy:sync"})) {
		t.Fatal("logger glob ignored")
	}
	if o.match(row(map[string]any{"platform": "etsy", "user.id": "u1", "logger.name": "ebay:x"})) {
		t.Fatal("attr eq ignored")
	}
}

func TestKeysRotateWritesEnvNeverPrints(t *testing.T) {
	const secret = "wti_supersecretvalue"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/credentials"):
			_, _ = w.Write([]byte(`{"data":[{"id":"crd_1","name":"api","prefix":"wti_sup"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/prj_1/credentials/crd_1/rotate":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"crd_2","name":"api","prefix":"wti_sup","token":"` + secret + `","secret":"` + secret + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), ".env")
	var out bytes.Buffer
	for _, js := range []string{"", "--json"} {
		args := []string{"rotate", "api", "--write-env", file, "--api", srv.URL, "--key", "k", "--project", "prj_1"}
		if js != "" {
			args = append(args, js)
		}
		if err := keysMain(context.Background(), args, &out); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(out.String(), secret) {
		t.Fatalf("secret printed: %s", out.String())
	}
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), "WT_INGEST_KEY="+secret) {
		t.Fatalf("env file: %s", b)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

// `--scopes` is taken as `--scope`, and a missing name answers with the keys usage.
func TestKeysCreateFlagsAreForgiving(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"data":[{"id":"env_1","name":"production"}],"next_cursor":null}`))
			return
		}
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"name":"cron","prefix":"p","token":"wti_x"}`))
	}))
	defer srv.Close()
	conn := []string{"--api", srv.URL, "--key", "k", "--project", "prj_1"}
	var out bytes.Buffer
	file := filepath.Join(t.TempDir(), ".env")
	args := append([]string{"create", "cron", "--scopes", "ingest:checkins", "--write-env", file}, conn...)
	if err := keysMain(context.Background(), args, &out); err != nil || !strings.Contains(body, `"ingest:checkins"`) {
		t.Fatalf("%v: %s", err, body)
	}
	err := keysMain(context.Background(), append([]string{"create"}, conn...), &out)
	if err == nil || err.Error() != keysUsage {
		t.Fatalf("usage: %v", err)
	}
}

func TestDevSinkPrintsJSONLogs(t *testing.T) {
	var out bytes.Buffer
	p := &devPrinter{out: &out, show: "logs,traces,metrics"}
	srv := httptest.NewServer(p.mux())
	defer srv.Close()
	body := `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"api"}}]},
	  "scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","severityNumber":17,"severityText":"ERROR",
	  "body":{"stringValue":"boom"},"attributes":[{"key":"platform","value":{"stringValue":"ebay"}}]}]}]}]}`
	resp, err := http.Post(srv.URL+"/v1/logs", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := out.String(); !strings.Contains(got, "api") || !strings.Contains(got, "ERROR boom") || !strings.Contains(got, "platform=ebay") {
		t.Fatalf("output %q", got)
	}
	p.json, out = true, bytes.Buffer{}
	resp, _ = http.Post(srv.URL+"/v1/logs", "application/json", strings.NewReader(body))
	resp.Body.Close()
	var rec map[string]any
	if err := json.Unmarshal(out.Bytes(), &rec); err != nil || rec["body"] != "boom" {
		t.Fatalf("json %q %v", out.String(), err)
	}
}

func TestTokenFromEnvAndFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("WT_API_KEY", "")
	t.Setenv("WT_TOKEN", "")
	t.Setenv("WT_PROJECT", "")
	_ = os.MkdirAll(filepath.Join(dir, "watchtower"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "watchtower", "token"), []byte("wtu_file\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "watchtower", "project"), []byte("prj_f\n"), 0o600)
	t.Setenv("WT_TOKEN", "wtu_env")
	tokenFromEnv()
	tokenFromFile()
	if os.Getenv("WT_API_KEY") != "wtu_env" || os.Getenv("WT_PROJECT") != "prj_f" {
		t.Fatalf("key %q project %q", os.Getenv("WT_API_KEY"), os.Getenv("WT_PROJECT"))
	}
	t.Setenv("WT_API_KEY", "")
	t.Setenv("WT_TOKEN", "")
	tokenFromFile()
	if os.Getenv("WT_API_KEY") != "wtu_file" {
		t.Fatalf("file token not read: %q", os.Getenv("WT_API_KEY"))
	}
}
