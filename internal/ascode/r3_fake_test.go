package ascode

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeAPI is a small in-memory project API for the round-3 acceptance tests: collections with
// POST/GET/DELETE, `POST batch`, the applies rollback and /v1/meta.
type fakeAPI struct {
	features   []string
	calls      []string // "METHOD rel" of every request below the project, batch ops as "  METHOD rel"
	keys       []string // Idempotency-Key of each POST, in order
	batches    []int    // ops per batch request
	items      map[string][]map[string]any
	seq        int
	rollbackOK bool
	// early answers a whole request before the API sees it (rate limit); true = answered.
	early func(w http.ResponseWriter, r *http.Request, rel string) bool
	// reject refuses one write (also inside a batch); status 0 = accept.
	reject func(method, rel string, body map[string]any) (int, string)
	slept  []time.Duration
	notice bytes.Buffer
}

func (f *fakeAPI) write(method, rel string, body map[string]any) (int, json.RawMessage) {
	if f.reject != nil {
		if st, msg := f.reject(method, rel, body); st != 0 {
			return st, json.RawMessage(msg)
		}
	}
	switch method {
	case http.MethodPost:
		f.seq++
		body["id"] = fmt.Sprintf("%s_%d", rel[:3], f.seq)
		f.items[rel] = append(f.items[rel], body)
		out := map[string]any{"id": body["id"]}
		switch {
		case rel == "credentials", strings.HasSuffix(rel, "/api-keys"), strings.HasSuffix(rel, "/keys"):
			out["token"] = "tok_secret"
		case rel == "change-sources":
			out["secret"] = "cs_secret"
		}
		b, _ := json.Marshal(out)
		return http.StatusCreated, b
	case http.MethodDelete:
		i := strings.LastIndex(rel, "/")
		col, id := rel[:i], rel[i+1:]
		for n, it := range f.items[col] {
			if it["id"] == id {
				f.items[col] = append(f.items[col][:n], f.items[col][n+1:]...)
				return http.StatusNoContent, nil
			}
		}
		return http.StatusNotFound, json.RawMessage(`{"detail":"gone"}`)
	}
	return http.StatusMethodNotAllowed, nil
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/meta" {
		_ = json.NewEncoder(w).Encode(map[string]any{"features": f.features})
		return
	}
	if r.URL.Path == "/v1/projects/prj_t" {
		fmt.Fprint(w, `{"id":"prj_t","org_id":"org_t"}`)
		return
	}
	rel, ok := strings.CutPrefix(r.URL.Path, "/v1/projects/prj_t/")
	if !ok && strings.HasPrefix(r.URL.Path, "/v1/orgs/org_t/") { // a route of the project's org, named whole like an op path
		rel, ok = r.URL.Path, true
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	f.calls = append(f.calls, r.Method+" "+rel)
	if r.Method == http.MethodPost {
		f.keys = append(f.keys, r.Header.Get("Idempotency-Key"))
	}
	if f.early != nil && f.early(w, r, rel) {
		return
	}
	raw, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodGet:
		data := f.items[rel]
		if data == nil {
			data = []map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "next_cursor": nil})
	case rel == "batch":
		var in struct {
			Ops []struct {
				Method, Path string
				Body         map[string]any
			}
		}
		_ = json.Unmarshal(raw, &in)
		f.batches = append(f.batches, len(in.Ops))
		type res struct {
			Status int             `json:"status"`
			Body   json.RawMessage `json:"body"`
		}
		out := struct {
			Results []res `json:"results"`
			Failed  *int  `json:"failed"`
		}{}
		for i, op := range in.Ops {
			f.calls = append(f.calls, "  "+op.Method+" "+op.Path)
			st, b := f.write(op.Method, op.Path, op.Body)
			out.Results = append(out.Results, res{st, b})
			if st >= 400 {
				out.Failed = &i
				break
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case strings.HasSuffix(rel, "/rollback"):
		fmt.Fprintf(w, `{"ok":%v,"objects":[]}`, f.rollbackOK)
	default:
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		st, b := f.write(r.Method, rel, body)
		w.WriteHeader(st)
		_, _ = w.Write(b)
	}
}

// fake starts the API and a client with wtctl's retry policy whose waits go to f.slept (full
// jitter, a fixed clock).
func fake(t *testing.T, features ...string) (*fakeAPI, *Client) {
	t.Helper()
	f := &fakeAPI{features: features, items: map[string][]map[string]any{}, rollbackOK: true}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, "k", "prj_t", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(_ context.Context, d time.Duration) error { f.slept = append(f.slept, d); return nil }
	c.jitter = func() float64 { return 1 }
	c.now = func() time.Time { return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC) }
	c.Retry = RetryCLI(&f.notice)
	return f, c
}

// manifests builds one manifest per "Kind name {spec}" line.
func manifests(t *testing.T, lines ...string) []Doc {
	t.Helper()
	var sb strings.Builder
	for _, l := range lines {
		p := strings.SplitN(l, " ", 3)
		fmt.Fprintf(&sb, "apiVersion: watchtower.dev/v1\nkind: %s\nmetadata: {name: %s}\nspec: %s\n---\n", p[0], p[1], p[2])
	}
	docs, err := ParseDocs([]byte(sb.String()))
	if err != nil {
		t.Fatal(err)
	}
	return docs
}

// applyDocs plans and applies; the plan must succeed.
func applyDocs(t *testing.T, c *Client, docs []Doc, secrets io.Writer) ([]Change, error) {
	t.Helper()
	plan, err := c.Plan(context.Background(), docs, false)
	if err != nil {
		t.Fatal(err)
	}
	return c.Apply(context.Background(), plan, false, secrets)
}

// writes are the calls that are not reads, joined.
func (f *fakeAPI) writes() string {
	var out []string
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, strings.TrimSpace(c))
		}
	}
	return strings.Join(out, ", ")
}
