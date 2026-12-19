package ascode

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManagedKey(t *testing.T) {
	cases := []struct {
		labels map[string]any
		want   string
	}{
		{map[string]any{"managed": "service_silent", "service": "checkout"}, "service_silent/checkout"},
		{map[string]any{"managed": "crash_loop"}, "crash_loop"},
		{map[string]any{"team": "a"}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := managedKey(map[string]any{"labels": c.labels}); got != c.want {
			t.Errorf("%v: %q, want %q", c.labels, got, c.want)
		}
	}
	for _, n := range []string{"ManagedRuleOverride", "AlertSettings", "ServiceSettings"} {
		if ByKind(n) == nil {
			t.Errorf("kind %s missing", n)
		}
	}
}

func TestServiceSettingsListAndExport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/prj_t/services/settings" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"service":"cron","reports":"on_problem_only"}],"next_cursor":null}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k", "prj_t", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	docs, err := c.Export(context.Background(), []string{"ServiceSettings"})
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 || docs[0].Metadata.Name != "cron" || docs[0].Spec["reports"] != "on_problem_only" || docs[0].Spec["service"] != nil {
		t.Fatalf("export %+v", docs)
	}
}
