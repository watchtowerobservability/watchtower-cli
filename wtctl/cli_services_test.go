package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServicesSettings(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+string(b))
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			_, _ = w.Write([]byte(`{"service":"cron","reports":"on_problem_only"}`))
			return
		}
		_, _ = w.Write([]byte(`{"service":"cron","reports":"always"}`))
	}))
	defer srv.Close()
	base := []string{"--api", srv.URL, "--key", "wtk_x", "--project", "p1"}
	var out bytes.Buffer
	if err := servicesMain(context.Background(), append([]string{"settings", "cron"}, base...), &out); err != nil {
		t.Fatal(err)
	}
	if err := servicesMain(context.Background(), append([]string{"settings", "cron", "--reports", "on_problem_only"}, base...), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "cron\treports=always\ncron\treports=on_problem_only\n" {
		t.Fatalf("out %q", out.String())
	}
	if !strings.HasPrefix(got[1], `PATCH /v1/projects/p1/services/cron/settings {"reports":"on_problem_only"}`) {
		t.Fatalf("calls %v", got)
	}
	if servicesMain(context.Background(), append([]string{"settings", "cron", "--reports", "never"}, base...), &out) == nil {
		t.Fatal("bad --reports must fail")
	}
}
