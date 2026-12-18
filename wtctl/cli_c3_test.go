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

func TestReceiversTestDryRunAndConditionsCloseAll(t *testing.T) {
	bodies := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies[r.URL.Path] = string(b)
		switch r.URL.Path {
		case "/v1/projects/p/receivers":
			_, _ = w.Write([]byte(`{"data":[{"id":"rcv_1","name":"ops"}]}`))
		case "/v1/projects/p/receivers/rcv_1/test":
			_, _ = w.Write([]byte(`{"notification_id":"n1","delivery":"dry_run"}`))
		case "/v1/projects/p/conditions/close":
			_, _ = w.Write([]byte(`{"closed":3}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	flags := []string{"--api", srv.URL, "--key", "k", "--project", "p"}
	var out bytes.Buffer
	if err := receiversMain(context.Background(), append([]string{"test", "ops", "--dry-run"}, flags...), &out); err != nil {
		t.Fatal(err)
	}
	if got := bodies["/v1/projects/p/receivers/rcv_1/test"]; got != `{"dry_run":true}` {
		t.Fatalf("test body %q", got)
	}
	if err := conditionsMain(context.Background(), append([]string{"close-all"}, flags...), &out); err == nil {
		t.Fatal("close-all without --key-prefix must fail")
	}
	if err := conditionsMain(context.Background(), append([]string{"close-all", "--key-prefix", "sync:"}, flags...), &out); err != nil {
		t.Fatal(err)
	}
	if got := bodies["/v1/projects/p/conditions/close"]; got != `{"key_prefix":"sync:"}` {
		t.Fatalf("close body %q", got)
	}
	if !strings.Contains(out.String(), "closed 3 under sync:") {
		t.Fatalf("out %q", out.String())
	}
}
