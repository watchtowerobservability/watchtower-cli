package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDaysDur(t *testing.T) {
	var d daysDur
	if d.Set("7d") != nil || time.Duration(d) != 7*24*time.Hour {
		t.Fatal("7d")
	}
	if d.Set("90m") != nil || time.Duration(d) != 90*time.Minute {
		t.Fatal("90m")
	}
	if d.Set("xd") == nil || d.Set("0d") == nil {
		t.Fatal("bad days accepted")
	}
}

// backtest of a name that is an ops_digest schedule, not a rule, previews the digest.
func TestBacktestDigestPreview(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/alert-rules"):
			_, _ = w.Write([]byte(`{"data":[],"next_cursor":null}`))
		case strings.HasSuffix(r.URL.Path, "/report-schedules"):
			_, _ = w.Write([]byte(`{"data":[{"id":"s1","name":"daily","kind":"ops_digest"}],"next_cursor":null}`))
		case strings.HasSuffix(r.URL.Path, "/report-schedules/s1/preview"):
			if r.URL.Query().Get("from") == "" {
				t.Error("no from")
			}
			_, _ = w.Write([]byte(`{"rows":[["top_group","ebay 403",12],["excluded","ipfs",40]]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var out bytes.Buffer
	err := alertsMain(context.Background(), []string{"backtest", "--api", srv.URL, "--key", "k", "--project", "p", "--since", "7d", "daily"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ebay 403 (12)") || !strings.Contains(out.String(), "2 row(s), nothing sent") {
		t.Fatalf("out %s", out.String())
	}
	err = alertsMain(context.Background(), []string{"backtest", "--api", srv.URL, "--key", "k", "--project", "p", "nope"}, &out)
	if err == nil || !strings.Contains(err.Error(), `no alert rule "nope"`) {
		t.Fatalf("err %v", err)
	}
}

// `receivers test <name>` resolves the name and posts the waiting test; a failed delivery errors.
func TestReceiversTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/p/receivers":
			_, _ = w.Write([]byte(`{"data":[{"id":"rcv_1","name":"ops-mail","kind":"email"}],"next_cursor":null}`))
		case "/v1/projects/p/receivers/rcv_1/test":
			_, _ = w.Write([]byte(`{"notification_id":"n1","delivery":"failed","reason":"bounced"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var out bytes.Buffer
	err := receiversMain(context.Background(), []string{"test", "--api", srv.URL, "--key", "k", "--project", "p", "ops-mail"}, &out)
	if err == nil || !strings.Contains(err.Error(), "bounced") || !strings.Contains(out.String(), "email test to ops-mail: notification n1, delivery failed (bounced)") {
		t.Fatalf("err %v out %s", err, out.String())
	}
	err = receiversMain(context.Background(), []string{"test", "--api", srv.URL, "--key", "k", "--project", "p", "nope"}, &out)
	if err == nil || !strings.Contains(err.Error(), `no receiver "nope"`) {
		t.Fatalf("err %v", err)
	}
}
