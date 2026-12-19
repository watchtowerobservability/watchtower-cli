package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestWhoRowsFiltersAndJoins(t *testing.T) {
	rows := []map[string]any{
		{"policy": "Crossly on-call", "user": "Ana", "reachable": false, "via": []any{}, "disabled": []any{"contact:email rcv_1"}},
		{"policy": "other", "user": "Bo", "reachable": true, "via": []any{"email", "sms"}, "disabled": []any{}},
	}
	got := whoRows(rows, "Crossly on-call")
	want := []map[string]any{{"policy": "Crossly on-call", "user": "Ana", "reachable": false, "via": "-", "disabled": "contact:email rcv_1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if all := whoRows(rows, ""); len(all) != 2 || all[1]["via"] != "email, sms" {
		t.Fatalf("got %v", all)
	}
	if rows[0]["via"] == "-" {
		t.Fatal("input rows were modified")
	}
}

// `oncall who` sends no ?limit= (the route knows only `policy` and answers 400 to anything else)
// and shows the person's name and email when the API gives them.
func TestOncallWhoSendsNoLimitAndNamesThePerson(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			http.Error(w, `{"detail":"unknown parameter `+r.URL.RawQuery+`"}`, http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"policy":"p","user":"usr_1","user_name":"Ana","user_email":"ana@example.com","reachable":true,"via":["email"],"disabled":[]},
			{"policy":"p","user":"usr_2","reachable":false,"via":[],"disabled":[]}]}`))
	}))
	defer srv.Close()
	var out bytes.Buffer
	if err := oncallMain(context.Background(), []string{"who", "--api", srv.URL, "--key", "k", "--project", "p"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "Ana <ana@example.com>") || !strings.Contains(got, "usr_2") {
		t.Fatalf("out %q", got)
	}
}

// Without --api and $WT_API_URL every command falls back to the hosted API.
func TestDefaultAPIForEveryCommand(t *testing.T) {
	t.Chdir(t.TempDir()) // no .watchtower.json above
	o := apiOpts{key: "k", project: "prj_1"}
	base, err := o.base()
	if err != nil || base != defaultAPI+"/v1/projects/prj_1" {
		t.Fatalf("base %q, %v", base, err)
	}
	if orDefaultAPI("https://self.example") != "https://self.example" {
		t.Fatal("an explicit API must win")
	}
}

func TestReceiverTestLineNeverPrintsNil(t *testing.T) {
	dry := receiverTestLine("ops", "slack", true, map[string]any{"receiver_id": "rcv_1", "kind": "slack", "payload": map[string]any{"text": "test"}})
	if dry != `dry run: slack test to ops (rcv_1) is valid, nothing sent; would send {"text":"test"}` {
		t.Fatalf("dry %q", dry)
	}
	sent := receiverTestLine("rcv_1", "email", false, map[string]any{"notification_id": "ntf_1", "delivery": "failed", "reason": "bounced"})
	if sent != "email test to rcv_1: notification ntf_1, delivery failed (bounced)" {
		t.Fatalf("sent %q", sent)
	}
	for _, l := range []string{dry, sent, receiverTestLine("x", "", false, map[string]any{}), receiverTestLine("x", "", true, map[string]any{})} {
		if strings.Contains(l, "<nil>") {
			t.Fatalf("nil printed: %q", l)
		}
	}
}

func TestBacktestHintForManagedRules(t *testing.T) {
	err := backtestHint(errors.New(`POST u: 422 Unprocessable Entity: {"detail":"managed rules cannot be backtested"}`))
	if !strings.Contains(err.Error(), "hint: backtest a copy") {
		t.Fatalf("no hint: %v", err)
	}
	if e := errors.New("other"); backtestHint(e) != e {
		t.Fatal("other errors must pass through")
	}
}
