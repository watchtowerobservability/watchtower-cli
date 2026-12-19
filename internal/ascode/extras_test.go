package ascode_test

import (
	"context"
	"io"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// A6: an inline `slo` goes out on create and is never drift afterwards (the monitor body has none).
func TestExtrasAreSentOnCreateAndNeverDrift(t *testing.T) {
	c, srv := client(t)
	docs, err := ascode.ParseDocs([]byte("apiVersion: watchtower.dev/v1\nkind: Monitor\nmetadata: {name: home}\nspec: {kind: http, slo: {target: 99.9}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plan, err := c.Plan(ctx, docs, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Apply(ctx, plan, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	body := srv.Body("Monitor", "home")
	if body["slo"] == nil {
		t.Fatal("slo must be sent on create")
	}
	delete(body, "slo") // the API never returns it
	again, err := c.Plan(ctx, docs, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range again {
		if ch.Op != ascode.OpNoop {
			t.Fatalf("slo must not be drift: %+v", ch)
		}
	}
}
