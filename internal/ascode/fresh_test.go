package ascode

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// A project just created may answer 404 on its environments once: the CLI waits and asks again,
// and still reports a project that never appears.
func TestEnvironmentsOfAFreshProjectAreRetried(t *testing.T) {
	f, c := fake(t)
	left := 2
	f.early = func(w http.ResponseWriter, _ *http.Request, rel string) bool {
		if rel != "environments" || left == 0 {
			return false
		}
		left--
		w.WriteHeader(http.StatusNotFound)
		return true
	}
	if _, err := c.List(context.Background(), ByKind("Environment")); err != nil || len(f.slept) != 2 {
		t.Fatalf("%v after %v", err, f.slept)
	}
	left, f.slept = 100, nil
	if _, err := c.List(context.Background(), ByKind("Environment")); !errors.Is(err, ErrNotFound) || len(f.slept) != 4 {
		t.Fatalf("%v after %v", err, f.slept)
	}
}

// A failed apply that wrote nothing has nothing to roll back and says nothing about it.
func TestFailedApplyThatWroteNothingPrintsNoRollback(t *testing.T) {
	f, c := fake(t)
	f.reject = func(string, string, map[string]any) (int, string) {
		return http.StatusUnprocessableEntity, `{"detail":"no"}`
	}
	f.early = func(w http.ResponseWriter, _ *http.Request, rel string) bool {
		if !strings.HasSuffix(rel, "/rollback") {
			return false
		}
		w.WriteHeader(http.StatusNotFound) // the server recorded no such apply
		return true
	}
	c.ApplyID = NewApplyID()
	_, err := applyDocs(t, c, manifests(t, "Monitor m1 {kind: http}"), io.Discard)
	if err == nil || strings.Contains(err.Error(), "roll") {
		t.Fatalf("%v", err)
	}
}
