package main

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// pruneS3 is a fake bucket with list, get, put and DeleteObjects; keys containing "stuck" never delete.
type pruneS3 struct {
	mu      sync.Mutex
	objs    map[string]string
	flaky   int // answer this many requests with 503 first
	batches []int
	md5     bool
}

func (f *pruneS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.flaky > 0 {
		f.flaky--
		http.Error(w, "slow down", http.StatusServiceUnavailable)
		return
	}
	body, _ := io.ReadAll(r.Body)
	key := strings.TrimPrefix(r.URL.Path, "/bk/")
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodPost && q.Has("delete"):
		f.md5 = r.Header.Get("Content-Md5") != ""
		var req struct{ Object []struct{ Key string } }
		if err := xml.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.batches = append(f.batches, len(req.Object))
		out := "<DeleteResult>"
		for _, o := range req.Object {
			if strings.Contains(o.Key, "stuck") {
				out += "<Error><Key>" + o.Key + "</Key><Code>InternalError</Code></Error>"
				continue
			}
			delete(f.objs, o.Key)
		}
		_, _ = io.WriteString(w, out+"</DeleteResult>")
	case r.Method == http.MethodGet && q.Get("list-type") == "2":
		var ks []string
		for k := range f.objs {
			if strings.HasPrefix(k, q.Get("prefix")) {
				ks = append(ks, k)
			}
		}
		sort.Strings(ks)
		out := "<ListBucketResult><IsTruncated>false</IsTruncated>"
		for _, k := range ks {
			out += "<Contents><Key>" + k + "</Key></Contents>"
		}
		_, _ = io.WriteString(w, out+"</ListBucketResult>")
	case r.Method == http.MethodGet:
		v, ok := f.objs[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, v)
	case r.Method == http.MethodPut:
		f.objs[key] = string(body)
	}
}

func newPruneFake(t *testing.T) (*s3Dest, *pruneS3) {
	t.Helper()
	d, _ := newFake(t, 0)
	f := &pruneS3{objs: map[string]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	d.endpoint = srv.URL
	d.backoff = time.Millisecond
	return d, f
}

func TestS3TransientFailureIsRetried(t *testing.T) {
	d, f := newPruneFake(t)
	f.objs["prod/x"] = "hello"
	f.flaky = 2
	b, err := d.Get(context.Background(), "x")
	if err != nil || string(b) != "hello" {
		t.Fatalf("got %q %v", b, err)
	}
}

func TestS3DeleteManyBatchesOf1000(t *testing.T) {
	d, f := newPruneFake(t)
	var keys []string
	for i := 0; i < 1500; i++ {
		k := fmt.Sprintf("b/%d", i)
		f.objs["prod/"+k] = "v"
		keys = append(keys, k)
	}
	if failed := d.DeleteMany(context.Background(), keys); len(failed) != 0 {
		t.Fatalf("failed %v", failed)
	}
	if len(f.batches) != 2 || f.batches[0] != 1000 || f.batches[1] != 500 || !f.md5 || len(f.objs) != 0 {
		t.Fatalf("batches %v md5 %v left %d", f.batches, f.md5, len(f.objs))
	}
}

func TestPruneContinuesPastOneStuckObject(t *testing.T) {
	d, f := newPruneFake(t)
	ctx := context.Background()
	now := time.Now()
	for id, age := range map[string]time.Duration{"a": 90 * 24 * time.Hour, "b": 80 * 24 * time.Hour, "new": time.Hour} {
		for _, o := range []string{"one", "two"} {
			f.objs["prod/"+id+"/"+o] = "x"
		}
		if err := writeManifest(ctx, d, Manifest{ID: id, CreatedAt: now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	f.objs["prod/a/stuck"] = "x"
	gone, err := pruneBackups(ctx, d, now, 35*24*time.Hour)
	if err != nil || len(gone) != 1 || gone[0] != "b" {
		t.Fatalf("gone %v err %v", gone, err)
	}
	// b is wholly deleted; a keeps its manifest so the next run retries it; new is untouched.
	for k := range f.objs {
		if strings.HasPrefix(k, "prod/b/") {
			t.Fatalf("b object remains: %s", k)
		}
	}
	if _, ok := f.objs["prod/a/manifest.json"]; !ok {
		t.Fatal("a must keep its manifest for the next run")
	}
	if _, ok := f.objs["prod/new/manifest.json"]; !ok {
		t.Fatal("new backup was touched")
	}
}
