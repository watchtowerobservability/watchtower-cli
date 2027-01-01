package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeS3 keeps objects in memory and speaks the calls s3Dest makes: PUT, GET with Range, multipart.
type fakeS3 struct {
	mu       sync.Mutex
	objs     map[string][]byte
	parts    map[string]map[int][]byte
	puts     int // single-object PUTs
	started  int
	aborted  int
	failPart bool
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodPost && q.Has("uploads"):
		f.started++
		f.parts[r.URL.Path] = map[int][]byte{}
		_, _ = io.WriteString(w, `<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>`)
	case r.Method == http.MethodPut && q.Has("partNumber") && f.failPart:
		http.Error(w, "boom", http.StatusInternalServerError)
	case r.Method == http.MethodPut && q.Has("partNumber"):
		n, _ := strconv.Atoi(q.Get("partNumber"))
		f.parts[r.URL.Path][n] = body
		w.Header().Set("ETag", `"e`+q.Get("partNumber")+`"`)
	case r.Method == http.MethodPost && q.Has("uploadId"):
		var c struct {
			Part []struct {
				N int `xml:"PartNumber"`
			}
		}
		if err := xml.Unmarshal(body, &c); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var all []byte
		for _, p := range c.Part {
			all = append(all, f.parts[r.URL.Path][p.N]...)
		}
		f.objs[r.URL.Path] = all
		_, _ = io.WriteString(w, `<CompleteMultipartUploadResult/>`)
	case r.Method == http.MethodDelete && q.Has("uploadId"):
		f.aborted++
		delete(f.parts, r.URL.Path)
	case r.Method == http.MethodPut:
		f.puts++
		f.objs[r.URL.Path] = body
	case r.Method == http.MethodGet:
		o, ok := f.objs[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		var lo, hi int
		if _, err := fmtSscanRange(r.Header.Get("Range"), &lo, &hi); err != nil {
			_, _ = w.Write(o)
			return
		}
		if lo >= len(o) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(o[lo:min(hi+1, len(o))])
	}
}

func fmtSscanRange(h string, lo, hi *int) (int, error) {
	a, b, ok := strings.Cut(strings.TrimPrefix(h, "bytes="), "-")
	if !ok || !strings.HasPrefix(h, "bytes=") {
		return 0, io.EOF
	}
	var err error
	if *lo, err = strconv.Atoi(a); err != nil {
		return 0, err
	}
	*hi, err = strconv.Atoi(b)
	return 2, err
}

func newFake(t *testing.T, part int64) (*s3Dest, *fakeS3) {
	t.Helper()
	f := &fakeS3{objs: map[string][]byte{}, parts: map[string]map[int][]byte{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	t.Setenv("WT_BACKUP_S3_ENDPOINT", srv.URL)
	t.Setenv("WT_BACKUP_S3_ACCESS_KEY", "k")
	t.Setenv("WT_BACKUP_S3_SECRET_KEY", "s")
	d, err := newS3Dest("s3://bk/prod")
	if err != nil {
		t.Fatal(err)
	}
	d.(*s3Dest).part = part
	return d.(*s3Dest), f
}

func TestS3FilesRoundTripSingleAndMultipart(t *testing.T) {
	for _, size := range []int{0 + 1, 100, 1000, 1001, 4096} { // below, at and above the 1000-byte part size, and an exact multiple
		d, f := newFake(t, 1000)
		want := make([]byte, size)
		_, _ = rand.Read(want)
		src := filepath.Join(t.TempDir(), "src")
		if err := os.WriteFile(src, want, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := d.PutFile(ctx, "id/obj", src); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if multi := size > 1000; (f.started == 1) != multi || (f.puts == 1) == multi {
			t.Fatalf("size %d: multipart started %d, single puts %d", size, f.started, f.puts)
		}
		dst := filepath.Join(t.TempDir(), "dst")
		if err := d.GetFile(ctx, "id/obj", dst); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if got, _ := os.ReadFile(dst); !bytes.Equal(got, want) {
			t.Fatalf("size %d: downloaded %d bytes differ", size, len(got))
		}
	}
}

func TestS3MultipartAbortsOnFailedPart(t *testing.T) {
	d, f := newFake(t, 1000)
	src := filepath.Join(t.TempDir(), "src")
	_ = os.WriteFile(src, make([]byte, 2500), 0o600)
	f.failPart = true
	if err := d.PutFile(context.Background(), "id/obj", src); err == nil {
		t.Fatal("want an error")
	}
	if f.aborted != 1 {
		t.Fatalf("aborted %d uploads, want 1", f.aborted)
	}
}
