package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestSymbolsKindFilter(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "App.pdb"), append([]byte("Microsoft C/C++ MSF 7.00\r\n"), make([]byte, 60)...))
	write(t, filepath.Join(dir, "App.dSYM", "Contents", "Resources", "DWARF", "App"), thinMachO(1))
	write(t, filepath.Join(dir, "lib.so"), append([]byte("\x7fELF"), make([]byte, 60)...))
	srv, got := artifactServer(t, 201)
	base := []string{"upload", dir, "--api", srv.URL, "--key", "k", "--project", "prj_1"}
	var out bytes.Buffer
	if err := symbolsMain(context.Background(), append(base, "--kind", "pdb"), &out); err != nil {
		t.Fatal(err)
	}
	if u := got(); len(u) != 1 || u[0].kind != "pdb" {
		t.Fatalf("pdb: %+v", u)
	}
	if !strings.Contains(out.String(), "skipped lib.so (not a pdb file)") {
		t.Errorf("skip note missing:\n%s", out.String())
	}
	out.Reset()
	if err := symbolsMain(context.Background(), append(base, "--kind", "dsym"), &out); err != nil {
		t.Fatal(err)
	}
	// the unreadable ELF fixture passes the build-id gate only for kinds that judge it
	if err := symbolsMain(context.Background(), append(base, "--kind", "elf-buildid"), &out); err != nil {
		t.Fatal(err)
	}
	if err := symbolsMain(context.Background(), append(base, "--kind", "bogus"), &out); err == nil {
		t.Fatal("unknown kind must fail")
	}
	if err := symbolsMain(context.Background(), []string{"upload"}, &out); err == nil {
		t.Fatal("usage error expected")
	}
}
