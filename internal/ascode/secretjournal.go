package ascode

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

// The secret journal keeps the one-time secrets of an apply on disk from the moment each key is
// created until the apply has printed them (or declared them void), so a killed process cannot
// lose a secret the API will never show again. One file per apply, mode 0600, in a 0700 directory.

// SecretEntry is one saved secret: the response field (token, generated_secret) of a created object.
type SecretEntry struct {
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	ID    string `json:"id"`
	Field string `json:"field"`
	Value string `json:"value"`
}

const journalPrefix, journalSuffix = "apply-", ".secrets"

// journalOwner is the first line of a journal: the process that writes it. While that process
// lives the apply is running, not interrupted.
type journalOwner struct {
	PID     int   `json:"pid"`
	Started int64 `json:"started"` // unix seconds the journal was begun
}

// A running apply touches its journal every journalBeat; a journal counts as running only while
// its process is alive and the last touch is younger than journalStale. So a pid the OS gave to
// another process after a kill keeps a dead apply's journal quiet for at most journalStale.
const (
	journalBeat  = 5 * time.Second
	journalStale = 30 * time.Second
)

// journalNow is the clock of the heartbeat; a variable so tests set it.
var journalNow = time.Now

// touchJournal is one heartbeat: the journal's mtime becomes now. A journal that does not exist
// (no secret yet, or already dealt with) is left absent.
func touchJournal(path string) {
	now := journalNow()
	_ = os.Chtimes(path, now, now)
}

// heartbeat touches the journal every journalBeat until stop is called.
func heartbeat(path string) (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(journalBeat)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				touchJournal(path)
			}
		}
	}()
	return func() { close(done) }
}

// journalRunning reports whether the apply that owns the journal is still at work.
func journalRunning(path string) (journalOwner, bool) {
	o := readOwner(path)
	fi, err := os.Stat(path)
	return o, err == nil && ownerAlive(o) && journalNow().Sub(fi.ModTime()) < journalStale
}

// ownerAlive reports whether the journal's process still runs; a variable so tests decide.
var ownerAlive = func(o journalOwner) bool {
	if o.PID <= 0 || o.PID == os.Getpid() { // our own pid on another apply's journal: that process is gone
		return false
	}
	p, err := os.FindProcess(o.PID)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" { // FindProcess opens the process there: it exists
		_ = p.Release()
		return true
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

// readOwner returns the owner line of a journal (zero when it has none).
func readOwner(path string) (o journalOwner) {
	f, err := os.Open(path)
	if err != nil {
		return o
	}
	defer f.Close()
	if sc := bufio.NewScanner(f); sc.Scan() {
		_ = json.Unmarshal(sc.Bytes(), &o)
	}
	return o
}

// JournalPath is the journal file of the apply in the caller's state directory.
func JournalPath(dir, applyID string) string {
	return filepath.Join(dir, journalPrefix+applyID+journalSuffix)
}

// secretEntries are the one-time secrets of a create response.
func secretEntries(kind, name, id string, out map[string]any) (es []SecretEntry) {
	for _, f := range []string{"token", "generated_secret"} {
		if s, _ := out[f].(string); s != "" {
			es = append(es, SecretEntry{Kind: kind, Name: name, ID: id, Field: f, Value: s})
		}
	}
	return es
}

// appendSecrets adds the entries to the journal (one JSON object per line) and syncs it.
func appendSecrets(path string, es []SecretEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	if st, serr := f.Stat(); serr == nil && st.Size() == 0 { // a new journal starts with its owner
		err = enc.Encode(journalOwner{PID: os.Getpid(), Started: time.Now().Unix()})
	}
	for _, e := range es {
		if err != nil {
			break
		}
		if err = enc.Encode(e); err != nil {
			break
		}
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func readSecrets(path string) ([]SecretEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []SecretEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e SecretEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Value != "" { // a line cut off by the kill is skipped
			out = append(out, e)
		}
	}
	return out, sc.Err()
}

// InterruptedNotice names the applies whose journal is still in dir and whose process is gone (it
// died before it could print their secrets), one line each, without any secret; "" when there are
// none. An apply still running in another process is not mentioned. except is this run's own id.
func InterruptedNotice(dir, except string) string {
	files, _ := filepath.Glob(JournalPath(dir, "*"))
	sort.Strings(files)
	var sb strings.Builder
	for _, p := range files {
		id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), journalPrefix), journalSuffix)
		es, err := readSecrets(p)
		if _, running := journalRunning(p); id == except || err != nil || len(es) == 0 || running {
			continue
		}
		fmt.Fprintf(&sb, "apply %s was interrupted: %d one-time secret(s) saved; `wtctl apply --recover %s` prints them once and deletes the file\n", id, len(es), id)
	}
	return sb.String()
}

// RecoverSecrets prints the saved secrets of an interrupted apply to w, once, each with whether
// its key still exists in the project (by listing the kind), then deletes the journal.
func (c *Client) RecoverSecrets(ctx context.Context, dir, applyID string, w io.Writer) error {
	if applyID == "" || filepath.Base(applyID) != applyID || strings.ContainsAny(applyID, "*?[") {
		return fmt.Errorf("--recover: %q is not an apply id", applyID)
	}
	path := JournalPath(dir, applyID)
	es, err := readSecrets(path)
	if errors.Is(err, os.ErrNotExist) {
		// nothing on this machine: a server-side apply keeps its secrets on the server until --wait
		if c.Project != "" && c.HasFeature(ctx, "async_apply") {
			prev := c.StateDir
			c.StateDir = dir
			n, rerr := c.reveal(ctx, applyID, w)
			c.StateDir = prev
			if n > 0 || rerr != nil && !errors.Is(rerr, ErrNotFound) {
				return rerr
			}
		}
		return fmt.Errorf("no saved secrets for apply %s in project %s (they were printed, or the apply made none; an apply of another project needs its --project)", applyID, c.Project)
	}
	if err != nil {
		return err
	}
	if o, running := journalRunning(path); running {
		return fmt.Errorf("apply %s is still running (pid %d): it prints its secrets itself when it ends", applyID, o.PID)
	}
	live := map[string]map[string]Item{}
	failed := map[string]error{}
	for _, e := range es {
		k := ByKind(e.Kind)
		if k == nil || live[e.Kind] != nil || failed[e.Kind] != nil {
			continue
		}
		if live[e.Kind], err = c.List(ctx, k); err != nil {
			failed[e.Kind] = err
		}
	}
	for _, e := range es {
		state := "the key no longer exists: this secret is void"
		if it, ok := live[e.Kind][e.Name]; ok && (it.Ref == e.ID || e.ID == "") {
			state = "the key still exists"
		} else if ok {
			state = "another key has this name now: this secret is void"
		}
		if err := failed[e.Kind]; err != nil || ByKind(e.Kind) == nil {
			state = fmt.Sprintf("could not check whether the key still exists: %v", err)
		}
		if _, err := fmt.Fprintf(w, "%s/%s: %s %s (shown once; store it now) [%s]\n", e.Kind, e.Name, e.Field, e.Value, state); err != nil {
			return err // nothing was shown: the journal stays
		}
	}
	return os.Remove(path)
}
