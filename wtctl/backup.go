package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const backupUsage = "usage: wtctl backup create --dest s3://bucket/prefix|file:///dir [--incremental] [--wait]\n" +
	"       wtctl backup list|prune --dest <dest> [--keep-days 35]\n" +
	"       wtctl backup verify --dest <dest> [--id <backup id>]\n" +
	"       env: WT_PG_URL, WT_CH_URL, WT_CH_DATABASE, WT_BACKUP_KEY, WT_PG_DUMP, WT_KAFKA, WT_KAFKA_GROUP"

// Object is one stored file of a backup.
type Object struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// Manifest describes a backup. It is written last: a backup without one does not exist.
type Manifest struct {
	ID             string            `json:"id"`
	CreatedAt      time.Time         `json:"created_at"`
	Version        int               `json:"version"`
	SchemaVersions map[string]string `json:"schema_versions"`
	Objects        []Object          `json:"objects"`
	Kafka          map[string]any    `json:"kafka"`
	LedgerHash     string            `json:"deletion_ledger_hash"`
	PGRows         map[string]int64  `json:"pg_rows,omitempty"`
	CHBackup       string            `json:"ch_backup,omitempty"`
	Incremental    bool              `json:"incremental,omitempty"`
	Base           string            `json:"base,omitempty"`
}

// Dest is where backups live: keys are slash paths relative to the destination prefix.
type Dest interface {
	Put(ctx context.Context, key string, data []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	// PutFile and GetFile move big objects between the destination and a local file, streamed.
	PutFile(ctx context.Context, key, src string) error
	GetFile(ctx context.Context, key, dst string) error
	List(ctx context.Context, prefix string) ([]string, error)
	Delete(ctx context.Context, key string) error
	// URL is the destination as given, used to build the ClickHouse BACKUP target.
	URL() string
}

type fileDest struct{ dir string }

func (d fileDest) URL() string { return "file://" + d.dir }

func (d fileDest) Put(_ context.Context, key string, data []byte) error {
	p := filepath.Join(d.dir, filepath.FromSlash(key))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

func (d fileDest) Get(_ context.Context, key string) ([]byte, error) {
	return os.ReadFile(filepath.Join(d.dir, filepath.FromSlash(key)))
}

func (d fileDest) PutFile(ctx context.Context, key, src string) error {
	p := filepath.Join(d.dir, filepath.FromSlash(key))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return copyFile(src, p)
}

func (d fileDest) GetFile(ctx context.Context, key, dst string) error {
	return copyFile(filepath.Join(d.dir, filepath.FromSlash(key)), dst)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (d fileDest) Delete(_ context.Context, key string) error {
	return os.Remove(filepath.Join(d.dir, filepath.FromSlash(key)))
}

func (d fileDest) List(_ context.Context, prefix string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(d.dir, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if e.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(d.dir, p)
		if k := filepath.ToSlash(rel); strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func openDest(raw string) (Dest, error) {
	switch {
	case strings.HasPrefix(raw, "file://"):
		return fileDest{dir: strings.TrimPrefix(raw, "file://")}, nil
	case strings.HasPrefix(raw, "s3://"):
		return newS3Dest(raw)
	}
	return nil, errors.New("--dest must be s3://bucket/prefix or file:///dir")
}

// objectKey derives the per-object AES-256 key from WT_BACKUP_KEY (HKDF-SHA256).
func objectKey(secret, name string) ([]byte, error) {
	if secret == "" {
		return nil, errors.New("WT_BACKUP_KEY is not set")
	}
	return hkdf.Key(sha256.New, []byte(secret), nil, "wt-backup/"+name, 32)
}

func newGCM(secret, name string) (cipher.AEAD, error) {
	key, err := objectKey(secret, name)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func openObject(secret, name string, sealed []byte) ([]byte, error) {
	gcm, err := newGCM(secret, name)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("backup object truncated")
	}
	zipped, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], []byte(name))
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: wrong WT_BACKUP_KEY or corrupt object", name)
	}
	zr, err := gzip.NewReader(bytes.NewReader(zipped))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

// writeManifest is always the last write of a backup.
func writeManifest(ctx context.Context, d Dest, m Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return d.Put(ctx, path.Join(m.ID, "manifest.json"), b)
}

func readManifest(ctx context.Context, d Dest, id string) (Manifest, error) {
	var m Manifest
	b, err := d.Get(ctx, path.Join(id, "manifest.json"))
	if err != nil {
		return m, fmt.Errorf("backup %s has no manifest (it does not exist): %w", id, err)
	}
	return m, json.Unmarshal(b, &m)
}

// listManifests returns every backup that has a manifest, oldest first.
func listManifests(ctx context.Context, d Dest) ([]Manifest, error) {
	keys, err := d.List(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []Manifest
	for _, k := range keys {
		if id, ok := strings.CutSuffix(k, "/manifest.json"); ok && !strings.Contains(id, "/") {
			m, err := readManifest(ctx, d, id)
			if err != nil {
				return nil, err
			}
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// pruneSet picks the backups older than the window; the newest backup is always kept.
func pruneSet(ms []Manifest, now time.Time, window time.Duration) []Manifest {
	var out []Manifest
	for i, m := range ms {
		if i < len(ms)-1 && now.Sub(m.CreatedAt) > window {
			out = append(out, m)
		}
	}
	return out
}

// Prune limits per run: a huge backlog is worked off over several nights, and a prune that cannot
// delete most of what it tried is a failure worth a page.
const (
	pruneMaxKeys     = 200000
	pruneMaxFailures = 100
)

// manyDeleter is implemented by destinations with a bulk delete; it returns the keys it could not delete.
type manyDeleter interface {
	DeleteMany(ctx context.Context, keys []string) []string
}

func deleteKeys(ctx context.Context, d Dest, keys []string) []string {
	if md, ok := d.(manyDeleter); ok {
		return md.DeleteMany(ctx, keys)
	}
	var failed []string
	for _, k := range keys {
		if d.Delete(ctx, k) != nil {
			failed = append(failed, k)
		}
	}
	return failed
}

// pruneBackups deletes backups past the window, best effort: a key that cannot be deleted is logged and the
// run goes on. A backup keeps its manifest until all its other objects are gone, so a leftover is found and
// retried by the next run. It stops after pruneMaxKeys keys (the next run continues) and fails when
// listing fails or more than pruneMaxFailures keys could not be deleted.
func pruneBackups(ctx context.Context, d Dest, now time.Time, window time.Duration) ([]string, error) {
	ms, err := listManifests(ctx, d)
	if err != nil {
		return nil, err
	}
	var gone []string
	var failed, tried int
	for _, m := range pruneSet(ms, now, window) {
		if tried >= pruneMaxKeys || ctx.Err() != nil {
			fmt.Fprintf(os.Stderr, "wt-backup: prune stopped after %d keys; the next run continues\n", tried)
			break
		}
		keys, err := d.List(ctx, m.ID+"/")
		if err != nil {
			fmt.Fprintf(os.Stderr, "wt-backup: prune: list %s: %v\n", m.ID, err)
			failed++
			continue
		}
		var rest, manifest []string
		for _, k := range keys {
			if strings.HasSuffix(k, "/manifest.json") {
				manifest = append(manifest, k)
			} else {
				rest = append(rest, k)
			}
		}
		tried += len(keys)
		bad := deleteKeys(ctx, d, rest)
		if len(bad) == 0 {
			bad = deleteKeys(ctx, d, manifest)
		}
		for _, k := range bad {
			fmt.Fprintf(os.Stderr, "wt-backup: prune: could not delete %s\n", k)
		}
		if failed += len(bad); len(bad) == 0 {
			gone = append(gone, m.ID)
		}
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "wt-backup: prune left %d keys undeleted (retried next run)\n", failed)
	}
	if failed > pruneMaxFailures {
		return gone, fmt.Errorf("prune failed to delete %d keys", failed)
	}
	return gone, nil
}

// verifyObjects re-hashes every stored object against the manifest.
func verifyObjects(ctx context.Context, d Dest, m Manifest) error {
	for _, o := range m.Objects {
		if o.SHA256 == "" {
			continue // server-side ClickHouse backup: the server verifies it on restore
		}
		got, err := objectSHA(ctx, d, path.Join(m.ID, o.Name))
		if err != nil {
			return fmt.Errorf("object %s: %w", o.Name, err)
		}
		if got != o.SHA256 {
			return fmt.Errorf("object %s is corrupt: sha256 %s, manifest %s", o.Name, got, o.SHA256)
		}
	}
	return nil
}

// objectSHA hashes a stored object through a temp file, so memory stays flat.
func objectSHA(ctx context.Context, d Dest, key string) (string, error) {
	tmp, err := tempPath("wt-verify-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	if err := d.GetFile(ctx, key, tmp); err != nil {
		return "", err
	}
	sum, _, err := fileSHA(tmp)
	return sum, err
}

func backupMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 1 {
		return errors.New(backupUsage)
	}
	fs := newFlagSet("backup "+args[0], flag.ContinueOnError)
	destURL := fs.String("dest", "", "s3://bucket/prefix or file:///dir")
	incr := fs.Bool("incremental", false, "ClickHouse incremental against the newest backup (control tables stay full)")
	wait := fs.Bool("wait", true, "wait for the ClickHouse backup to finish")
	id := fs.String("id", "", "verify: backup id (default newest)")
	keep := fs.Int("keep-days", 35, "prune: retention in days")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	d, err := openDest(*destURL)
	if err != nil {
		return err
	}
	secret := os.Getenv("WT_BACKUP_KEY")
	switch args[0] {
	case "create":
		m, err := createBackup(ctx, d, secret, *incr, *wait)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "backup %s created (%d objects)\n", m.ID, len(m.Objects))
		return auditBackup(ctx, "backup.create", m.ID)
	case "list":
		ms, err := listManifests(ctx, d)
		if err != nil {
			return err
		}
		for _, m := range ms {
			fmt.Fprintf(out, "%s\t%s\t%d objects\n", m.ID, m.CreatedAt.Format(time.RFC3339), len(m.Objects))
		}
		return nil
	case "prune":
		gone, err := pruneBackups(ctx, d, time.Now(), time.Duration(*keep)*24*time.Hour)
		fmt.Fprintf(out, "pruned %d backups\n", len(gone))
		return err
	case "verify":
		m, err := pickBackup(ctx, d, *id)
		if err != nil {
			return err
		}
		if err := verifyBackup(ctx, d, secret, m); err != nil {
			return err
		}
		fmt.Fprintf(out, "backup %s verified\n", m.ID)
		return auditBackup(ctx, "backup.verify", m.ID)
	}
	return errors.New(backupUsage)
}

func pickBackup(ctx context.Context, d Dest, id string) (Manifest, error) {
	if id != "" {
		return readManifest(ctx, d, id)
	}
	ms, err := listManifests(ctx, d)
	if err != nil || len(ms) == 0 {
		return Manifest{}, errors.Join(err, errors.New("no backups found"))
	}
	return ms[len(ms)-1], nil
}

func newBackupID(now time.Time) string {
	r := make([]byte, 3)
	_, _ = rand.Read(r)
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(r)
}
