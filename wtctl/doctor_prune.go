package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// pruneRateFiles is `wtctl doctor --prune`: the rate-limit counter files of projects that no longer
// exist are removed. Only a 404 removes one: with no answer, a refused key or a server error the
// file stays.
func pruneRateFiles(ctx context.Context, out io.Writer, asJSON bool) error {
	api := strings.TrimRight(orDefaultAPI(firstEnv("WT_API", "WT_API_URL")), "/")
	key := firstEnv("WT_API_KEY", "WT_TOKEN")
	if key == "" {
		return errors.New("doctor --prune: no API key: pass --key, set $WT_API_KEY or run `wtctl login`")
	}
	dir, err := watchtowerDir()
	if err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(dir, "ratelimit-prj_*.json"))
	if err != nil {
		return err
	}
	d := &doctor{out: out, http: guardedClient(10 * time.Second)}
	removed, kept := []string{}, []string{}
	for _, f := range files {
		prj := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "ratelimit-"), ".json")
		resp, _, err := d.get(ctx, api+"/v1/projects/"+url.PathEscape(prj), key)
		switch {
		case err != nil:
			kept = append(kept, prj+": "+err.Error())
		case resp.StatusCode == http.StatusNotFound:
			if err := os.Remove(f); err != nil {
				return err
			}
			removed = append(removed, prj)
		case resp.StatusCode != http.StatusOK:
			kept = append(kept, fmt.Sprintf("%s: the API answered %d", prj, resp.StatusCode))
		}
	}
	if asJSON {
		return json.NewEncoder(out).Encode(map[string]any{"removed": removed, "kept_unknown": kept})
	}
	for _, p := range removed {
		fmt.Fprintf(out, "removed %s (no such project)\n", p)
	}
	for _, k := range kept {
		fmt.Fprintf(out, "kept %s\n", k)
	}
	_, err = fmt.Fprintf(out, "removed %d of %d rate-limit file(s)\n", len(removed), len(files))
	return err
}
