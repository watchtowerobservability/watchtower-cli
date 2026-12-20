package ascode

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
	"strconv"
	"strings"
)

// The one-time secrets of a server-side apply: the server keeps them until `?reveal=secrets`
// gives them out once. What the client knows about the objects (their manifest names, the file a
// token goes to) waits in the state directory, next to the secret journal, from --async to --wait.

// madePath is the file with the objects the last `POST applies` of the apply creates.
func madePath(dir, applyID string) string {
	return filepath.Join(dir, journalPrefix+applyID+".objects")
}

// saveMade keeps the created objects by op index; no secret is in it. On another machine --wait
// finds the same in the manifests it is given (Client.WaitDocs).
func (c *Client) saveMade(applyID string, made map[int]asyncMade) {
	if c.StateDir == "" || len(made) == 0 || filepath.Base(applyID) != applyID {
		return
	}
	byIndex := make(map[string]asyncMade, len(made))
	for i, m := range made {
		byIndex[strconv.Itoa(i)] = m
	}
	if b, err := json.Marshal(byIndex); err == nil && os.MkdirAll(c.StateDir, 0o700) == nil {
		_ = os.WriteFile(madePath(c.StateDir, applyID), b, 0o600)
	}
}

func (c *Client) loadMade(applyID string) map[string]asyncMade {
	out := map[string]asyncMade{}
	if c.StateDir == "" || filepath.Base(applyID) != applyID {
		return out
	}
	if b, err := os.ReadFile(madePath(c.StateDir, applyID)); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

// reveal deals with every one-time secret of the apply nobody was shown yet, once: those the
// server kept for a server-side run (`?reveal=secrets`: returned once, then cleared) and those a
// killed run left in the journal. A token whose key names write_token_to goes to that file; the
// rest are saved to the journal, printed to w and only then is the journal deleted. It returns how
// many it dealt with. With a nil w nothing is asked: the secrets stay where they are.
func (c *Client) reveal(ctx context.Context, id string, w io.Writer) (int, error) {
	if w == nil || filepath.Base(id) != id {
		return 0, nil
	}
	var got struct {
		Secrets []struct {
			Index  int    `json:"index"`
			Kind   string `json:"kind"`
			Object string `json:"object"`
			Field  string `json:"field"`
			Value  string `json:"value"`
		} `json:"secrets"`
	}
	if err := c.do(ctx, http.MethodGet, "applies/"+url.PathEscape(id)+"?reveal=secrets", nil, &got); err != nil {
		return 0, fmt.Errorf("reading the one-time secrets of apply %s: %w", id, err)
	}
	made := c.loadMade(id)
	live := map[string]map[string]Item{}
	var es []SecretEntry
	var errs []error
	filed := 0
	for _, s := range got.Secrets {
		e := SecretEntry{Kind: s.Kind, Name: s.Object, ID: s.Object, Field: s.Field, Value: s.Value}
		if k := routeKind(s.Kind); k != nil { // the collection path; --recover lists the kind by its name
			e.Kind = k.Name
		}
		m, known := made[strconv.Itoa(s.Index)]
		if !known { // another machine than the one that ran --async: the manifests say where it goes
			m, known = c.madeInDocs(ctx, s.Kind, s.Object, live)
		}
		if known {
			e.Kind, e.Name = m.Kind, m.Name
		}
		if k := ByKind(e.Kind); known && m.File != "" && k != nil && s.Field != "generated_secret" {
			err := saveToken(k, m.Name, map[string]any{"write_token_to": m.File, "token_env": m.Env}, map[string]any{secretField(k): s.Value})
			if err == nil {
				filed++
				continue
			}
			errs = append(errs, fmt.Errorf("%s/%s: writing the token to %s: %w (printed instead, store it now)", m.Kind, m.Name, m.File, err))
		}
		es = append(es, e)
	}
	path := ""
	if c.StateDir != "" {
		path = JournalPath(c.StateDir, id)
		if _, running := journalRunning(path); running { // another process is applying under this id: the journal is its own
			path = ""
		}
	}
	if path != "" {
		if len(es) > 0 {
			_ = appendSecrets(path, es) // on disk before the terminal: a closed pipe cannot lose them
		}
		if all, err := readSecrets(path); err == nil && len(all) >= len(es) {
			es = all // with what an earlier, killed run saved and never printed
		}
	}
	for _, e := range es {
		if _, err := fmt.Fprintf(w, "%s/%s: %s %s (shown once; store it now)\n", e.Kind, e.Name, e.Field, e.Value); err != nil {
			return filed, fmt.Errorf("printing the secrets of apply %s failed (%w); `wtctl apply --recover %s` prints them", id, err, id)
		}
	}
	if path != "" {
		_ = os.Remove(path)
	}
	if c.StateDir != "" && len(got.Secrets) > 0 {
		_ = os.Remove(madePath(c.StateDir, id))
	}
	return filed + len(es), errors.Join(errs...)
}

// routeKind is the kind of the collection a revealed secret names: the kind's path below the
// project or the org, and `service-accounts/<id>/keys` for a service account's key.
func routeKind(route string) *Kind {
	if strings.HasPrefix(route, "service-accounts/") && strings.HasSuffix(route, "/keys") {
		return ByKind("ServiceAccountKey")
	}
	for _, k := range Kinds {
		if strings.TrimPrefix(k.Path, "/v1/orgs/{org}/") == route {
			return k
		}
	}
	return nil
}

// madeInDocs finds the manifest (c.WaitDocs) of the live object `id` in the collection `route`:
// the kind is listed once (live caches it) and the object's name picks the manifest.
func (c *Client) madeInDocs(ctx context.Context, route, id string, live map[string]map[string]Item) (asyncMade, bool) {
	k := routeKind(route)
	if k == nil || len(c.WaitDocs) == 0 {
		return asyncMade{}, false
	}
	if live[k.Name] == nil {
		live[k.Name], _ = c.List(ctx, k)
		if live[k.Name] == nil {
			live[k.Name] = map[string]Item{}
		}
	}
	for name, it := range live[k.Name] {
		if it.Ref != id {
			continue
		}
		for _, d := range c.WaitDocs {
			if d.Kind == k.Name && d.Metadata.Name == name {
				m := asyncMade{Kind: k.Name, Name: name}
				m.File, _ = d.Spec["write_token_to"].(string)
				m.Env, _ = d.Spec["token_env"].(string)
				return m, true
			}
		}
	}
	return asyncMade{}, false
}

// secretField is the response field with the kind's one-time secret.
func secretField(k *Kind) string {
	if k.SecretOut != "" {
		return k.SecretOut
	}
	return "token"
}

// ShowSecrets prints the one-time secrets of the apply nobody was shown yet (reveal), as
// `apply --resume` does before it goes on: the keys an interrupted run created keep their secrets.
func (c *Client) ShowSecrets(ctx context.Context, id string, w io.Writer) error {
	_, err := c.reveal(ctx, id, w)
	return err
}
