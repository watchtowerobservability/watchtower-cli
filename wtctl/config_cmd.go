package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// `wt config`: temporary SDK remote-config overrides (GET/PUT /v1/projects/{prj}/sdk-config).
// An override expires by itself: the edge stops serving it and SDKs revert within 60 s.

const configUsage = `usage: wtctl config set log-level '<logger glob>' <level> [--for 30m] [--service svc]
       wtctl config set sample-rate '<logger glob>' <0..1>   [--for ..] [--service ..]
       wtctl config set throttle '<key glob>' <window e.g. 24h> [--for ..] [--service ..]
       wtctl config set kill calls|metrics                     [--for ..] [--service ..]
       wtctl config set redact '<regex>'                        [--for ..] [--service ..]
       wtctl config get            (the whole document, JSON)
       wtctl config ls             (live overrides and time left)
       wtctl config unset <id>
       (all take --json and --api --key --project, or $WT_API_URL $WT_TOKEN/$WT_API_KEY $WT_PROJECT)`

func configMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(configUsage)
	}
	var o apiOpts
	fs := newAPIFlags("config "+args[0], &o)
	forD := fs.Duration("for", time.Hour, "how long the override lasts (at most 720h)")
	svc := fs.String("service", "", "only SDKs reporting this service.name")
	npos := map[string]int{"get": 0, "ls": 0, "list": 0, "unset": 1}[args[0]]
	if args[0] == "set" {
		npos = -1
	}
	pos, err := parseInterleaved(fs, args[1:])
	if err != nil {
		return err
	}
	if npos >= 0 && len(pos) != npos {
		return errors.New(configUsage)
	}
	base, err := o.base()
	if err != nil {
		return err
	}
	u := base + "/sdk-config"
	var doc map[string]any
	if err := call(ctx, http.MethodGet, u, o.key, nil, &doc); err != nil {
		return err
	}
	ovs, _ := doc["overrides"].([]any)
	now := time.Now()
	switch args[0] {
	case "get":
		return emitOne(out, doc)
	case "ls", "list":
		rows := make([]map[string]any, 0, len(ovs))
		for _, v := range ovs {
			if m, ok := v.(map[string]any); ok {
				exp, _ := m["expires_at"].(float64)
				m["left"] = time.Unix(int64(exp), 0).Sub(now).Round(time.Second).String()
				rows = append(rows, m)
			}
		}
		sort.Slice(rows, func(i, j int) bool { return fmt.Sprint(rows[i]["id"]) < fmt.Sprint(rows[j]["id"]) })
		return o.emit(out, rows, "id", "service", "left", "log_levels", "sample_rates", "throttle_windows", "kill", "redact")
	case "unset":
		keep, found := dropOverride(ovs, pos[0])
		if !found {
			return fmt.Errorf("no live override %q (see `wt config ls`)", pos[0])
		}
		doc["overrides"] = keep
	case "set":
		ov, err := buildOverride(pos, *svc, *forD, now)
		if err != nil {
			return err
		}
		keep, _ := dropOverride(ovs, ov["id"].(string))
		doc["overrides"] = append(keep, ov)
	default:
		return errors.New(configUsage)
	}
	// shortcut: no If-Match, a write racing ours in the same second is overwritten; add the ETag if that bites.
	if err := call(ctx, http.MethodPut, u, o.key, doc, &doc); err != nil {
		return err
	}
	if o.json {
		return emitOne(out, doc)
	}
	if args[0] == "unset" {
		_, err = fmt.Fprintf(out, "removed %s (SDKs revert within 60 s)\n", pos[0])
		return err
	}
	_, err = fmt.Fprintf(out, "set %s for %s (SDKs pick it up within 60 s, it reverts by itself)\n", idOf(pos, *svc), forD.String())
	return err
}

func dropOverride(ovs []any, id string) ([]any, bool) {
	keep, found := []any{}, false
	for _, v := range ovs {
		if m, ok := v.(map[string]any); ok && m["id"] == id {
			found = true
			continue
		}
		keep = append(keep, v)
	}
	return keep, found
}

// idOf is deterministic, so setting the same rule again replaces it.
func idOf(pos []string, svc string) string {
	id := strings.Join(pos[:min(len(pos), 2)], ":")
	if pos[0] == "redact" {
		id = "redact:" + strconv.FormatUint(uint64(len(pos[1])), 10) + ":" + pos[1][:min(len(pos[1]), 20)]
	}
	if svc != "" {
		id += "@" + svc
	}
	return id
}

func buildOverride(pos []string, svc string, d time.Duration, now time.Time) (map[string]any, error) {
	if d <= 0 || d > 720*time.Hour {
		return nil, errors.New("--for must be between 1s and 720h")
	}
	if len(pos) < 2 {
		return nil, errors.New(configUsage)
	}
	ov := map[string]any{"id": idOf(pos, svc), "expires_at": now.Add(d).Unix()}
	if svc != "" {
		ov["service"] = svc
	}
	switch {
	case pos[0] == "log-level" && len(pos) == 3:
		ov["log_levels"] = []any{map[string]any{"logger": pos[1], "level": pos[2]}}
	case pos[0] == "sample-rate" && len(pos) == 3:
		r, err := strconv.ParseFloat(pos[2], 64)
		if err != nil || r < 0 || r > 1 {
			return nil, errors.New("sample rate must be 0 to 1")
		}
		ov["sample_rates"] = []any{map[string]any{"logger": pos[1], "rate": r}}
	case pos[0] == "throttle" && len(pos) == 3:
		ov["throttle_windows"] = []any{map[string]any{"key": pos[1], "window": pos[2]}}
	case pos[0] == "kill" && len(pos) == 2 && (pos[1] == "calls" || pos[1] == "metrics"):
		ov["kill"] = map[string]any{pos[1]: true}
	case pos[0] == "redact" && len(pos) == 2:
		ov["redact"] = []any{pos[1]}
	default:
		return nil, errors.New(configUsage)
	}
	return ov, nil
}
