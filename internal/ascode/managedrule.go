package ascode

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// managedRuleOps maps `kind: ManagedRuleOverride` onto the alert rules Watchtower creates itself
// (labels.managed = service_silent, resource_default, crash_loop, ...). The name is the managed key
// `<managed>/<service>` (or just `<managed>` for project-wide ones), never the rule id, so the same
// manifest works in every project. The spec is merged over the live rule (`enabled: false`, `for_s`,
// `severity`, ...); nothing is created or deleted: Watchtower owns the rule's existence.
//
// An override for a rule that does not exist yet (an empty project) is stored by the API as pending
// (B-B): `PUT managed-rule-overrides {key, override}` answers `{pending: true}`, and
// `GET managed-rule-overrides` lists `{data: [{key, override}]}` so plan compares against it. An API
// without those routes answers 404/405: the object is then deferred, never a failed apply.
type managedRuleOps struct{}

const pendingOverrides = "managed-rule-overrides"

// managedKey is the identity of a managed rule body, or "" for a rule the user made.
func managedKey(b map[string]any) string {
	labels, _ := b["labels"].(map[string]any)
	m, _ := labels["managed"].(string)
	if m == "" {
		return ""
	}
	if s, _ := labels["service"].(string); s != "" {
		return m + "/" + s
	}
	return m
}

func (managedRuleOps) list(ctx context.Context, c *Client) (map[string]Item, error) {
	rules, err := c.List(ctx, ByKind("AlertRule"))
	if err != nil {
		return nil, err
	}
	out := map[string]Item{}
	for _, it := range rules {
		if k := managedKey(it.Body); k != "" {
			out[k] = Item{Ref: it.Ref, Name: k, Body: it.Body}
		}
	}
	var page struct {
		Data []map[string]any `json:"data"`
	}
	if c.do(ctx, http.MethodGet, pendingOverrides+"?limit=200", nil, &page) == nil { // an older API has no such list
		for _, p := range page.Data {
			key, _ := p["key"].(string)
			if _, live := out[key]; key != "" && !live {
				body, _ := p["override"].(map[string]any)
				out[key] = Item{Name: key, Body: body} // no Ref: the rule is not there yet
			}
		}
	}
	return out, nil
}

// create stores the override as pending; where the API cannot, it is deferred (ErrDeferred).
func (managedRuleOps) create(ctx context.Context, c *Client, name string, spec map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPut, pendingOverrides, map[string]any{"key": name, "override": spec}, &out)
	if errors.Is(err, ErrNotFound) || err != nil && (strings.Contains(err.Error(), ": 405 ") || strings.Contains(err.Error(), "no managed rule with that key")) {
		return nil, fmt.Errorf("%w: no managed rule with that key in the project yet "+
			"(Watchtower creates it once the service reports; apply again then)", ErrDeferred)
	}
	return out, err
}

func (o managedRuleOps) update(ctx context.Context, c *Client, it Item, key string, spec map[string]any) (map[string]any, error) {
	if it.Ref == "" { // still pending
		return o.create(ctx, c, key, spec)
	}
	name, _ := it.Body["name"].(string)
	return c.Update(ctx, ByKind("AlertRule"), it, name, spec)
}

// remove forgets the override: the rule stays as it is (Watchtower owns it).
func (managedRuleOps) remove(context.Context, *Client, Item) error { return nil }

// serviceSettingsOps maps `kind: ServiceSettings` (name = service) onto PATCH services/{svc}/settings;
// GET services/settings lists the services whose settings were set (export and drift).
type serviceSettingsOps struct{}

func (serviceSettingsOps) list(ctx context.Context, c *Client) (map[string]Item, error) {
	return c.List(ctx, &Kind{Name: "ServiceSettings", Path: "services/settings", Key: "service"})
}

func (serviceSettingsOps) create(ctx context.Context, c *Client, name string, spec map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, "PATCH", ByKind("ServiceSettings").itemPath(name)+"/settings", spec, &out)
	return out, err
}

func (o serviceSettingsOps) update(ctx context.Context, c *Client, _ Item, n string, spec map[string]any) (map[string]any, error) {
	return o.create(ctx, c, n, spec)
}

func (serviceSettingsOps) remove(context.Context, *Client, Item) error { return nil }
