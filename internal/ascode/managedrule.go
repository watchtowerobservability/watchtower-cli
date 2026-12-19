package ascode

import (
	"context"
	"fmt"
)

// managedRuleOps maps `kind: ManagedRuleOverride` onto the alert rules Watchtower creates itself
// (labels.managed = service_silent, resource_default, crash_loop, ...). The name is the managed key
// `<managed>/<service>` (or just `<managed>` for project-wide ones), never the rule id, so the same
// manifest works in every project. The spec is merged over the live rule (`enabled: false`, `for_s`,
// `severity`, ...); nothing is created or deleted: Watchtower owns the rule's existence.
type managedRuleOps struct{}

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
	return out, nil
}

func (managedRuleOps) create(_ context.Context, _ *Client, name string, _ map[string]any) (map[string]any, error) {
	return nil, fmt.Errorf("ManagedRuleOverride %q: no managed rule with that key in the project yet "+
		"(Watchtower creates it once the service reports; apply again later)", name)
}

func (managedRuleOps) update(ctx context.Context, c *Client, it Item, _ string, spec map[string]any) (map[string]any, error) {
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
