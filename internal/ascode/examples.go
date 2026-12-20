package ascode

import (
	"fmt"
	"strings"
)

// Example is one manifest feature shown with files that load and plan as they are written here:
// examples_test.go runs every one through LoadDocs, Overlay and Plan. `wtctl how <words>` and
// `wtctl schema --examples` print them.
type Example struct {
	ID    string        // the topic
	Keys  string        // more words `wtctl how` finds it by
	Kinds []string      // the kinds `wtctl schema --kind <Kind> --examples` lists it under
	About string        // what the feature does
	Files []ExampleFile // in -f order: the first is the base, every later one an overlay
	Run   string        // the commands that use the files
}

// ExampleFile is one file of an example, at its path below the working directory.
type ExampleFile struct{ Name, Body string }

// Text is the example as `wtctl how` and `wtctl schema --examples` print it.
func (e Example) Text() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "example: %s\n  %s\n", e.ID, strings.ReplaceAll(e.About, "\n", "\n  "))
	for _, f := range e.Files {
		fmt.Fprintf(&sb, "  --- %s\n    %s\n", f.Name, strings.ReplaceAll(strings.TrimRight(f.Body, "\n"), "\n", "\n    "))
	}
	fmt.Fprintf(&sb, "  run:\n    %s\n", strings.ReplaceAll(e.Run, "\n", "\n    "))
	return sb.String()
}

// ExamplesOf are the examples of a kind ("" = all).
func ExamplesOf(kind string) (out []Example) {
	for _, e := range Examples {
		for _, k := range e.Kinds {
			if kind == "" || k == kind {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

// Examples are the manifest features that have no kind of their own to look up, or a syntax that
// the schema alone does not show.
var Examples = []Example{
	{ID: "monitor-defaults", Keys: "MonitorDefaults monitor defaults heartbeat check-in checkin sdk grace notify receiver overrides nameGlob managedBy match set",
		Kinds: []string{"MonitorDefaults"},
		About: "Settings for the check-in monitors a selector picks, the ones that exist and the ones an SDK creates later.\n" +
			"match: name, nameGlob (* ?), managedBy (sdk|ui|config:<source>), service. set: grace_s, tags, notify, severity,\n" +
			"failure_threshold, recovery_threshold, max_runtime_s. overrides: more specific selectors, applied over set.",
		Files: []ExampleFile{{"monitor-defaults.yaml", `apiVersion: watchtower.dev/v1
kind: Receiver
metadata: {name: ops-webhook}
spec: {kind: webhook, secrets: {url: {secretRef: "env:WT_OPS_WEBHOOK_URL"}}}
---
apiVersion: watchtower.dev/v1
kind: MonitorDefaults
metadata: {name: pollers}
spec:
  match: {nameGlob: "poller.*", managedBy: sdk}
  set:
    grace_s: 900
    tags: {team: platform}
    notify: {receiver: ops-webhook}      # a Receiver name
  overrides:
    - match: {name: poller.cookie-sales}
      set: {grace_s: 300, severity: page}
`}},
		Run: "export WT_OPS_WEBHOOK_URL=https://example.com/hooks/watchtower\n" +
			"wtctl plan -f monitor-defaults.yaml\nwtctl apply -f monitor-defaults.yaml"},
	{ID: "defaults-generate", Keys: "defaults generate forEach template bundle single file watchtower.yaml services item service one file sections",
		Kinds: []string{"Monitor", "ServiceCatalog"},
		About: "In the one-file form (watchtower.yaml), defaults: is merged under every object of the kind (maps merge, the\n" +
			"object wins) and generate: makes one object per value: forEach is `services` (the services section of the\n" +
			"file) or a list [a, b]; {{item}} (or {{service}}) is replaced in the template.",
		Files: []ExampleFile{{"watchtower.yaml", `defaults:
  monitors: {env: production, interval_s: 60, timeout_ms: 5000}
services:
  - {name: api}
  - {name: web}
monitors:
  - {name: home, kind: http, config: {url: "https://example.com"}}
generate:
  - forEach: services
    kind: Monitor
    template: {name: "{{service}}-health", kind: http, config: {url: "https://{{service}}.example.com/healthz"}}
`}},
		Run: "wtctl validate -f watchtower.yaml\nwtctl plan -f watchtower.yaml\nwtctl apply -f watchtower.yaml"},
	{ID: "overlays", Keys: "overlay overlays base environment staging production prod merge patch -f repeat per-environment",
		Kinds: []string{"Monitor"},
		About: "Every later -f is merged over the earlier ones by kind + metadata.name: the spec is a JSON merge patch (maps\n" +
			"merge, null deletes a field, anything else replaces); an object only the overlay has is added.\n" +
			"`plan --json` names the file that set each field.",
		Files: []ExampleFile{{"base.yaml", `apiVersion: watchtower.dev/v1
kind: Monitor
metadata: {name: home}
spec: {env: production, kind: http, interval_s: 300, timeout_ms: 5000, config: {url: "https://staging.example.com"}}
`}, {"prod.yaml", `apiVersion: watchtower.dev/v1
kind: Monitor
metadata: {name: home}
spec: {interval_s: 60, config: {url: "https://example.com"}}
---
apiVersion: watchtower.dev/v1
kind: Monitor
metadata: {name: checkout}
spec: {env: production, kind: http, config: {url: "https://example.com/checkout"}}
`}},
		Run: "wtctl plan -f base.yaml -f prod.yaml\nwtctl apply -f base.yaml -f prod.yaml"},
	{ID: "status-page-foreach", Keys: "StatusPage status page status_pages statusPages components forEach tag tags monitors public group placeholder monitor.name",
		Kinds: []string{"StatusPage"},
		About: "A component with forEach instead of monitor: is one component per monitor whose tags hold all the listed ones\n" +
			"(tag: a tag or a list), the file's own monitors and the project's live ones, resolved at every plan and apply.\n" +
			"Placeholders: {{monitor.name}} and {{monitor.tags.<key>}}. The page's incident webhook is read from\n" +
			"$WT_STATUSPAGE_<NAME>_URL and $WT_STATUSPAGE_<NAME>_SECRET (or `receiver: <name>` of an existing status_page receiver).",
		Files: []ExampleFile{{"watchtower.yaml", `monitors:
  - {name: website, env: production, kind: http, tags: [public], config: {url: "https://example.com"}}
  - {name: admin, env: production, kind: http, config: {url: "https://admin.example.com"}}
status_pages:
  - name: public
    components:
      - forEach: {monitors: {tag: public}}
        name: "{{monitor.name}}"
        group: Web
`}},
		Run: "export WT_STATUSPAGE_PUBLIC_URL=https://status.example.com/hooks/watchtower WT_STATUSPAGE_PUBLIC_SECRET=replace-with-the-pages-webhook-secret\n" +
			"wtctl plan -f watchtower.yaml   # shows the Receiver status-public and the Routing change\nwtctl apply -f watchtower.yaml"},
	{ID: "dashboard-from-template", Keys: "Dashboard fromTemplate template service-overview service board panels",
		Kinds: []string{"Dashboard"},
		About: "fromTemplate + service instead of panels: the server builds the board (request rate, error rate, latency, top\n" +
			"endpoints, slow database calls, issues and logs of the service). The name is the dashboard's title.\n" +
			"The only template is service-overview; an unknown key is a 422 that names the allowed ones.",
		Files: []ExampleFile{{"dashboard.yaml", `apiVersion: watchtower.dev/v1
kind: Dashboard
metadata: {name: API overview}
spec: {fromTemplate: service-overview, service: api}
`}},
		Run: "wtctl apply -f dashboard.yaml"},
	{ID: "git-sync-directory", Keys: "git sync git-sync gitsync repository repo directory folder path manifest source manifest-sources branch mode report apply push",
		Kinds: []string{"Monitor"},
		About: "The server syncs a directory of a repository (or one file). Every .yaml, .yml and .json below the directory is\n" +
			"read in path order and synced as one manifest; the same object in two files is an error. mode report stores the\n" +
			"drift (GET manifest-drift), mode apply also applies it after every push. Objects are stamped\n" +
			"managed_by config:<repo>@<directory>.",
		Files: []ExampleFile{{"ops/watchtower/monitors.yaml", `monitors:
  - {name: home, env: production, kind: http, config: {url: "https://example.com"}}
`}, {"ops/watchtower/checkout/monitors.yaml", `monitors:
  - {name: checkout, env: production, kind: http, config: {url: "https://example.com/checkout"}}
`}},
		Run: `curl -sS -X POST "$WT_API_URL/v1/projects/$WT_PROJECT/manifest-sources" -H "Authorization: Bearer $WT_API_KEY" -H 'Content-Type: application/json' -d '` + GitSyncBody + `'
wtctl apply -f ops/watchtower/ --source acme/shop@ops/watchtower
wtctl plan -f ops/watchtower/ --source acme/shop@ops/watchtower`},
	{ID: "coolify-deploy-source", Keys: "Coolify deploy source deploy-source CiSource ci-source webhook mapping deployment marker generic service release status env success_values",
		Kinds: []string{"CiSource"},
		About: "A deploy hook: Coolify's deployment notifications become deployments (service = application_name, release =\n" +
			"deployment_uuid). mapping overrides a field: a value starting with / is a JSON pointer into the posted body,\n" +
			"anything else a literal. provider generic reads any \"deploy finished\" webhook through mapping (service and\n" +
			"release required). The secret is shown once: write_token_to saves it. In Coolify (Notifications, Webhook) paste\n" +
			"<webhook_url>?token=<secret>; webhook_url is in `GET /v1/projects/{prj}/ci-sources`.",
		Files: []ExampleFile{{"deploy-sources.yaml", `apiVersion: watchtower.dev/v1
kind: CiSource
metadata: {name: coolify}                # a label; the events carry their own names
spec:
  provider: coolify
  mapping: {service: crossly-web}        # optional: every Coolify deployment is this service
  write_token_to: .env.watchtower        # WT_CISOURCE_COOLIFY=<secret>, mode 0600
---
apiVersion: watchtower.dev/v1
kind: CiSource
metadata: {name: deploy-hook}
spec:
  provider: generic
  mapping: {service: /app/name, release: /commit, status: /result, env: production, success_values: [success, passed]}
  write_token_to: .env.watchtower
`}},
		Run: "wtctl apply -f deploy-sources.yaml"},
}

// GitSyncBody is the body of `POST manifest-sources` in the git-sync example.
const GitSyncBody = `{"repo":"acme/shop","path":"ops/watchtower/","branch":"main","mode":"apply"}`
