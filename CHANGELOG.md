# Changelog

## 0.20.0 (2027-01-01)

- `wtctl symbols upload` takes `--kind pdb|dsym|dwarf|elf-buildid|godot` next to `auto`: it uploads only the files of that kind (Rust PDB, macOS dSYM, Linux DWARF, ELF with a GNU build id, Godot export and GDExtension libraries) and says why it skipped the others. Use it from CI on macOS, Windows or Linux for the Tauri, crash and Godot SDKs.

## 0.19.0 (2026-12-20)

### Fixed

- `alerts backtest` without `--window` answers in seconds: it replays 1440 evaluations at the rule's interval (1 day at `every_s: 60`) and prints the window
- `alerts backtest` gives up after 2 minutes with a message instead of waiting on a long job, and marks a replay the server cut short as `INCOMPLETE`

## 0.18.0 (2026-12-20)

- Fixed: `alerts backtest --window 7d` of a rule whose interval cannot hold 7 days failed with 422. The window is now shortened to the longest one that fits and the line says so (`window 6d, shortened from 7d: ...`; `--json`: `requested_window`). A manifest `backtest.window` behaves the same.
- Monitor (check) and SLO burn rules can be backtested (needs the server of 2026-12-20).
- `keys create` takes `--scopes` as well as `--scope`; `keys --help` and its usage show that `--write-env` is required and list the scopes, and a wrong argument count prints the `keys` usage.

## 0.17.0 (2026-12-20)

- Fixed: the manifest examples of `wtctl how` / `wtctl schema --examples` now apply unchanged to an empty project and then plan as no change (receiver URL under `secrets.url`, `env: production` on every monitor, `timeout_ms` at spec level, monitor `tags`). Every example is applied by the tests against a fake that enforces the API schema.
- The `git-sync-directory` example syncs a whole directory (`path: ops/watchtower/`, files in subfolders included), which the server now supports.
- Fixed: a `Dashboard` with `fromTemplate` planned as an update on every run; `fromTemplate` and `service` are now sent on create only.
- Monitors take `spec.tags`; `StatusPage` `forEach: {monitors: {tag: public}}` (a tag or a list) picks by them, and `{key: value}` means the tag `key:value`. Needs `monitor_tags` in `GET /v1/meta`.
- Fixed: `export --since` missed edits made with the apply's own token. With `audit_apply_id` on the server, only writes stamped with that apply or a later one are not edits.
- `wtctl doctor --prune` removes the rate-limit counter files of projects that no longer exist.
- Fixed: a failed apply that wrote nothing no longer prints a rollback message.
- `apply` and `plan` wait (1, 2, 4, 8 s) when a project just created answers 404 on its environments.
- `alerts backtest` without `--window` replays the longest range the rule allows, not 24 hours, and prints the window (`--json`: `window`, `from`, `to`).

## 0.16.1 (2026-12-20)

- Fixed: `apply --idempotency-key <k>` run a second time printed only `applied 0 change(s)` (or `nothing to apply` with `--async`) and no apply id. The key was only stored for `--async` applies: an ordinary apply sends one request per write, each under its own key, so the server never saw `<k>`. With `--idempotency-key` the server now runs the apply under that key also without `--async` (the CLI waits for it to end and prints the usual lines), and the same command again prints `apply id <id> (idempotent replay)` and sends nothing, also when nothing is left to apply; without `--async`, the replay of an apply that did not succeed exits 1 (a running one is waited for first). A key the server never saw, with nothing to apply, prints the usual lines. Such an apply follows the `--async` rules: a failed run keeps what it wrote (`--resume` or `rollback`), and `--watch` and `--continue-on-error` are refused with a key. It needs `async_apply` in `GET /v1/meta`.

## 0.16.0 (2026-12-19)

- Fixed: an apply that was killed after it created keys lost their one-time secrets when it was resumed. `apply --resume <apply-id>` now prints the secrets the earlier run saved and never showed, once, also with `--quiet`, and deletes the file only after that. A run whose output is closed keeps the file for `apply --recover`.
- `apply --recover <apply-id>` also prints the secrets a server-side apply still holds on the server, and its usage names `--project` (the apply's project; `$WT_PROJECT` or `.watchtower.json` work too).
- `apply --async` applies nothing itself first: the apply id is printed as soon as the server accepted the request, and every write is one of its ops, so one `rollback`, `--wait` or `--recover` covers all of it: keys with `write_token_to`, kinds that take several requests (`Pipeline`), and the objects of the project's org (`ApiKey`, `ServiceAccount` and its keys, `SecretStore`, `Team`, ...), sent as `/v1/orgs/<org>/...` ops. One request carries up to 20000 ops. The output names the changes a `rollback` does not undo (a change to an existing org object, a new team, org or project).
- `apply --async --idempotency-key <k>` with a key that was used before prints `apply id <id> (idempotent replay)` and sends nothing, also when the plan is empty by now (the API says `replayed`).
- `apply --wait` writes the `write_token_to` files of a server-side apply (`CiSource` and `ChangeSource` secrets included) and prints the other secrets under their manifest names (`IngestKey/api`): on the machine that ran `--async`, or on any machine with `-f <the same manifests>`.
- These need API 0.3.35 or later (org-scoped ops, `secret` among the revealed fields, 20000 ops, `replayed`).
- `wtctl how <words>` answers a manifest feature with a complete example, and `wtctl schema --examples [--kind <Kind>]` prints all of them: `MonitorDefaults`, `defaults:`/`generate:`, overlays (`-f base -f overlay`), `StatusPage` `forEach`, `Dashboard` `fromTemplate`, git sync of one directory, Coolify and generic deploy hooks. Every example is run by the tests through the loader, plan and `validate`.
- Fixed: a `StatusPage` `forEach` that picked a monitor created by the same apply failed with `unresolved reference $monitor:<name>` (the routing was written before the monitor).
- `validate` knows `CiSource.mapping`, `Dashboard` `fromTemplate`/`service` and `MonitorDefaults` (the bundled schema was regenerated from the API).
- `alerts backtest` without `--window`, and a manifest `backtest:` without `window` under `--verify`, shrink the default window to what the evaluation cap allows at the rule's interval (8640 evaluations: 6 days at `every_s: 60`) instead of failing with 422, and say so. A window you name is sent as it is.
- `project delete <id>` removes that project's `~/.config/watchtower/ratelimit-<id>.json`.

## 0.15.2 (2026-12-19)

- Fixed: `export --since` flagged every object an apply wrote as edited outside it (the apply and its audit events name the actor in different id forms; only the type is compared now).

## 0.15.1 (2026-12-19)

- Fixed: `export --since <apply-id>` right after an apply exported objects that apply itself had written (settings documents such as `AlertSettings` and `RedactionDetectors`, and a service's `ServiceCatalog` and `ServiceSettings`). A write now counts as the apply's own when the apply's actor made it on one of the apply's objects while the apply ran; a write after the apply ended, or by someone else while it ran, is still reported as an edit.

## 0.15.0 (2026-12-19)

- `apply --async` runs the whole plan as one server-side apply (`POST /v1/projects/{prj}/applies`, one `Idempotency-Key`; `--idempotency-key` sets it, so a retried CI step never starts a second run), prints the apply id and exits 0. Nothing is held back: references to objects the same apply creates travel as `$result:<index>.id`, conditional writes carry `if_match`, and creates with one-time secrets are ops like any other. A write that cannot be one op (org-scoped or multi-request kinds, a key with `write_token_to`) is sent as an ordinary request under the same apply id, in plan order.
- `apply --wait <apply-id>` polls it to the end (progress on stderr, exit 1 unless it succeeded) and prints the one-time secrets of the keys it created, once; they are journaled first, so `apply --recover` works.
- `apply --resume <apply-id>` plans again and applies what is missing under the same apply id (after `failed` or `interrupted`, and for an apply that was sent one request per write), so one `rollback` covers all of it. A failed resume rolls nothing back and can be resumed again. A rolled-back apply cannot be resumed.
- `--async`, `--wait` and `--resume` need a server that lists `async_apply` in `GET /v1/meta`; an older server gets an error that says so and nothing is written.
- `apply --quiet` prints only errors, the final `applied N change(s)` line, the apply id and one-time secrets; `apply --summary` prints the counts per kind (as `plan --summary`) instead of one line per object.
- `validate --json` prints `{"file","valid","objects","kinds","errors":[{"object","field","message"}]}`; the exit code is unchanged.
- `status` shows the last apply (id, commit, age, status), the number of open `config_drift` conditions and how often this machine's `wtctl` was rate limited in the last 24 hours, before the plan. It no longer needs `-f`: without manifest files it prints those lines only. `status --json` prints that as the first line, then one line per change.
- `export --since <apply-id>` exports only the objects changed since that apply: those written by a later apply that was not rolled back, those edited in the console or by an API call (from the project's audit events), and those with an open `config_drift` condition. Objects deleted since are listed on stderr.
- `project create --ephemeral --rate-limit-low` creates a test project limited to 2 requests/s (burst 5), to see the 429 path. It needs `rate_limit_test` in `GET /v1/meta`.
- Every command uses the same API URL default: `--api`, then `$WT_API_URL`, then the nearest `.watchtower.json`, then `https://watchtowerops.net`. `oncall`, `receivers`, `alerts`, `checkins`, `issues`, `conditions`, `monitors`, `query`, `logs`, `fleet`, `prompts` and `datasets` no longer fail with "--api is required" when `--project` and `$WT_TOKEN` are set.
- Fixed: `oncall who` failed with 400 `unknown parameter limit` (it sent `?limit=200` to a route that is not paginated); `checkins ls` and `checkins timeline` sent the same parameter. `oncall who` shows the person's name and email when the API gives them.
- Fixed: `receivers test <id> --dry-run` printed `test <nil> to rcv_…: <nil>`. It now prints the receiver kind, the target and what would be sent; a real test prints the notification id, the delivery state and the reason of a failure.
- `alerts backtest <managed rule>` adds a hint to the API's 422: backtest a copy of the rule from a file.

## 0.14.0 (2026-12-19)

- `apply`, `plan`, `export`, `rollback` and `--verify` wait out the API's rate limit: a `429` or `503` is retried after its `Retry-After` (seconds or an HTTP date), else with exponential backoff and jitter (up to 60 s a step, about 10 minutes per call), printing `rate limited, waiting 12s` once per wait. Creates are retried with the same `Idempotency-Key`, so nothing is created twice.
- The rollback of a failed apply and the CLI's own undo wait out the limit the same way. The undo removes objects in reverse dependency order (a receiver before the escalation policy it uses) and tries a `409` again after the rest, so a failed apply no longer leaves a project half applied.
- `apply` uses the batch endpoint when the server has it (`batch` in `GET /v1/meta`): the writes of each project kind go as `POST /v1/projects/{prj}/batch`, up to 200 per request, counted as one request by the rate limit. `--no-batch` (and an older server) keeps one request per write.
- `--kinds`: when a reference names an object that is in the files but outside the subset and not in the project yet, the error says which kinds to add (`add Monitor to --kinds`). References to objects that already exist in the project resolve as before.
- One-time secrets of created keys (`IngestKey`, `PublishableKey`, …) are printed once, at the end of a successful apply. A failed, rolled-back apply prints none and one line saying the keys it made are void.
- One-time secrets cannot get lost: each is saved to `~/.config/watchtower/apply-<apply id>.secrets` (0600) when its key is created and the file is deleted once the secrets are printed or void. Ctrl-C / `SIGTERM` runs the undo and prints the secret of any key it could not delete. After a kill, the next `apply` or `history` says `apply <id> was interrupted: N one-time secret(s) saved`, and `wtctl apply --recover <id>` prints them once, says which keys still exist and deletes the file. An apply still running in another terminal (its process alive and its file refreshed within 30 seconds) is not reported as interrupted.
- The waiting is the CLI's own policy. The Kubernetes operator requeues after `Retry-After` instead of sleeping (`Ready=False`, reason `RateLimited`), the Terraform provider retries within its operation's deadline and prints nothing, and imports retry for at most 30 seconds.

## 0.13.4 (2026-12-19)

- `export` writes no route ids: the child routes of the routing tree no longer carry their `rte_…` ids (an update keeps the ids the project's routes already have).
- `plan --summary` counts StatusPage objects like `export` and `validate` do, so the three totals agree.

## 0.13.3 (2026-12-19)

- `export` no longer writes `owner: null` on escalation policies and schedules. The server fills the owner with the caller, so applying the export into a new project planned as one change forever.

## 0.13.2 (2026-12-19)

- `export` no longer writes the `slo_burn` rules an SLO owns (applying them failed with "slo_burn rules are managed by their SLO"); the `Slo` re-creates them. Burn alerts you added yourself are still exported.
- A `ManagedRuleOverride` whose rule does not exist yet no longer fails (and rolls back) the whole apply: it is stored as pending where the API supports it, otherwise printed as deferred (`>`), and the apply succeeds.
- After a server rollback of a failed apply, the CLI no longer runs its own undo. When the server rollback is incomplete, the client undo counts an object that is already gone as undone (no `not found` lines) and resets a settings singleton that was never set (DELETE) instead of sending nulls.
- `wtctl project create` and `delete` say what is missing or print the API error instead of only the usage text; both default to the hosted API like `apply`; `project delete <id>` takes the id as an argument.
- A `$user:` / `userRef` reference that cannot be resolved because the key may not list the org's members now says so (use an org-scoped key or a personal token).
- `--kinds` accepts `StatusPage` (its receivers and routes) on `export`, `plan`, `apply` and `validate`.
- `export` leaves out the per-user `NotificationRule` (it references your own contact methods); `--include-user` writes it and `ContactMethod`.
- `export` writes no id of the exporting project: `ProductAnalytics.project_id`, the `Routing` root `id` and any field equal to the project id are omitted; `plan` never proposes a root route id from a file.
- `export` writes a burn alert's SLO by name (`query.slo_burn.slo: $slo:<name>`, also `sloRef`), not the exporting project's slo id; `plan` and `apply` resolve it in the target project and apply the `Slo` first.
- `validate` counts a `StatusPage` as an object, so its total matches `export`'s for the same directory (the difference was the StatusPages).
- `plan --summary`: counts per kind and the total only.
- `--help` no longer prints the API key from `$WT_TOKEN` / `$WT_API_KEY`.

## 0.13.1 (2026-12-19)

- `validate` no longer calls a field "required" when the export wrote it as a `$user:` / `$monitor:` reference (schedule `owner`, routing matcher `value`).
- `export --as-file` no longer writes `defaults.statusPages`, which `validate` and `plan` rejected.

## 0.13.0 (2026-12-19)
- Kind `MonitorDefaults` (`match: {name, nameGlob, managedBy, service}`, `set`, `overrides`): defaults for existing and future SDK-created check-in monitors; `set.notify.receiver` names a Receiver; `matched` is read-only.
- `StatusPage` components take `forEach: {monitors: {tag: {k: v}}}` with `{{monitor.name}}` / `{{monitor.tags.<key>}}`: every monitor whose `config.tags` match is on the page at the next apply.
- `Dashboard` takes `fromTemplate: service-overview` + `service`.
- `wtctl oncall who [--policy <name>]` (who would be paged now, by which contacts, which are disabled) and `wtctl oncall contacts enable <id>`.
- `wtctl project create --ephemeral [--ttl 2h] --name <n>`: a scratch project (prints its id and a key once; deliveries are dry runs, no plan limit, deleted at its TTL); `wtctl project delete <id>`.
- `wtctl plan --against-empty`: plans as if the project held nothing (every object a create, references resolved to the files' own objects); nothing is written.
- `apply` sends one `X-WT-Apply-Id` per run and `--commit <sha>` as `X-WT-Commit`, and prints the apply id; `wtctl history [--limit n] [--json]` lists applies, `wtctl rollback <apply-id>` restores what one changed. `apply` is atomic by default: a failed write rolls the run back on the server (deletes included); `--continue-on-error` applies the rest and rolls nothing back.
- `wtctl how "<symptom>"`: finds the setting or command behind a readiness item, managed rule, condition or symptom ("service is silent on purpose").
- `export` writes a `secretRef` for every secret of a receiver whose secrets the API holds sealed (`secrets: {url: {secretRef: env:WT_RECEIVER_CROSSLY_OPS_DISCORD_URL}}`; keys per receiver kind, e.g. `status_page`: `provider`, `url`, `secret`). `plan` and `apply` stop with "secret not provided" before a create or update whose variable is unset; a sealed secret is never drift.
- `export` writes no raw receiver, monitor, schedule, escalation-policy or user id: `notify.receiverRef`, `labels.monitorRef`, `scheduleRef`, `userRef` (users by email), and `$policy:Name` / `$user:a@b.c` / `$monitor:Name` in other id fields (`oncall_policy_id`, `owner`, `fallback`, routing matcher values). `plan` resolves them on any project or stops with "unresolved references". `auto-page:<policy>` receivers are skipped like `contact:` ones (Watchtower makes them).
- `StatusPage` export: a status page is a `status_page` receiver plus its `monitor` routes (there is no `/status-page` endpoint); export folds them into a `StatusPage` with monitors by name and `all_alerts: false` when the page has no catch-all route.
- Section names `apiKeys` and `ingestKeys` (were listed as `apiKeies`/`ingestKeies`, still accepted).
- `wtctl doctor` takes `--api`, `--key` and `--project` (with `--project` it adds the project checks).
- `wtctl secrets list|template -f <dir>` and `--secrets-file <KEY=VALUE file>` on `plan`/`apply`; values are never printed; `secrets list` exits 1 when one is missing.
- `wtctl plan --format markdown|json`: a table per kind with changed fields and `--verify` results (`backtest: would have fired 3 times in 7d, limit 5: ok`).
- `-f` repeats: later files merge over earlier ones by kind + name (JSON merge patch); `plan` marks the fields an overlay set with `(set by <file>)`.
- `wtctl alerts backtest <rule|file.yaml> --window 7d` (a manifest's rules before they exist; fire times listed), `wtctl alerts route --labels k=v,...` (receivers and the routes on the way); `wtctl receivers test <name> --dry-run`.
- Windows: the npm install says to run `wtctl` (`wt` is Windows Terminal); `wtctl completion powershell` completes the newer commands; `wtctl --help` ends with the exit codes per command.

## 0.12.2 (2026-12-19)
- `export --as-file` then `plan` against the same project shows 0 changes: `defaults:` factors a field only when every object of the kind has it, and nested maps (`labels`, `condition`) key by key, so no object gains a label or threshold it never had.
- An ownership-only difference (`managed_by: sdk` or `watchtower:*`) is no longer a change: objects are adopted only when apply writes a real field change, or with an explicit `--source` (printed as `(ownership change only)`).
- `export` skips the notifier's own `contact:<kind>` receivers (push, email, sms, voice; Watchtower recreates them), and `validate` and `plan` accept one if a file names it.

## 0.12.1 (2026-12-19)
- `wt validate` checks every object's fields against its kind's schema with no API call: the JSON Schema of `wt schema` ships inside the CLI (also published as `docs/product/watchtower.schema.json`). Unknown fields, missing required fields and bad enum values fail with `Kind/name: field: reason`.
- Apply order is a topological sort by references (the kind ranking only breaks ties); `plan` prints it, and a reference cycle fails naming it (`reference cycle: Receiver/a -> EscalationPolicy/p -> Receiver/a`).
- Kinds: `ServiceSettings` is listed (`GET /services/settings`), so `plan` diffs it instead of sending it every time and `export` writes it; `export` folds a status page's receiver and routes into one `StatusPage` (`receiver:` set).
- `wt manifest` and the server's git-sync stamp `config:<repo>@<path>` (was `manifest:<repo>@<path>`, still read as the same source) and both accept `StatusPage` / `statusPage:` / `statusPages:`.
- `teamRef` resolves with a project key (the API now lets a project key list its org's teams).

## 0.12.0 (2026-12-19)
- One format, one engine: `watchtower.yaml`/`watchtower.json` accepts every kind `-f <dir>` knows as a section (kind name, `monitors`, `alertRules`, `alert_rules`; old section names stay aliases), with the same field names; the server's manifest sources accept the same file.
- `defaults:` per kind merged under every object, and `generate: [{forEach: services | [list], kind, template}]` with `{{item}}`/`{{service}}`; `plan` shows the expanded objects.
- `plan`/`diff` group changes by kind with counts (`Monitor +3 ~2 -0 =505`) and print the apply order; `--json` adds `paths` (changed field paths).
- References by name in every id field: `policyRef`, `receiverRef`, `monitorRef`, `teamRef`, `scheduleRef`, `serviceRef`, `envRef` (and `ruleRef`), or the string form `$policy:Name`; a reference to an object created in the same apply resolves after its create. `plan` stops on an unresolved reference before anything is written; `export` writes refs, not ids.
- `secretRef` in any secret field: `{secretRef: env:NAME}` or `{secretRef: store:<SecretStore>/<key>}` (`${NAME}` still works). `export` writes `secretRef: env:WT_<KIND>_<NAME>_<FIELD>` placeholders (e.g. `WT_RECEIVER_PAGER_URL`); a sealed secret is never drift; a missing variable fails with "secret not provided" and writes nothing.
- Ownership: `plan` shows each object's owner (`managed_by`: `sdk`, `watchtower:<feature>`, `config:<source>`, `ui`); `--source <name>` stamps `config:<name>` and `--prune` deletes only that source's objects; `sdk`/`watchtower:` objects named in a manifest are adopted (config takes the fields it sets, no recreate). `--json` adds `owner`.
- Keys starting with `$` or `x-` are ignored; an unknown section names the file and lists the valid sections and kinds.
- `wt validate` (offline), `wt fmt [--check]` (stable key order, comments kept), `wt export --as-file watchtower.yaml` (common values factored into `defaults:`), `wt schema [--kind K]` (JSON Schema per kind from the API's OpenAPI).
- `wt services settings <svc> [--reports always|on_problem_only]`: shows the service's settings, or sets `reports`; `on_problem_only` marks a service silent by design (no "stopped reporting" alert, readiness freshness item passes).
- `wt readiness [--service s] [--failing] [--kind app|infra|job|browser] [--include-archived]`: the definition-of-done check, project items (`mail_transport`, `host_disk`, `alert_routes`, `page_contacts`) and per-service items with their fix; exits 1 when not ready.
- `wt agents ls | show <id>`: registered agents; a `wt.duplicate_of` label shows as `duplicate_of` plus a warning line (one host-metrics agent per host and project).
- `wt hosts ls | show <host>`: hosts with their latest metrics and the rules that watch each (managed `host_disk` defaults first).
- `wt checkins timeline <name|slug|id> [--hours 24]`: a cron monitor's runs (ok, error, in_progress, missed, timeout, late), state and streaks; `wt checkins ls` shows `monitor_id`.
- `wt alerts ls --receiver <id> --severity <s> --service <s>`; `wt alerts rules` lists rules with `route_warnings` (routes to deleted or disabled receivers).
- `wt conditions ls --condition-key k --owner o --severity s --attr k=v` (repeatable) and an `expires_at` column for conditions opened with `expire_after`.
- `wt activity events [--q] [--action] [--account] [--actor] [--from] [--to] [--cursor-at <RFC 3339>] [--total] [--limit]`: the project Activity log from a timestamp cursor, with the matching total.
- `wt activity stats --by action|actor|day|hour|5m|metadata.<key> [--group f] [--distinct account_id|actor_id]` plus the same filters.
- `wt erase activity-subject <id>`: one-call Activity subject erase (account and actor, sessions revoked); works with an `erase:activity` key (`wt keys create --scope erase:activity`).
- New kinds: `ManagedRuleOverride` (disable or tune a rule Watchtower made, named by its managed key such as `service_silent/checkout`, never its id; `export` writes one for each disabled managed rule and no longer exports managed rules as `AlertRule`), `AlertSettings` (project alerting settings), `ServiceSettings` (per service, e.g. `reports: on_problem_only`). `StatusPage` components take `name` and `group`, `receiver` names an existing incident-webhook receiver, and `statusPage:`/`statusPages:` are sections.
- Inline `slo` on a `Monitor` and `fromTemplate` on an `AlertRule` are sent on create and never drift; routes may carry `key`.
- `apply --verify` / `plan --verify`: `IssueSettings` `assert.scrubPreview` (`{message, tags, contexts, keep: [tags.lucida_id]}`) and `AlertRule` `backtest: {window: 7d, maxFires: N}` run before anything is written; after apply, changed receivers get a dry-run test (never `status_page` ones) and a read-back fails on leftover drift naming the field. Expression fields that differ only in whitespace are not drift.
- `--api` defaults to `https://watchtowerops.net` (after `$WT_API_URL` and `.watchtower.json`); the project comes from `.watchtower.json` like `deploy`; `$WT_TOKEN` works as the key; a missing setting is named with how to set it.
- `wt doctor` on Windows warns when `wt` runs Windows Terminal's `wt.exe`; use `wtctl` there.
- Fixed: `wt erase user` panicked on start (its `--key` flag clashed with the API token flag); the subject attribute is now `--subject-key` (default `user.id`).

## 0.11.0 (2026-12-18)
- `wt receivers test <name|id>` waits (bounded, on the server) for the final delivery state and exits non-zero when it failed; `--dry-run` sends `dry_run: true`, so the message is rendered and checked without being delivered.
- `wt conditions close-all --key-prefix <p> [--resolution text]`: closes every open condition whose key starts with the prefix and prints how many closed (an empty prefix is refused).
- `wt mail-transport set --from <verified sender> [--org <org>]`: sets the org mail sender address and keeps the stored key.
- Already present and unchanged: `wt logs tail -f` (SSE; `--service`, `--logger`, `--level`, `--attr`), `wt whoami` (scopes or role), `wt sourcemaps upload`.

## 0.10.1 (2026-12-18)
- `wtctl --help` lists `wtctl deploy --sha <sha> --services <a,b>` (alias `wtctl deploy mark`) as its own line, next to the full `deploy` flags.

## 0.10.0 (2026-12-17)
- `wt config set log-level '<glob>' <level> --for 30m [--service svc]` (also `sample-rate`, `throttle`, `kill calls|metrics`, `redact`), `wt config get`, `wt config ls` (time left) and `wt config unset <id>`: temporary SDK remote-config overrides that revert by themselves.
- Confirmed under the `wt` name: `wt logs tail -f` (SSE; `--service`, `--logger`, `--level`, `--attr`), `wt login`, `wt whoami` (shows the key's scopes or role) and `wt sourcemaps upload`.

## 0.9.0 (2026-12-17)

- `wt` is the same binary as `wtctl` (Homebrew links it, Scoop adds a shim, npm already had it).
- New commands: `issues ls/show/resolve/ignore`, `conditions ls/close`, `alerts ls/test/backtest/silence`,
  `checkins ls`, `keys ls/create/rotate --write-env` (never prints the secret), `erase user --preview`,
  `logs search`, `logs agg`, `query '<sql|kql>'`, `status`, `dev` (local sink for `WT_DEV`) and
  `doctor --runtime` (SDK version, preload, keys, ingest, clock skew inside a container).
- `--json` on every command; logs `--service/--level/--logger/--attr`.
- `apply/diff/status` read `watchtower.json`, take `--part`, and update with PUT-merge (fields the file
  leaves out are kept; nothing is deleted without `--prune`).
- `deploy mark --service --version --committed-at`; `wtctl deploy` is listed in `--help`.
- Token from `WT_TOKEN`, `WT_API_KEY`, the login context or `~/.config/watchtower/`.

## 0.8.1 (2026-12-15)

- The npm package ships this CHANGELOG.md. No change to the binary.

## 0.8.0 (2026-12-14)

- `wtctl deploy mark` (alias of `wtctl deploy`) works from a laptop with no exported variables: the key comes from `--key`, `$WT_DEPLOY_KEY`, `$WT_API_KEY`, then the stored `wtctl login`; the project from `--project`, `$WT_PROJECT_ID`, `$WT_PROJECT`, then `.watchtower.json` (found by walking up from `--dir`), then the login's project.
- When the key, project or API URL is missing, `deploy` exits non-zero and says what is missing and how to fix it (`wt login`, `wt init --project <id>`). `--optional` prints the same text as a warning and exits 0.
- `wtctl deploy mark --sha <sha>` (alias of `--release`). `--services` is optional: by default every `app` and `job` service the project has seen in the environment. After the markers it prints the web link of the release (`/releases?project=<prj>&release=<sha>`, impact and deployment health; host = API URL or `$WT_WEB_URL`); the Releases page opens that release from the `release` query parameter.
- `wtctl init --project <id>` writes `.watchtower.json` (`{"project": "<id>"}`, no secrets; commit it).

## 0.7.0 (2026-12-14)

- `wtctl apply`, `diff` and `plan` take `--kinds Monitor,Slo`: only those kinds are read from `-f`, and an unknown kind is an error. A deploy step can apply the monitors of a full `wtctl export` directory with a key that holds only `monitors:write`, without touching the keys, SSO or routing in the same directory. `export --kinds` is unchanged.

## 0.6.1 (2026-11-27)

- npm launcher: SIGINT, SIGTERM and SIGHUP sent to `wtctl` (or `npx wtctl`) now reach the binary, so stopping the wrapper stops the process it started. The install scripts are now shared with `@watchtowerobservability/dev`; the download mirror variable is still `WTCTL_DOWNLOAD_BASE`.

## 0.6.0 (2026-11-25)

- `--project` takes `org/slug` (`--project linkhub/linkhub`) wherever it takes a project id, and so do `$WT_PROJECT` and a context's project. The API also accepts a bare unique project slug and `/v1/orgs/{org}/projects/{slug}/...` as a full alias of `/v1/projects/{prj}/...`.
- `wtctl apply --dry-run` sends `?dryRun=1` with each create it plans for an Organization, Project, IngestKey, PublishableKey, ServiceAccount or ServiceAccountKey, so the server validates it (scopes, `env_id`, plan limits, duplicates) and writes nothing. Server-side 409/422 errors are printed, all of them, and the exit is 1. A change the server checked says `(checked by the server)`. If a server predates `dryRun`, the dry run removes what it just created and says so.
- New manifest kinds: `Organization` (name = slug, `spec: {name}`; needs no org and no project) and `ServiceAccountKey` (name = `<service account>/<key name>`; `spec: {scopes | preset, expires_in_days, project_id, env_id, write_token_to}`; a key that exists is left alone, the secret is shown once).
- New `wtctl monitors list [--status retired] [--service <name>]` and `wtctl monitors prune --service <name> [--dry-run]`: retire the auto-created cron monitors of a service whose job no longer exists (they stop alerting "missed" and are deleted after 30 days).
- `wtctl login` stores the token in the OS keychain (macOS `security`, Linux `secret-tool` when installed, Windows Credential Locker through PowerShell) instead of the config file, never prints it, and falls back to the 0600 file with a printed note when there is no keychain or `WTCTL_KEYCHAIN=off` is set. `logout` and `context delete` remove the keychain entry.
- `wtctl` MCP: `tools/list` of the hosted server works without a valid key (calls say what is wrong), and `GET /mcp/status` is an unauthenticated probe.

## 0.5.0

- New `wtctl activity config plan|apply|get --file activity.json` (`-f` works too): the whole Activity project config (schemas, theme, policy, retention, alert rules, hooks, `secret_ref` names) as code. `plan --detailed-exitcode` (alias `--exit-code`) exits 0 when nothing changes, 2 on drift, 1 on an error; without the flag drift exits 0, like `wtctl plan`. `--json` prints exactly the server's plan document (the same as `config.plan()` in the Activity SDK). Runs with a project-scoped service-account key holding the scope `config:activity`.
- `activity config plan` prints the `retention` section and, for a theme change, one line per key (`theme  showMetadata: true → absent`, from the plan's `key_changes`; keys without a scalar value say `changed`), sorted, and every warning with its `code` (`warning [metadata_hidden]: ...`), so a CI log shows them. `--json` is still the server's document untouched.
- npm: the version of the package is the version of the binary it downloads: `npm/package.json`, the top entry of this file and the release tag must agree (a test and the release workflow check it).
- npm: the package installs the binary under two names, `wtctl` and `wt` (`wt activity config plan ...`), plus `cli` so that `npx` still finds its executable now that there are several. `npx @watchtowerobservability/cli activity config plan ...` passes every argument and the exit code through.

## 0.4.0

- `plan` and `diff` check every resource against the API's OpenAPI schema (unknown fields, missing required fields, bad enum values) before anything is written; a failed `apply` rolls back what it wrote and says `rolled back N change(s)`.
- `export` leaves out every top-level field the API's create body refuses (an SLO's `kind`, rule ids, receiver warnings, ...), so an export applies as written. Manifests exported by older versions may carry them: `plan` names each one.
- New `wtctl whoami [--json]` (what the key is and can reach, prefix only) and `wtctl health [--json] [--fail-on error|warning|never]` (the doctor checks plus telemetry, integrations and monitors of `WT_PROJECT`); `doctor --json`. Each check is `{id, status, detail, remedy}`.
- `plan --exit-code` is an alias of `--detailed-exitcode`.
- `--prune` deletes wtctl-managed catalog services.

- npm install: the expected SHA-256 of each binary is pinned inside the package (`checksums.json`, written at release by `npm/scripts/pin-checksums.mjs`) and checked instead of a `SHA256SUMS` fetched from the same place; without a pin for the version, the downloaded `SHA256SUMS` is used with a warning.
- npm install: `WTCTL_DOWNLOAD_BASE` must be https (http only for localhost/127.0.0.1) and prints a warning when set.
- The npm package now ships LICENSE and README.

## 0.3.3

- `-h` and `--help` print usage and exit 0 on every subcommand (they exited 1 with "flag: help requested").
- npm install: `WTCTL_DOWNLOAD_BASE` points the postinstall download at a mirror of the release assets, for runners that only reach the npm registry. Without it, the binary comes from `github.com` (redirected to `objects.githubusercontent.com`).

## 0.3.2

- `wtctl login`: sign in from the browser with a device code; no key to paste. `--scope bootstrap` gets a token that can create projects and keys but cannot read telemetry, for provisioning from CI. The token is saved owner-only (0600) in the wtctl config.
- `wtctl logout` removes the context and revokes its token when the server allows it.
- `apply` takes `Project` (created by slug when missing) and `ShapingRule` documents.

## 0.3.1

- As code converges: `apply` followed by `diff` reports `0 change(s)`; `write_token_to` works for every token kind (written 0600); `ServiceAccount` and the newer kinds apply.
- Routing documents name Receivers (`receiver: <name>`) at any depth, and `export` writes the names back.
- `export` drops server-owned fields (`next_eval_at`, `groups_truncated`, `warnings`, `muted_until`, `rebuilt_at`, `rebuild_error`) and writes singletons as `routing.yaml` / `orgsso.yaml`.
- `sourcemaps upload` takes everything from `WT_*` env and creates the release when it is missing; `diff` output no longer escapes `<` and `&`.

## 0.3.0

- `wtctl deps upload` sends the symbols your code uses, so the server can rank vulnerabilities by reachability. Servers that need this answer `426 client_too_old` to older clients; update with `wtctl self-update`.
- `wtctl scan`: taint analysis for Go, JavaScript and Python sources (a source reaching a sink), plus the `r.URL.Query()` source and Python sink-line fixes.
- `wtctl ci`: CI visibility commands and quality gates, synthetic checks with multi-browser fan-out.

## 0.2.0

- `wtctl version [--check]`: the release version (stamped at build time) and a check against the latest release.
- `wtctl self-update` defaults to the latest GitHub release and fetches the published asset names (`wtctl_<os>_<arch>`).
- `wtctl tests select`: Test Impact Analysis for CI (`--base origin/main`, `--format json|skip|run|go-skip`).
- `wtctl tests coverage upload|go`: per-test coverage from lcov (`TN:` records), a JSON map, or Go packages.
- The release attaches a Scoop manifest (`wtctl.json`) with the real hashes.

## 0.1.0

- First public release of `wtctl`, the Watchtower command line client.
- `wtctl mcp serve --stdio` is a stdio proxy to the hosted MCP endpoint (`WT_MCP_URL`).
