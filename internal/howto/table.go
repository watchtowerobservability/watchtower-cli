package howto

// Table maps symptoms (readiness item ids, managed rule keys, condition kinds and plain words) to
// the setting, command or endpoint that controls them. {prj} and {svc} are placeholders.
var Table = []Entry{
	{ID: "freshness_rule", Keys: "service_silent silent quiet on purpose by design stopped reporting no data freshness stale idle cron worker reports on_problem_only",
		Fix: `PATCH /v1/projects/{prj}/services/{svc}/settings {"reports":"on_problem_only"}`, Cmd: "wtctl services settings {svc} --reports on_problem_only", Doc: "/docs/alerting/console-conditions-readiness"},
	{ID: "service_silent_rules", Keys: "service_silent silent stopped reporting project all services opt out disable freshness rules",
		Fix: `PATCH /v1/projects/{prj} {"service_silent_rules":false}`, Doc: "/docs/alerting/console-conditions-readiness"},
	{ID: "deploy_marker", Keys: "deploy deployment marker release no deployment ci coolify webhook inferred ship",
		Fix: `POST /v1/projects/{prj}/deployments {"service":"{svc}","release":"<sha>","status":"succeeded"}, or a coolify/generic ci-source webhook`, Cmd: `wtctl deploy --sha "$SOURCE_COMMIT" --services {svc}`, Doc: "/docs/integration-guide"},
	{ID: "release", Keys: "release version no release service.version WT_RELEASE sha",
		Fix: "set WT_RELEASE=$SOURCE_COMMIT (or release in init())", Doc: "/docs/integration-guide"},
	{ID: "errors_linked", Keys: "errors release linked issues grouped per release",
		Fix: "set the release in the SDK", Doc: "/docs/errors"},
	{ID: "traces", Keys: "traces spans no traces instrumentation otlp", Fix: "install the SDK and set WT_INGEST_KEY", Doc: "/docs/integration-guide"},
	{ID: "logs", Keys: "logs no logs log bridge", Fix: "enable the SDK log bridge", Doc: "/docs/integration-guide"},
	{ID: "metrics", Keys: "metrics no metrics", Fix: "enable SDK metrics or the agent", Doc: "/docs/integration-guide"},
	{ID: "rum_origins", Keys: "rum browser origins cors blocked allowed origins", Fix: "add the site origin to the browser key", Doc: "/docs/browser"},
	{ID: "source_maps", Keys: "source maps minified stack traces sourcemap upload", Cmd: "wtctl sourcemaps upload", Doc: "/docs/integration-guide"},
	{ID: "uptime_monitor", Keys: "uptime monitor http check probe down synthetic", Cmd: "wtctl monitors create --service {svc}", Doc: "/docs/uptime/monitors"},
	{ID: "heartbeat", Keys: "heartbeat check-in checkin missed check-in cron job schedule late", Fix: "checkIn() in the job, or POST /v1/projects/{prj}/monitors kind heartbeat", Cmd: "wtctl checkins", Doc: "/docs/conditions"},
	{ID: "receiver_delivering", Keys: "receiver delivering failing webhook slack email notification not delivered", Cmd: "wtctl receivers", Doc: "/docs/alerting/default-rules"},
	{ID: "catch_all_route", Keys: "route routing catch all unrouted alert goes nowhere", Fix: "PUT /v1/projects/{prj}/routing", Doc: "/docs/alerting/default-rules"},
	{ID: "alert_routes", Keys: "alert routes routing receiver disabled unrouted", Fix: "PUT /v1/projects/{prj}/routing, or enable the receiver", Doc: "/docs/alerting/default-rules"},
	{ID: "page_contacts", Keys: "page paging nobody paged on-call oncall contacts escalation phone push sms reach no one", Fix: "POST /v1/projects/{prj}/oncall/contacts/{receiver}/enable, or add and verify a contact method", Doc: "/docs/oncall"},
	{ID: "mail_transport", Keys: "mail email smtp transport not sent", Cmd: "wtctl mail-transport", Doc: "/docs/alerting/default-rules"},
	{ID: "host_disk", Keys: "host disk full resource default alerts cpu memory", Fix: "turn on default resource alerts; ManagedRuleOverride resource_default/<key>", Doc: "/docs/alerting/default-rules"},
	{ID: "crash_loop", Keys: "crash loop restarts restarting boot exits noisy", Fix: "ManagedRuleOverride crash_loop {enabled:false}", Cmd: "wtctl apply", Doc: "/docs/alerting/default-rules"},
	{ID: "location_offline", Keys: "probe location private offline monitors unknown", Fix: "ManagedRuleOverride location_offline {enabled:false}", Cmd: "wtctl apply", Doc: "/docs/uptime/monitors"},
	{ID: "resource_default", Keys: "resource default threshold noisy cpu memory disk", Fix: "ManagedRuleOverride resource_default/<key> {enabled:false} or a new threshold", Cmd: "wtctl apply", Doc: "/docs/alerting/default-rules"},
	{ID: "noisy_alert", Keys: "noisy too many alerts flapping mute silence snooze", Fix: "mute the rule (muted_until) or raise for_s; PUT /v1/projects/{prj}/alert-rules/{rule}", Cmd: "wtctl alerts", Doc: "/docs/alerting/default-rules"},
	{ID: "condition", Keys: "condition token expired stalled state open close expire", Fix: "condition.open/close in the SDK; POST /v1/projects/{prj}/conditions/{key}/close", Cmd: "wtctl conditions", Doc: "/docs/conditions"},
}
