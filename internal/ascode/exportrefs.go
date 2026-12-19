package ascode

import (
	"regexp"
	"strings"
)

// userKind lists the org's members so a reference may name a user by email (B2). It is not a
// manifest kind: users are invited, never applied.
var userKind = &Kind{Name: "User", Path: "/v1/orgs/{org}/members", Key: "email", Org: true, NoPrune: true, NoDelete: true}

// refKind is the kind a reference may name: a manifest kind or User.
func refKind(name string) *Kind {
	if name == userKind.Name {
		return userKind
	}
	return ByKind(name)
}

// idKinds maps the id prefix of the resources an export names by reference.
var idKinds = map[string]string{"rcv": "Receiver", "mon": "Monitor", "sch": "Schedule", "esc": "EscalationPolicy", "usr": "User", "slo": "Slo"}

var idShape = regexp.MustCompile(`^(rcv|mon|sch|esc|usr|slo)_[0-9a-z]{20,}$`)

func aliasOf(kind string) string {
	for a, k := range refAliases {
		if k == kind {
			return a
		}
	}
	return ""
}

// idRefs replaces, in place, every id in v that names a live receiver, monitor, schedule, escalation
// policy or user (B2): `receiver: rcv_…` becomes `receiverRef: Name` (the same for monitor, schedule
// and user), any other field or list element the `$alias:Name` sigil (`owner: $user:a@b.c`). An id
// nothing names stays as it is.
func idRefs(v any, byID func(kind, id string) string) {
	ref := func(el any) (alias, name string) {
		id, _ := el.(string)
		if !idShape.MatchString(id) {
			return "", ""
		}
		kind := idKinds[id[:3]]
		return aliasOf(kind), byID(kind, id)
	}
	switch t := v.(type) {
	case []any:
		for i, el := range t {
			if a, n := ref(el); n != "" {
				t[i] = "$" + a + ":" + n
				continue
			}
			idRefs(el, byID)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for key := range t {
			keys = append(keys, key)
		}
		for _, key := range keys {
			a, n := ref(t[key])
			switch {
			case n == "":
				idRefs(t[key], byID)
			case key == a && bareAliases[a]:
				delete(t, key)
				t[a+"Ref"] = n
			default:
				t[key] = "$" + a + ":" + n
			}
		}
	}
}

// receiverSecrets are the write-only `secrets` keys of each receiver kind (from the API's channel
// list): the API never returns them, so an export writes a secretRef for each (B1).
var receiverSecrets = func() map[string][]string {
	m := map[string][]string{
		"webhook": {"url"}, "mattermost": {"url"}, "alertmanager": {"url"},
		"telegram": {"bot_token", "chat_id"}, "zulip": {"site", "email", "api_key", "stream"},
		"webex": {"bot_token", "room_id"}, "matrix": {"homeserver", "access_token", "room_id"},
		"email": {"host", "from", "to"}, "sms": {"providers", "to"}, "voice": {"providers", "to"},
		"pagerduty": {"routing_key"}, "opsgenie": {"api_key"}, "splunk_oncall": {"api_key", "routing_key"},
		"zenduty": {"integration_key"}, "ilert": {"integration_key"}, "incidentio": {"url", "token"},
		"ntfy": {"topic"}, "gotify": {"server", "app_token"}, "apprise": {"server", "key"},
		"pushover": {"app_token", "user_key"}, "signal": {"server", "number", "recipient"},
		"whatsapp": {"phone_number_id", "access_token", "to"}, "wechat": {"corp_id", "secret", "agent_id"},
		"line": {"channel_token", "to"}, "threema": {"gateway_id", "secret", "recipient_id"},
		"sensugo": {"url", "api_key"}, "posthog": {"url", "api_key"}, "kafka_rest": {"url", "topic"},
		"sns": {"access_key", "secret_key", "region"}, "s3": {"bucket", "region", "access_key", "secret_key"},
		"mqtt": {"broker_url", "topic"}, "status_page": {"provider", "url", "secret"},
		"site_banner": {"provider", "url", "secret"}, "jira": {"token"}, "gatus_push": {"token"},
	}
	for _, k := range strings.Fields("slack_webhook teams_webhook discord google_chat rocketchat dingding wecom squadcast") {
		m[k] = []string{"url"}
	}
	return m
}()

// sealedSecrets adds the secretRef placeholders of a receiver whose secrets the API holds sealed.
func sealedSecrets(k *Kind, name string, body, spec map[string]any) {
	kind, _ := body["kind"].(string)
	if k.Name != "Receiver" || body["has_secrets"] != true || spec["secrets"] != nil || len(receiverSecrets[kind]) == 0 {
		return
	}
	s := map[string]any{}
	for _, f := range receiverSecrets[kind] {
		s[f] = envName(k, name, f)
	}
	spec["secrets"] = s
}
