package ascode

import (
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// sloOwned reports whether an alert rule body is one of an SLO's own burn rules (page and ticket):
// kind `slo_burn` without a mode. The API refuses to create or change them ("slo_burn rules are
// managed by their SLO"), and applying the Slo makes them, so export never writes them (B-A). A burn
// alert a person added (exhaustion or budget-rate mode) is an ordinary rule and is exported.
func sloOwned(b map[string]any) bool {
	q, _ := b["query"].(map[string]any)
	burn, _ := q["slo_burn"].(map[string]any)
	return b["kind"] == "slo_burn" && burn["mode"] == nil
}

// StatusPagePart reports whether a `--kinds` entry names StatusPage, the sugar kind that is a
// status_page Receiver plus routes of the Routing tree (B-F).
func StatusPagePart(s string) bool {
	return slices.Contains([]string{"StatusPage", "statusPage", "statusPages", "status_pages"}, s)
}

// OfStatusPage reports whether a loaded manifest is part of what StatusPage objects expand into.
func OfStatusPage(d Doc) bool {
	return d.Kind == "Routing" || d.Kind == "Receiver" && d.Spec["kind"] == "status_page"
}

// dropValues deletes, at any depth, the map fields whose string value is one of ids: the exporting
// project's own id, its uuid and its root route id mean another project when applied elsewhere (B-H).
func dropValues(v any, ids map[string]bool) {
	switch t := v.(type) {
	case []any:
		for _, el := range t {
			dropValues(el, ids)
		}
	case map[string]any:
		for f, el := range t {
			if s, ok := el.(string); ok && ids[s] {
				delete(t, f)
				continue
			}
			dropValues(el, ids)
		}
	}
}

const crockford = "0123456789abcdefghjkmnpqrstvwxyz"

// idUUID is the uuid form of a typed id (`prj_` + 26 Crockford base32 characters); "" for anything else.
func idUUID(id string) string {
	_, s, ok := strings.Cut(id, "_")
	if !ok || len(s) != 26 {
		return ""
	}
	n := new(big.Int)
	for _, r := range s {
		i := strings.IndexRune(crockford, r)
		if i < 0 {
			return ""
		}
		n.Add(n.Lsh(n, 5), big.NewInt(int64(i)))
	}
	if n.BitLen() > 128 {
		return ""
	}
	b := n.FillBytes(make([]byte, 16))
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// ownRoot keeps a Routing tree's root id the target project's own (B-H): a manifest exported from
// another project may carry that project's root id, which is never compared and never written.
func ownRoot(k *Kind, spec, live map[string]any) {
	if k.Name != "Routing" {
		return
	}
	delete(spec, "id")
	if id, ok := live["id"]; ok {
		spec["id"] = id
	}
	keepRouteIDs(spec["routes"], live["routes"])
}

// dropRouteIDs takes the server's ids off the child routes of an exported Routing tree: they name
// routes of the exporting project, and an export holds no raw ids.
func dropRouteIDs(routes any) {
	list, _ := routes.([]any)
	for _, r := range list {
		if m, ok := r.(map[string]any); ok {
			delete(m, "id")
			dropRouteIDs(m["routes"])
		}
	}
}

// keepRouteIDs gives each route of the manifest the id of the live route in the same place, so an
// update keeps the ids the project's routes already have (the manifest carries none).
func keepRouteIDs(spec, live any) {
	sl, _ := spec.([]any)
	ll, _ := live.([]any)
	for i := 0; i < len(sl) && i < len(ll); i++ {
		sm, ok1 := sl[i].(map[string]any)
		lm, ok2 := ll[i].(map[string]any)
		if !ok1 || !ok2 {
			continue
		}
		if _, has := sm["id"]; !has && lm["id"] != nil {
			sm["id"] = lm["id"]
		}
		keepRouteIDs(sm["routes"], lm["routes"])
	}
}
