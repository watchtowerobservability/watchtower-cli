package ascode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Operations of a Change.
const (
	OpCreate = "create"
	OpUpdate = "update"
	OpDelete = "delete"
	OpNoop   = "noop"
	OpApply  = "apply" // RuleGroup: the API cannot list, so only the PUT reveals whether anything changed
	// OpDeferred: apply wrote nothing for this object yet and that is not a failure (a
	// ManagedRuleOverride whose rule Watchtower has not created; B-B). Never planned, only reported.
	OpDeferred = "deferred"
)

// Change is one planned (or applied) step.
type Change struct {
	Op     string
	Kind   string
	Name   string
	Fields []string // "field: live -> wanted" lines for updates
	// Checked: a dry run had the server validate this create (?dryRun=1).
	Checked bool
	Owner   string   // A7: the live object's managed_by (sdk, watchtower:<feature>, config:<source>, ui, wtctl)
	Verify  []string // --verify results for this object, passed and failed (F11)
	Note    string   // why a step was deferred, or that the server stored it as pending
	// From names the overlay file that set each field (F12; set by the caller that merged -f files).
	From map[string]string

	doc  *Doc
	live Item
}

// Changed reports whether the step is known to write something (a RuleGroup is resolved by its PUT).
func (c Change) Changed() bool { return c.Op != OpNoop && c.Op != OpApply && c.Op != OpDeferred }

func (c Change) String() string {
	sym := map[string]string{OpCreate: "+", OpUpdate: "~", OpDelete: "-", OpNoop: "=", OpApply: "?", OpDeferred: ">"}[c.Op]
	s := fmt.Sprintf("%s %s/%s", sym, c.Kind, c.Name)
	if c.Checked {
		s += " (checked by the server)"
	}
	if c.Owner != "" {
		s += " [owner " + c.Owner + "]"
	}
	if c.Note != "" {
		s += " (" + c.Note + ")"
	}
	for _, f := range c.Fields {
		s += "\n    " + f
	}
	return s
}

// Plan compares the manifests with the live project. With prune, live resources of the manifests'
// kinds that no manifest names are planned for deletion.
func (c *Client) Plan(ctx context.Context, docs []Doc, prune bool) ([]Change, error) {
	docs, err := orderDocs(docs)
	if err == nil {
		docs, err = c.resolveForEach(ctx, docs)
	}
	if err != nil {
		return nil, err
	}
	live := map[string]map[string]Item{}
	var out []Change
	want := map[string]bool{}
	inManifests := map[string]bool{}
	referenced := map[string]bool{} // reference safety: --prune never deletes what a manifest points at
	load := func(k *Kind) error {
		if live[k.Name] != nil {
			return nil
		}
		if c.AgainstEmpty && k != userKind { // --against-empty: nothing is live (org members still are); references resolve to this plan's own objects
			live[k.Name] = map[string]Item{}
			return nil
		}
		items, err := c.List(ctx, k)
		if err != nil && k == userKind && (errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), ": 403 ")) {
			// B-E: a project key (a scratch project's) may not read the org's members
			return fmt.Errorf("list User: %w: a `$user:` reference or userRef needs a key that can read the org's members (an org-scoped key or a personal token), or write the user id instead", err)
		}
		if err != nil {
			return fmt.Errorf("list %s: %w", k.Name, err)
		}
		live[k.Name] = items
		for n, it := range items {
			c.remember(k.Name, n, it.Ref)
		}
		return nil
	}
	for i := range docs {
		d := &docs[i]
		k := ByKind(d.Kind)
		if err := load(k); err != nil {
			return nil, err
		}
		for _, t := range refTargets(k, d.Spec) { // the targets a reference may name must be known to resolve it
			kn, _, _ := strings.Cut(t, "/")
			if err := load(refKind(kn)); err != nil {
				return nil, err
			}
		}
		want[d.Kind+"/"+d.Metadata.Name] = true
		inManifests[d.Kind] = true
		for _, t := range refTargets(k, d.Spec) {
			referenced[t] = true
		}
		key := d.Metadata.Name
		if k.Singleton {
			key = ""
		}
		it, ok := live[k.Name][key]
		ch := Change{Kind: k.Name, Name: d.Metadata.Name, doc: d, live: it, Owner: owner(it.Body)}
		switch {
		case SystemObject(k.Name, d.Metadata.Name):
			ch.Op = OpNoop // Watchtower makes it and refuses edits
		case k.NoList:
			ch.Op = OpApply
		case !ok:
			ch.Op = OpCreate
		case k.CreateOnly:
			ch.Op = OpNoop
		default:
			cmp, err := c.resolveRefs(k, localSpec(k, d.Spec), false)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", k.Name, d.Metadata.Name, err)
			}
			for _, f := range k.Extras {
				delete(cmp, f)
			}
			ownRoot(k, cmp, it.Body)
			ch.Fields = subsetDiff(withoutSecrets(k, cmp), it.Body, "")
			if k.Name == "Routing" {
				ch.Fields = withRouteReceivers(ch.Fields, d.Spec)
			}
			// A7 adopt: config takes the fields it sets, nothing is recreated. Only a real field change
			// adopts, unless an explicit --source asks for the ownership change on its own.
			if adoptable(ch.Owner) && c.ManagedBy != "" {
				if len(ch.Fields) > 0 {
					ch.Fields = append(ch.Fields, "managed_by: "+ch.Owner+" -> "+c.ManagedBy+" (adopt)")
				} else if c.ManagedBy != ManagedBy0 {
					ch.Fields = append(ch.Fields, "managed_by: "+ch.Owner+" -> "+c.ManagedBy+" (ownership change only)")
				}
			}
			ch.Op = OpNoop
			if len(ch.Fields) > 0 {
				ch.Op = OpUpdate
			}
		}
		if c.RequireSecrets && (ch.Op == OpCreate || ch.Op == OpUpdate) { // B1: a write that needs a secret stops at plan time
			if _, err := ExpandSecrets(k, d.Spec); err != nil {
				return nil, fmt.Errorf("%s/%s: %w", k.Name, d.Metadata.Name, err)
			}
		}
		out = append(out, ch)
	}
	if err := c.unresolved(docs, want); err != nil {
		return nil, err
	}
	if err := c.checkSchemas(ctx, out); err != nil {
		return nil, err
	}
	if prune {
		c.Unmanaged = nil
		for _, k := range Kinds {
			items, ok := live[k.Name]
			if !ok || k.NoPrune || !inManifests[k.Name] { // kinds listed only to resolve references are never pruned
				continue
			}
			var names []string
			for n := range items {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				if !want[k.Name+"/"+n] && !referenced[k.Name+"/"+n] {
					if !c.PruneUnmanaged && !c.owns(items[n].Body) { // A7: only this source's own objects
						c.Unmanaged = append(c.Unmanaged, k.Name+"/"+n)
						continue
					}
					out = append(out, Change{Op: OpDelete, Kind: k.Name, Name: n, live: items[n], Owner: owner(items[n].Body)})
				}
			}
		}
	}
	return out, nil
}

func kindRank(name string) int {
	for i, k := range Kinds {
		if k.Name == name {
			return i
		}
	}
	return len(Kinds)
}

// Apply executes a plan. Secrets the API shows once (health token, generated webhook secret) go to
// secrets. With dry set nothing is written. It returns the plan with RuleGroup steps resolved.
func (c *Client) Apply(ctx context.Context, plan []Change, dry bool, secrets io.Writer) ([]Change, error) {
	for _, ch := range plan { // A4: a missing secret stops the run before the first write
		if ch.doc != nil && ch.Op != OpNoop && ch.Op != OpDelete {
			if _, err := ExpandSecrets(ByKind(ch.Kind), ch.doc.Spec); err != nil {
				return nil, fmt.Errorf("%s/%s: %w", ch.Kind, ch.Name, err)
			}
		}
	}
	var j journal
	res, err := c.apply(ctx, plan, dry, secrets, &j)
	switch {
	case err == nil || dry || c.ContinueOnError:
	case c.ApplyID != "": // atomic: the server undoes every write of this run, deletes included
		if msg, rerr := c.RollbackApply(context.WithoutCancel(ctx), c.ApplyID); rerr == nil {
			err = fmt.Errorf("%w\n%s", err, msg)
		} else {
			err = fmt.Errorf("%w\nserver rollback of apply %s failed (%v); %s", err, c.ApplyID, rerr, c.rollback(ctx, &j))
		}
	default:
		err = fmt.Errorf("%w\n%s", err, c.rollback(ctx, &j))
	}
	return res, err
}

// step is one write of this run, kept so a failure can undo it.
type step struct {
	ch     Change
	id     string // created resource
	secret bool   // a one-time secret was shown or written
}

type journal struct {
	steps []step
	stuck []string // writes that cannot be undone (deletes, rule groups)
}

func (c *Client) apply(ctx context.Context, plan []Change, dry bool, secrets io.Writer, j *journal) ([]Change, error) {
	res := make([]Change, 0, len(plan))
	var failed []error  // --continue-on-error: writes that failed, the rest applied
	var refused []error // dry run: what the server would refuse, all of it, before anything is written
	for _, ch := range plan {
		k := ByKind(ch.Kind)
		if dry && ch.Op == OpCreate && serverDryRun[ch.Kind] {
			r := c.checkCreate(ctx, ch)
			if r.fatal != nil {
				return append(res, ch), r.fatal
			}
			if r.problem != nil {
				refused = append(refused, r.problem)
			}
			ch.Checked = r.checked
		}
		if dry || ch.Op == OpNoop {
			res = append(res, ch)
			continue
		}
		var out map[string]any
		var err error
		switch ch.Op {
		case OpDelete:
			err = c.Delete(ctx, k, ch.live)
		case OpCreate, OpUpdate, OpApply:
			var spec map[string]any
			if spec, err = ExpandSecrets(k, ch.doc.Spec); err == nil {
				spec, err = c.resolveRefs(k, localSpec(k, spec), true)
			}
			if err != nil {
				return res, fmt.Errorf("%s/%s: %w", ch.Kind, ch.Name, err)
			}
			ownRoot(k, spec, ch.live.Body)
			if ch.Op == OpUpdate {
				out, err = c.Update(ctx, k, ch.live, ch.Name, spec)
			} else {
				out, err = c.Create(ctx, k, ch.Name, spec)
			}
		}
		if errors.Is(err, ErrDeferred) { // B-B: nothing to write yet; the rest of the run goes on and is not rolled back
			ch.Op, ch.Note = OpDeferred, strings.TrimPrefix(err.Error(), ErrDeferred.Error()+": ")
			res = append(res, ch)
			continue
		}
		if err == nil && out["pending"] == true {
			ch.Note = "stored as pending: it takes effect when Watchtower creates the rule"
		}
		if err != nil && c.ContinueOnError && !dry { // --continue-on-error: report it, go on with the rest
			failed = append(failed, fmt.Errorf("%s %s/%s: %w", ch.Op, ch.Kind, ch.Name, err))
			continue
		}
		if err != nil {
			return res, fmt.Errorf("%s %s/%s: %w", ch.Op, ch.Kind, ch.Name, err)
		}
		wasApply := ch.Op == OpApply
		if ch.Op == OpApply {
			if u, _ := out["unchanged"].(bool); u {
				ch.Op = OpNoop
			} else {
				ch.Op = OpUpdate
			}
		}
		if ch.Op == OpDelete {
			j.stuck = append(j.stuck, "delete "+ch.Kind+"/"+ch.Name)
			res = append(res, ch)
			continue
		}
		if wasApply {
			if ch.Op == OpUpdate {
				j.stuck = append(j.stuck, "apply "+ch.Kind+"/"+ch.Name)
			}
		}
		id, _ := out["id"].(string)
		if id == "" {
			id = ch.live.Ref
		}
		if k.ByName {
			id = ch.Name
		}
		c.remember(ch.Kind, ch.Name, id)
		if !wasApply {
			p, _ := ch.doc.Spec["write_token_to"].(string)
			sec := p != ""
			for _, f := range []string{"token", "generated_secret"} {
				if s, _ := out[f].(string); s != "" {
					sec = true
				}
			}
			j.steps = append(j.steps, step{ch: ch, id: id, secret: sec && ch.Op == OpCreate})
		}
		// the one-time token goes to its file first, so a later failure cannot lose it
		if p, _ := ch.doc.Spec["write_token_to"].(string); p != "" && ch.Op == OpCreate {
			if err := saveToken(k, ch.Name, ch.doc.Spec, out); err != nil {
				ShowOnce(secrets, ch.Kind, ch.Name, out)
				return append(res, ch), fmt.Errorf("%s/%s: writing the token to %s: %w (printed above, store it now)", ch.Kind, ch.Name, p, err)
			}
		} else {
			ShowOnce(secrets, ch.Kind, ch.Name, out)
		}
		res = append(res, ch)
	}
	if len(refused) > 0 {
		return res, errors.Join(refused...)
	}
	return res, errors.Join(failed...)
}

// ShowOnce prints the secrets of a create response to w; they are never stored or shown again.
func ShowOnce(w io.Writer, kind, name string, out map[string]any) {
	if w == nil {
		return
	}
	for _, f := range []string{"token", "generated_secret"} {
		if s, _ := out[f].(string); s != "" {
			fmt.Fprintf(w, "%s/%s: %s %s (shown once; store it now)\n", kind, name, f, s)
		}
	}
}

// Count returns how many steps write something.
func Count(plan []Change) (n int) {
	for _, c := range plan {
		if c.Changed() {
			n++
		}
	}
	return n
}

// subsetDiff lists where want (the manifest) differs from have (live). Fields the manifest does not
// mention are the server's business and never differ.
func subsetDiff(want map[string]any, have map[string]any, prefix string) (out []string) {
	keys := make([]string, 0, len(want))
	for f := range want {
		keys = append(keys, f)
	}
	sort.Strings(keys)
	for _, f := range keys {
		w, h := want[f], have[f]
		path := prefix + f
		wm, wok := w.(map[string]any)
		hm, hok := h.(map[string]any)
		wa, wIsArr := w.([]any)
		ha, hIsArr := h.([]any)
		switch {
		case wok && hok:
			out = append(out, subsetDiff(wm, hm, path+".")...)
		case wIsArr && hIsArr && len(wa) == len(ha):
			// element by element as a subset: server ids and filled defaults on the live side never differ
			for i := range wa {
				out = append(out, subsetValue(wa[i], ha[i], fmt.Sprintf("%s[%d]", path, i))...)
			}
		case h == nil && (wIsArr && len(wa) == 0 || wok && len(wm) == 0): // an empty list the server leaves out
		case w == nil && h == nil, reflect.DeepEqual(w, h), sameExpr(f, w, h):
		default:
			out = append(out, fmt.Sprintf("%s: %s -> %s", path, short(h), short(w)))
		}
	}
	return out
}

// sameExpr: the server reformats expressions (`a>1` is stored as `a > 1`), so an expression field
// differs only when it differs outside whitespace.
func sameExpr(field string, w, h any) bool {
	ws, ok1 := w.(string)
	hs, ok2 := h.(string)
	if !ok1 || !ok2 || !(strings.HasSuffix(field, "expr") || strings.HasSuffix(field, "expression")) {
		return false
	}
	strip := func(s string) string { return strings.Join(strings.Fields(s), "") }
	return strip(ws) == strip(hs)
}

// subsetValue is subsetDiff for one array element: a map is a subset, a list recurses, a scalar is equal.
func subsetValue(w, h any, path string) []string {
	if wm, ok := w.(map[string]any); ok {
		if hm, ok := h.(map[string]any); ok {
			return subsetDiff(wm, hm, path+".")
		}
	}
	if wa, ok := w.([]any); ok {
		if ha, ok := h.([]any); ok && len(wa) == len(ha) {
			var out []string
			for i := range wa {
				out = append(out, subsetValue(wa[i], ha[i], fmt.Sprintf("%s[%d]", path, i))...)
			}
			return out
		}
	}
	if reflect.DeepEqual(w, h) {
		return nil
	}
	return []string{fmt.Sprintf("%s: %s -> %s", path, short(h), short(w))}
}

func short(v any) string {
	if v == nil {
		return "(unset)"
	}
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false) // a `<` in a value stays `<`
	_ = enc.Encode(v)
	b := strings.TrimSuffix(sb.String(), "\n")
	if len(b) > 80 {
		return b[:77] + "..."
	}
	return b
}

// Drift is the Terraform view of Plan: the changed fields of one spec against the live body.
func Drift(k *Kind, spec, live map[string]any) []string {
	return subsetDiff(withoutSecrets(k, spec), live, "")
}

// Project returns live restricted to the keys of spec (recursively), so a stored spec string can be
// refreshed without growing server-side fields.
func Project(spec, live map[string]any) map[string]any {
	out := map[string]any{}
	for f, w := range spec {
		h, ok := live[f]
		if !ok {
			continue
		}
		wm, wok := w.(map[string]any)
		hm, hok := h.(map[string]any)
		if wok && hok {
			out[f] = Project(wm, hm)
		} else {
			out[f] = h
		}
	}
	return out
}

// Summary renders a plan for humans: one block per kind in apply order (references first, E8),
// headed by its counts (`Monitor +3 ~2 -0 =505`), then the apply order, then a count line.
func Summary(plan []Change) string {
	var sb strings.Builder
	var order []string
	byKind := map[string][]Change{}
	for _, c := range plan {
		if _, seen := byKind[c.Kind]; !seen {
			order = append(order, c.Kind)
		}
		byKind[c.Kind] = append(byKind[c.Kind], c)
	}
	for _, kind := range order {
		n := map[string]int{}
		for _, c := range byKind[kind] {
			n[c.Op]++
		}
		fmt.Fprintf(&sb, "%s +%d ~%d -%d =%d\n", kind, n[OpCreate], n[OpUpdate]+n[OpApply], n[OpDelete], n[OpNoop])
		for _, c := range byKind[kind] {
			if c.Op != OpNoop {
				sb.WriteString("  " + strings.ReplaceAll(c.String(), "\n", "\n  ") + "\n")
			}
		}
	}
	if len(order) > 1 {
		fmt.Fprintf(&sb, "apply order: %s\n", strings.Join(order, " -> "))
	}
	fmt.Fprintf(&sb, "%d change(s)\n", Count(plan))
	return sb.String()
}

// Counts is Summary without the objects: one line per kind and the total (`plan --summary`). pages
// is the number of StatusPage objects of the files: each is planned as its receiver and routes, and
// counted here once more, so the total is the one `export` and `validate` print.
func Counts(plan []Change, pages int) string {
	var sb strings.Builder
	var order []string
	n := map[string]map[string]int{}
	for _, c := range plan {
		if n[c.Kind] == nil {
			order, n[c.Kind] = append(order, c.Kind), map[string]int{}
		}
		n[c.Kind][c.Op]++
	}
	for _, k := range order {
		fmt.Fprintf(&sb, "%s +%d ~%d -%d =%d\n", k, n[k][OpCreate], n[k][OpUpdate]+n[k][OpApply], n[k][OpDelete], n[k][OpNoop])
	}
	if pages > 0 {
		fmt.Fprintf(&sb, "StatusPage %d (planned as its receiver and routes above)\n", pages)
	}
	fmt.Fprintf(&sb, "%d object(s), %d change(s)\n", len(plan)+pages, Count(plan))
	return sb.String()
}

// FieldPaths are the field paths of an update's Fields lines ("interval_s: 60 -> 30" -> "interval_s").
func FieldPaths(c Change) []string {
	out := make([]string, 0, len(c.Fields))
	for _, f := range c.Fields {
		p, _, _ := strings.Cut(f, ":")
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

var routePrefix = regexp.MustCompile(`^(?:routes\[(\d+)\]\.?)+`)
var routeIdx = regexp.MustCompile(`routes\[(\d+)\]`)

// withRouteReceivers appends the receiver of the route a field line belongs to, so
// "routes[1].match.severity: ..." says which receiver it delivers to.
func withRouteReceivers(fields []string, spec map[string]any) []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = f
		pre := routePrefix.FindString(f)
		if pre == "" {
			continue
		}
		node := spec
		for _, m := range routeIdx.FindAllStringSubmatch(pre, -1) {
			n, _ := strconv.Atoi(m[1])
			list, _ := node["routes"].([]any)
			if n >= len(list) {
				node = nil
				break
			}
			node, _ = list[n].(map[string]any)
			if node == nil {
				break
			}
		}
		if r, _ := node["receiver"].(string); r != "" {
			out[i] = f + "  [receiver " + r + "]"
		}
	}
	return out
}

// owner is a read DTO's manager: `managed_by`, else the `managed-by` label; "" when it has neither.
func owner(b map[string]any) string {
	if v, _ := b["managed_by"].(string); v != "" {
		return v
	}
	l, _ := b["labels"].(map[string]any)
	v, _ := l[ManagedByKey].(string)
	return v
}

// owns reports whether the object is managed by this client's source (--prune deletes only those).
func (c *Client) owns(b map[string]any) bool {
	return SameSource(owner(b), c.ManagedBy)
}

// adoptable owners are the SDK's and Watchtower's own objects: an apply takes them over (A7);
// another config source's objects are shown with their owner and left to it.
func adoptable(o string) bool { return o == "sdk" || strings.HasPrefix(o, "watchtower:") }

// SystemObject is an object Watchtower creates itself and users may not edit: the notifier's
// `contact:<kind>` receivers (push, email, sms, voice). Export skips them, validate and plan accept them.
func SystemObject(kind, name string) bool {
	n := strings.ToLower(name)
	// contact:<kind> (the notifier's) and auto-page:<policy id> (made per escalation policy by the catalog)
	return kind == "Receiver" && (strings.HasPrefix(n, "contact:") || strings.HasPrefix(n, "auto-page:"))
}

// ManagedBy0 is the manager name wtctl sends in X-WT-Managed-By without --source.
const ManagedBy0 = "wtctl"
