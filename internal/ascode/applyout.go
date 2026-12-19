package ascode

import (
	"fmt"
	"regexp"
	"strings"
)

// ApplyText is what `wtctl apply` prints for a run. mode "" lists every object written, "summary"
// the counts per kind (as `plan --summary`), "quiet" neither; each ends with the deferred note, the
// `applied N change(s)` line and the apply id. failed: the run ended in an error the caller prints;
// only the default mode then shows what was written before it. pages: StatusPage objects of the files.
func ApplyText(done []Change, mode string, dry, failed bool, applyID string, pages int) string {
	var sb strings.Builder
	deferred := 0
	for _, ch := range done {
		if ch.Op == OpDeferred {
			deferred++
		}
		if mode == "" && (ch.Changed() || ch.Op == OpDeferred) {
			fmt.Fprintln(&sb, ch)
		}
	}
	if failed {
		return sb.String()
	}
	if mode == "summary" {
		sb.WriteString(Counts(done, pages))
	}
	if deferred > 0 { // B-B: not a failure; plan shows them until Watchtower has made the rule
		fmt.Fprintf(&sb, "%d deferred (marked >): apply again once the rule exists\n", deferred)
	}
	verb := "applied"
	if dry {
		verb = "would apply"
	}
	fmt.Fprintf(&sb, "%s %d change(s)\n", verb, Count(done))
	if !dry && Count(done) > 0 && applyID != "" {
		fmt.Fprintf(&sb, "apply id %s (undo: wtctl rollback %s)\n", applyID, applyID)
	}
	return sb.String()
}

// ValidationError is one problem of `validate --json`: the object ("Kind/name") and field it is
// about when the message names them, else empty.
type ValidationError struct {
	Object  string `json:"object"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidateResult is the document of `wtctl validate --json`.
type ValidateResult struct {
	File    string            `json:"file"`
	Valid   bool              `json:"valid"`
	Objects int               `json:"objects"`
	Kinds   map[string]int    `json:"kinds"`
	Errors  []ValidationError `json:"errors"`
}

// NewValidateResult builds the document: kinds are the object counts per kind, err the validation
// failure (nil = valid).
func NewValidateResult(file string, kinds map[string]int, err error) ValidateResult {
	r := ValidateResult{File: file, Valid: err == nil, Kinds: map[string]int{}, Errors: ValidationErrors(err)}
	for k, n := range kinds {
		r.Kinds[k] = n
		r.Objects += n
	}
	return r
}

var errObject = regexp.MustCompile(`^([A-Z][A-Za-z]+)/(.+?): (.+)$`)
var errField = regexp.MustCompile(`^([A-Za-z_][\w.\[\]-]*): (.+)$`)

// ValidationErrors splits a validation error into its problems, one per line: `Kind/name: field:
// message` gives all three, a line that names no known kind is a message alone. A heading line
// ("the schema rejects the manifests:") is dropped. Never nil, so it encodes as [].
func ValidationErrors(err error) []ValidationError {
	out := []ValidationError{}
	if err == nil {
		return out
	}
	lines := strings.Split(err.Error(), "\n")
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || (strings.HasSuffix(l, ":") && i < len(lines)-1) {
			continue
		}
		e := ValidationError{Message: l}
		if m := errObject.FindStringSubmatch(l); m != nil && ByKind(m[1]) != nil {
			e.Object, e.Message = m[1]+"/"+m[2], m[3]
			if f := errField.FindStringSubmatch(m[3]); f != nil {
				e.Field, e.Message = f[1], f[2]
			}
		}
		out = append(out, e)
	}
	return out
}
