package main

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// logFilterKeys are the keys of a log alert filter (LogFilter in crates/wt-rules/src/model/query.rs).
// The API answers 422 for any other key; checking here fails plan and apply before anything is written,
// also against a server that still ignores them.
var logFilterKeys = []string{"services", "severities", "text", "text_any", "attrs"}

// checkLogFilters looks at the log filters of every AlertRule manifest: an unknown key is an error
// (it used to be ignored, so the rule counted every log), a `|` in text is a warning (text is not a pattern).
func checkLogFilters(docs []ascode.Doc) (warnings []string, err error) {
	var problems []string
	for _, d := range docs {
		query, _ := d.Spec["query"].(map[string]any)
		if d.Kind != "AlertRule" || query == nil {
			continue
		}
		for _, kind := range []string{"log_count", "log_pattern_new", "log_measure"} {
			body, _ := query[kind].(map[string]any)
			for _, field := range []string{"filter", "den"} {
				filter, _ := body[field].(map[string]any)
				at := fmt.Sprintf("AlertRule/%s: query.%s.%s", d.Metadata.Name, kind, field)
				keys := make([]string, 0, len(filter))
				for k := range filter {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if !slices.Contains(logFilterKeys, k) {
						problems = append(problems, fmt.Sprintf("%s.%s: unknown key (a log filter takes %s)", at, k, strings.Join(logFilterKeys, ", ")))
					}
				}
				if text, _ := filter["text"].(string); strings.Contains(text, "|") {
					warnings = append(warnings, fmt.Sprintf("%s.text %q is plain text, not a pattern: `|` is matched literally; for \"A or B\" use text_any: [\"A\", \"B\"]", at, text))
				}
			}
		}
	}
	if len(problems) > 0 {
		return warnings, fmt.Errorf("invalid log filter (nothing was written):\n  %s", strings.Join(problems, "\n  "))
	}
	return warnings, nil
}
