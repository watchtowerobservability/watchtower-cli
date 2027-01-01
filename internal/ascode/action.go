package ascode

// actionExport finishes an exported recovery action: the API never returns secret values, only their
// names, so each name becomes a secretRef placeholder; a preset's method and url are derived from its
// params, so they are left out (a custom action, with no preset, keeps them).
func actionExport(k *Kind, name string, body, spec map[string]any) {
	if k.Name != "Action" {
		return
	}
	if p, _ := body["preset"].(string); p != "" {
		delete(spec, "method")
		delete(spec, "url")
	}
	names, _ := body["secret_names"].([]any)
	if len(names) == 0 || spec["secrets"] != nil {
		return
	}
	s := map[string]any{}
	for _, n := range names {
		if f, _ := n.(string); f != "" {
			s[f] = envName(k, name, f)
		}
	}
	spec["secrets"] = s
}
