package ascode

import "testing"

func TestManagedKey(t *testing.T) {
	cases := []struct {
		labels map[string]any
		want   string
	}{
		{map[string]any{"managed": "service_silent", "service": "checkout"}, "service_silent/checkout"},
		{map[string]any{"managed": "crash_loop"}, "crash_loop"},
		{map[string]any{"team": "a"}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := managedKey(map[string]any{"labels": c.labels}); got != c.want {
			t.Errorf("%v: %q, want %q", c.labels, got, c.want)
		}
	}
	for _, n := range []string{"ManagedRuleOverride", "AlertSettings", "ServiceSettings"} {
		if ByKind(n) == nil {
			t.Errorf("kind %s missing", n)
		}
	}
}
