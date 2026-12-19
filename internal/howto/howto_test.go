package howto

import "testing"

func TestFindTopMatch(t *testing.T) {
	for q, want := range map[string]string{
		"service is silent on purpose": "freshness_rule",
		"nobody paged":                 "page_contacts",
		"deploy_marker":                "deploy_marker",
		"missed check-in":              "heartbeat",
		"crash loop":                   "crash_loop",
	} {
		got := Find(q, 3)
		if len(got) == 0 || got[0].ID != want {
			t.Errorf("%q: got %v, want %s first", q, got, want)
		}
	}
	if len(Find("zzzz qqq", 3)) != 0 {
		t.Error("nonsense matched")
	}
}
