package logs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"github.com/watchtowerobservability/watchtower-cli/agent/container"

	"github.com/watchtowerobservability/watchtower-cli/agent/sink"
)

func TestDockerFollowerFiltersByLabelServerSide(t *testing.T) {
	var mu sync.Mutex
	var reqs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs = append(reqs, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path == "/containers/json" { // ignores the filter: the client must still skip "foreign"
			_, _ = w.Write([]byte(`[{"Id":"ours","Labels":{"p":"me"}},{"Id":"foreign","Labels":{"p":"other"}}]`))
		}
	}))
	defer srv.Close()
	f := newDockerFollower(DockerLogs{Host: srv.URL, Labels: container.LabelSet{"p": {"me"}}}, "", &sink.Recorder{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := f.scan(ctx); err != nil {
		t.Fatal(err)
	}
	// scan decides synchronously which containers get a follower; the follower's request comes later.
	f.mu.Lock()
	ours, foreign := f.running["ours"], f.running["foreign"]
	f.mu.Unlock()
	if !ours || foreign {
		t.Fatalf("followers: ours=%v foreign=%v", ours, foreign)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		mu.Lock()
		arrived := slices.ContainsFunc(reqs, func(u string) bool { return strings.HasPrefix(u, "/containers/ours/") })
		mu.Unlock()
		if arrived {
			break
		}
	}
	mu.Lock()
	defer mu.Unlock()
	q, _ := http.NewRequest(http.MethodGet, srv.URL+reqs[0], nil)
	var filt map[string][]string
	_ = json.Unmarshal([]byte(q.URL.Query().Get("filters")), &filt)
	if q.URL.Path != "/containers/json" || len(filt["label"]) != 1 || filt["label"][0] != "p=me" {
		t.Fatalf("no server-side label filter: %v", reqs)
	}
	var followed bool
	for _, u := range reqs {
		if strings.Contains(u, "foreign") {
			t.Fatalf("foreign container followed: %s", u)
		}
		followed = followed || strings.HasPrefix(u, "/containers/ours/")
	}
	if !followed {
		t.Fatalf("own container not followed: %v", reqs)
	}
}

func TestDockerRequireLabelsWithoutLabelsFollowsNothing(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := RunDocker(ctx, DockerLogs{Host: srv.URL, RequireLabels: true}, "", &sink.Recorder{}); err != nil || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}
