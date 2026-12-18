// Package container collects container metrics and events from the Docker Engine API (unix
// socket or Windows named pipe) and, on Linux, from cgroup v2 files for containerd and podman.
package container

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/watchtowerobservability/watchtower-cli/agent/sink"
)

const (
	maxContainers = 500
	statsParallel = 8
)

// DefaultHost is the engine endpoint when the local config names none: DOCKER_HOST (unix://,
// npipe:// or tcp://, e.g. an allow-list socket proxy), else the platform's socket.
func DefaultHost() string {
	if h := os.Getenv("DOCKER_HOST"); h != "" {
		return h
	}
	if runtime.GOOS == "windows" {
		return "npipe:////./pipe/docker_engine"
	}
	return "unix:///var/run/docker.sock"
}

// Docker is a minimal Engine API client. The endpoint comes only from the agent's local file.
// Labels, when set, are sent as a server-side filter on list and events, so the engine never
// returns containers without every one of them (and List re-checks them).
type Docker struct {
	HTTP   *http.Client
	Labels LabelSet
	// Select narrows the labelled containers by name, image and compose service (client side).
	Select Selector
	base   string // "http://docker" for a socket or pipe, else the tcp:// endpoint as http(s)
}

func (d *Docker) url(path string) string {
	if d.base == "" {
		return "http://docker" + path
	}
	return d.base + path
}

// ErrForbidden is the engine (or a socket proxy that does not allow the call) answering 403.
var ErrForbidden = errors.New("docker: forbidden by the engine or socket proxy")

// ComposeProjectLabel is the label docker compose puts on every container of a project.
const ComposeProjectLabel = "com.docker.compose.project"

// ComposeServiceLabel is the label docker compose puts the service name in.
const ComposeServiceLabel = "com.docker.compose.service"

// MatchedSummary lists "name(id12)" of cs, sorted, for the startup and change log.
func MatchedSummary(cs []Info) string {
	n := make([]string, 0, len(cs))
	for _, c := range cs {
		n = append(n, c.Name+"("+c.ID[:min(12, len(c.ID))]+")")
	}
	slices.Sort(n)
	return strings.Join(n, ", ")
}

// LabelSet is a label requirement: every key must be present with one of its values. In config a
// value is a string or a list of strings (any of).
type LabelSet map[string][]string

// UnmarshalJSON accepts `{"k": "v"}` and `{"k": ["a", "b"]}`.
func (l *LabelSet) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	out := make(LabelSet, len(raw))
	for k, v := range raw {
		var one string
		if json.Unmarshal(v, &one) == nil {
			out[k] = []string{one}
			continue
		}
		var many []string
		if err := json.Unmarshal(v, &many); err != nil || len(many) == 0 {
			return fmt.Errorf("label %q: want a string or a non-empty list of strings", k)
		}
		out[k] = many
	}
	*l = out
	return nil
}

// LabelFilter is the Engine API `label` filter for labels: sorted "k=v" values. The engine ANDs
// its filters, so a key with several accepted values is sent as "k" (present) and HasLabels
// does the any-of check.
func LabelFilter(labels LabelSet) []string {
	out := make([]string, 0, len(labels))
	for k, vs := range labels {
		if len(vs) == 1 {
			out = append(out, k+"="+vs[0])
		} else {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// HasLabels reports whether have carries every key of want with one of its values.
func HasLabels(have map[string]string, want LabelSet) bool {
	for k, vs := range want {
		if got, ok := have[k]; !ok || !slices.Contains(vs, got) {
			return false
		}
	}
	return true
}

// filters is the url-encoded `filters` query value: kinds plus the label filter.
func (d *Docker) filters(kinds map[string][]string) string {
	f := map[string][]string{}
	for k, v := range kinds {
		f[k] = v
	}
	if len(d.Labels) > 0 {
		f["label"] = LabelFilter(d.Labels)
	}
	b, _ := json.Marshal(f)
	return string(b)
}

// NewDocker accepts unix:///path, npipe:////./pipe/name and tcp://host:port (or http(s)://) endpoints.
func NewDocker(endpoint string) (*Docker, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	var dial func(context.Context, string, string) (net.Conn, error)
	switch u.Scheme {
	case "unix":
		path := u.Path
		dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
		}
	case "npipe":
		pipe := strings.ReplaceAll(strings.TrimPrefix(endpoint, "npipe://"), "/", `\`)
		dial = func(ctx context.Context, _, _ string) (net.Conn, error) { return dialPipe(ctx, pipe) }
	case "tcp", "http", "https":
		if u.Host == "" {
			return nil, fmt.Errorf("docker endpoint %q: no host", endpoint)
		}
		scheme := "http"
		if u.Scheme == "https" {
			scheme = "https"
		}
		return &Docker{HTTP: &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}, base: scheme + "://" + u.Host}, nil
	default:
		return nil, fmt.Errorf("docker endpoint %q: want unix://, npipe:// or tcp://", endpoint)
	}
	return &Docker{HTTP: &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}}, nil
}

// Info is one listed container.
type Info struct {
	ID    string
	Name  string
	Image string
	// State is docker's state word (running, paused, restarting, exited, ...).
	State string
	// Labels are the container labels (watchtower.dev/* drive autodiscovery, see labels.go).
	Labels map[string]string
	// IP is the lowest network address; Ports the distinct private ports, ascending.
	IP    string
	Ports []int
}

func (d *Docker) get(ctx context.Context, path string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.url(path), nil)
	if err != nil {
		return err
	}
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w: %s", ErrForbidden, path)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker %s: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// List returns the running containers (at most maxContainers).
func (d *Docker) List(ctx context.Context) ([]Info, error) {
	var raw []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Image  string            `json:"Image"`
		State  string            `json:"State"`
		Labels map[string]string `json:"Labels"`
		Ports  []struct {
			PrivatePort int `json:"PrivatePort"`
		} `json:"Ports"`
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	path := "/containers/json"
	if len(d.Labels) > 0 {
		path += "?" + url.Values{"filters": {d.filters(nil)}}.Encode()
	}
	if err := d.get(ctx, path, &raw); err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(raw))
	for _, r := range raw {
		if !HasLabels(r.Labels, d.Labels) {
			continue // the engine filtered already; this guards an engine that ignored the filter
		}
		name := r.ID[:min(12, len(r.ID))]
		if len(r.Names) > 0 {
			name = strings.TrimPrefix(r.Names[0], "/")
		}
		if !d.Select.Match(name, r.Image, r.Labels) {
			continue
		}
		in := Info{ID: r.ID, Name: name, Image: r.Image, State: r.State, Labels: r.Labels}
		for _, n := range r.NetworkSettings.Networks {
			if n.IPAddress != "" && (in.IP == "" || n.IPAddress < in.IP) {
				in.IP = n.IPAddress // lowest address, so a multi-network container resolves stably
			}
		}
		for _, p := range r.Ports {
			if p.PrivatePort > 0 && !slices.Contains(in.Ports, p.PrivatePort) {
				in.Ports = append(in.Ports, p.PrivatePort)
			}
		}
		slices.Sort(in.Ports)
		out = append(out, in)
	}
	if len(out) > maxContainers {
		out = out[:maxContainers]
	}
	return out, nil
}

// Stats is the part of /containers/{id}/stats that the agent uses.
type Stats struct {
	CPUTotalNS uint64 // cumulative CPU time
	MemUsage   uint64 // working set: usage minus reclaimable page cache
	// Throttle is cpu_stats.throttling_data (cumulative); Net the per-interface byte counters.
	Throttle Throttle
	Net      map[string]NetIO
	At       time.Time
}

// Throttle is a container's CFS quota accounting: periods elapsed, periods throttled, time throttled.
type Throttle struct{ Periods, Throttled, TimeNS uint64 }

// NetIO is one interface's received and transmitted bytes.
type NetIO struct {
	Rx uint64 `json:"rx_bytes"`
	Tx uint64 `json:"tx_bytes"`
}

// Stats takes one sample (no streaming, no server-side wait).
func (d *Docker) Stats(ctx context.Context, id string) (Stats, error) {
	var raw struct {
		CPU struct {
			Usage struct {
				Total uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			Throttling struct {
				Periods   uint64 `json:"periods"`
				Throttled uint64 `json:"throttled_periods"`
				TimeNS    uint64 `json:"throttled_time"`
			} `json:"throttling_data"`
		} `json:"cpu_stats"`
		Networks map[string]NetIO `json:"networks"`
		Mem      struct {
			Usage uint64            `json:"usage"`
			Stats map[string]uint64 `json:"stats"`
		} `json:"memory_stats"`
	}
	if err := d.get(ctx, "/containers/"+url.PathEscape(id)+"/stats?stream=false&one-shot=true", &raw); err != nil {
		return Stats{}, err
	}
	mem := raw.Mem.Usage
	reclaim := raw.Mem.Stats["inactive_file"] // cgroup v2
	if reclaim == 0 {
		reclaim = raw.Mem.Stats["total_inactive_file"] // v1
	}
	if reclaim < mem {
		mem -= reclaim
	}
	th := raw.CPU.Throttling
	return Stats{CPUTotalNS: raw.CPU.Usage.Total, MemUsage: mem, Throttle: Throttle{th.Periods, th.Throttled, th.TimeNS},
		Net: raw.Networks, At: time.Now()}, nil
}

// Events streams container events as log records until ctx ends or the stream breaks.
func (d *Docker) Events(ctx context.Context, since time.Time, out sink.Sink) error {
	q := url.Values{"since": {fmt.Sprint(since.Unix())}, "filters": {d.filters(map[string][]string{"type": {"container"}})}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.url("/events?"+q.Encode()), nil)
	if err != nil {
		return err
	}
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e struct {
			Action string `json:"Action"`
			Actor  struct {
				ID    string            `json:"ID"`
				Attrs map[string]string `json:"Attributes"`
			} `json:"Actor"`
			Time int64 `json:"time"`
		}
		// exec_* is every healthcheck run (~3 rows per container per interval); health_status already says the outcome.
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Action == "" || strings.HasPrefix(e.Action, "exec_") {
			continue
		}
		if !HasLabels(e.Actor.Attrs, d.Labels) {
			continue // the engine filtered already; this guards an engine that ignored the filter
		}
		if !d.Select.Match(e.Actor.Attrs["name"], e.Actor.Attrs["image"], e.Actor.Attrs) {
			continue
		}
		sev := "INFO"
		if e.Action == "die" || e.Action == "oom" || strings.HasPrefix(e.Action, "health_status: unhealthy") {
			sev = "WARN"
		}
		a := withRes(map[string]string{
			"container.id": e.Actor.ID, "container.name": e.Actor.Attrs["name"],
			"container.image.name": e.Actor.Attrs["image"],
		})
		a["container.event"] = e.Action
		route(a, e.Actor.Attrs)
		labelAttrs(a, e.Actor.Attrs)
		out.Log(sev, "container "+e.Action, a, time.Unix(e.Time, 0))
	}
	return sc.Err()
}

// Poller turns successive samples into cores-used gauges.
type Poller struct {
	mu   sync.Mutex
	prev map[string]Stats
	// Services maps compose service names to identities (Config.Services).
	Services map[string]ServiceMap
	// Filter limits CollectCgroups (nil: every container cgroup).
	Filter *CgroupFilter
	// NoLearned ignores names and labels learned from forwarded logs.
	NoLearned bool
	// StaticHealth are extra probe targets (cgroups.health).
	StaticHealth []HealthTarget
	life         *cgLife
	health       *healthState
	ids          map[string]Identity // per container id, resolved once (env does not change)
}

// Env returns the container's environment (NAME=value) from the engine.
func (d *Docker) Env(ctx context.Context, id string) ([]string, error) {
	var raw struct {
		Config struct {
			Env []string `json:"Env"`
		} `json:"Config"`
	}
	if err := d.get(ctx, "/containers/"+id+"/json", &raw); err != nil {
		return nil, err
	}
	return raw.Config.Env, nil
}

// identity resolves (and caches) the container's service identity. A failed inspect is not cached.
func (p *Poller) identity(ctx context.Context, d *Docker, c Info) Identity {
	p.mu.Lock()
	id, ok := p.ids[c.ID]
	p.mu.Unlock()
	if ok {
		return id
	}
	env, err := d.Env(ctx, c.ID)
	id = ResolveIdentity(env, c.Labels, p.Services, c.Name)
	if err == nil || errors.Is(err, ErrForbidden) { // a socket proxy without inspect: labels and name only, asked once
		p.mu.Lock()
		if p.ids == nil {
			p.ids = map[string]Identity{}
		}
		p.ids[c.ID] = id
		p.mu.Unlock()
	}
	return id
}

// Collect samples every listed container and writes container.cpu.usage (cores in use, from the
// change since the last pass; none on the first) and container.memory.usage (bytes).
func (p *Poller) Collect(ctx context.Context, d *Docker, out sink.Sink) ([]Info, error) {
	list, err := d.List(ctx)
	if err != nil {
		return nil, err
	}
	if p.prev == nil {
		p.prev = map[string]Stats{}
	}
	var g errgroup.Group
	g.SetLimit(statsParallel)
	for _, c := range list {
		g.Go(func() error {
			st, err := d.Stats(ctx, c.ID)
			if err != nil {
				return nil // a container that just exited is not an error
			}
			p.emit(out, c, st, p.identity(ctx, d, c))
			return nil
		})
	}
	_ = g.Wait()
	return list, nil
}

func (p *Poller) emit(out sink.Sink, c Info, st Stats, id Identity) {
	attrs := withRes(map[string]string{"container.id": c.ID, "container.name": c.Name, "container.image.name": c.Image})
	for k, v := range sink.Res(id.Resource()) {
		attrs[k] = v
	}
	route(attrs, c.Labels)
	labelAttrs(attrs, c.Labels)
	p.mu.Lock()
	before, ok := p.prev[c.ID]
	p.prev[c.ID] = st
	p.mu.Unlock()
	if ok && st.At.After(before.At) && st.CPUTotalNS >= before.CPUTotalNS {
		cores := float64(st.CPUTotalNS-before.CPUTotalNS) / float64(st.At.Sub(before.At).Nanoseconds())
		gaugeProm(out, "container.cpu.usage", "{cpu}", cores, attrs, st.At)
	}
	gaugeProm(out, "container.memory.usage", "By", float64(st.MemUsage), attrs, st.At)
	if st.Throttle.Periods > 0 { // no CPU quota: nothing is ever throttled
		emitThrottle(out, st.Throttle, attrs, st.At)
	}
	// Same name, unit and attributes as the ECS receiver (recv/ecs.go).
	for iface, n := range st.Net {
		na := sink.With(attrs, "network.interface.name", iface)
		out.Sum("container.network.io", "By", float64(n.Rx), sink.With(na, "network.io.direction", "receive"), st.At)
		out.Sum("container.network.io", "By", float64(n.Tx), sink.With(na, "network.io.direction", "transmit"), st.At)
	}
}

func emitThrottle(out sink.Sink, t Throttle, attrs map[string]string, at time.Time) {
	out.Sum("container.cpu.periods", "{periods}", float64(t.Periods), attrs, at)
	out.Sum("container.cpu.throttled.periods", "{periods}", float64(t.Throttled), attrs, at)
	out.Sum("container.cpu.throttled.time", "s", float64(t.TimeNS)/1e9, attrs, at)
}

// labelAttrs copies the compose and Coolify labels a deployment sets into fixed attribute keys.
func labelAttrs(attrs, labels map[string]string) {
	for l, k := range labelKeys {
		if v := labels[l]; v != "" {
			attrs[k] = v
		}
	}
}

var labelKeys = map[string]string{
	ComposeProjectLabel: "container.compose.project", ComposeServiceLabel: "container.compose.service",
	"coolify.applicationId": "coolify.application_id", "coolify.projectName": "coolify.project",
	"coolify.serviceName": "coolify.service", "coolify.name": "coolify.name", "coolify.environmentName": "coolify.environment",
	"coolify.applicationUuid": "coolify.application_uuid", "coolify.resourceName": "coolify.resource_name",
}

// PromName converts an OTLP metric name to a PromQL-safe one: every character outside
// [a-zA-Z0-9_:] becomes an underscore (container.cpu.usage -> container_cpu_usage).
func PromName(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == ':' {
			return r
		}
		return '_'
	}, name)
}

// gaugeProm emits the canonical OTLP (dotted) name and, on the PromQL exposition path, its
// underscored alias (see otlp-metric-names.md).
func gaugeProm(out sink.Sink, name, unit string, v float64, attrs map[string]string, at time.Time) {
	out.Gauge(name, unit, v, attrs, at)
	if pn := PromName(name); pn != name {
		out.Gauge(pn, unit, v, attrs, at)
	}
}

// Prune forgets containers that are no longer reported.
func (p *Poller) Prune(seen map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range p.prev {
		if !seen[id] {
			delete(p.prev, id)
			delete(p.ids, id)
		}
	}
}

// route marks attrs with the compose project in labels (the engine's own, never scraped), for the
// exporter's `routes`.
func route(attrs, labels map[string]string) {
	if p := labels[ComposeProjectLabel]; p != "" {
		attrs[sink.ResourcePrefix+sink.RouteKey] = p
	}
}

// RouteAttr is route for the docker log follower.
func RouteAttr(attrs, labels map[string]string) { route(attrs, labels) }

// withRes keeps the container identity as ordinary attributes and also puts it on the resource
// (sink.ResourcePrefix keys, which only a Hoist-wrapped sink turns into resource attributes), so
// the worker makes a container entity of it. The docker module is trusted to name the resource
// because the Engine API, not scraped input, supplies these three values.
func withRes(a map[string]string) map[string]string {
	for k, v := range sink.Res(a) {
		a[k] = v
	}
	return a
}
