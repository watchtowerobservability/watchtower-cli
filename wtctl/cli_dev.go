package main

import (
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	colllogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	collmetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	colltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// devMain is `wtctl dev`: a local OTLP/HTTP sink. Point an app at it
// (OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 or WT_OTLP_ENDPOINT) and read its logs, spans
// and metrics as one readable stream; nothing leaves the machine.
func devMain(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("dev", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:4318", "listen address (keep it on localhost)")
	asJSON := fs.Bool("json", false, "print one JSON object per record")
	only := fs.String("signals", "logs,traces,metrics", "signals to print")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	st, _ := os.Stdout.Stat()
	p := &devPrinter{out: out, json: *asJSON, color: !*asJSON && out == os.Stdout && st != nil && st.Mode()&os.ModeCharDevice != 0, show: *only}
	srv := &http.Server{Handler: p.mux(), ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	fmt.Fprintf(os.Stderr, "wtctl dev: OTLP/HTTP sink on http://%s (set OTEL_EXPORTER_OTLP_ENDPOINT=http://%s); Ctrl-C stops\n", ln.Addr(), ln.Addr())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type devPrinter struct {
	mu          sync.Mutex
	out         io.Writer
	json, color bool
	show        string
}

func (p *devPrinter) mux() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("/v1/logs", p.handle(func() proto.Message { return &colllogs.ExportLogsServiceRequest{} }, &colllogs.ExportLogsServiceResponse{}))
	m.HandleFunc("/v1/traces", p.handle(func() proto.Message { return &colltrace.ExportTraceServiceRequest{} }, &colltrace.ExportTraceServiceResponse{}))
	m.HandleFunc("/v1/metrics", p.handle(func() proto.Message { return &collmetrics.ExportMetricsServiceRequest{} }, &collmetrics.ExportMetricsServiceResponse{}))
	return m
}

func (p *devPrinter) handle(newReq func() proto.Message, resp proto.Message) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var body io.Reader = http.MaxBytesReader(w, r.Body, 32<<20)
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			body = io.LimitReader(gz, 64<<20)
		}
		b, err := io.ReadAll(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req := newReq()
		isJSON := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
		if isJSON {
			err = protojson.Unmarshal(b, req)
		} else {
			err = proto.Unmarshal(b, req)
		}
		if err != nil {
			http.Error(w, "bad OTLP payload: "+err.Error(), http.StatusBadRequest)
			return
		}
		p.print(req)
		var rb []byte
		if isJSON {
			w.Header().Set("Content-Type", "application/json")
			rb, _ = protojson.Marshal(resp)
		} else {
			w.Header().Set("Content-Type", "application/x-protobuf")
			rb, _ = proto.Marshal(resp)
		}
		_, _ = w.Write(rb)
	}
}

func (p *devPrinter) print(req proto.Message) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch m := req.(type) {
	case *colllogs.ExportLogsServiceRequest:
		if !strings.Contains(p.show, "logs") {
			return
		}
		for _, rl := range m.ResourceLogs {
			svc := serviceOf(rl.Resource)
			for _, sl := range rl.ScopeLogs {
				for _, l := range sl.LogRecords {
					attrs := kvMap(l.Attributes)
					lvl := l.SeverityText
					if lvl == "" {
						lvl = l.SeverityNumber.String()
					}
					p.emit(map[string]any{"signal": "log", "time": tsOf(l.TimeUnixNano, l.ObservedTimeUnixNano), "level": lvl, "service": svc,
						"body": anyString(l.Body), "attrs": attrs, "trace_id": hex.EncodeToString(l.TraceId)}, levelColor(int(l.SeverityNumber)))
				}
			}
		}
	case *colltrace.ExportTraceServiceRequest:
		if !strings.Contains(p.show, "traces") {
			return
		}
		for _, rs := range m.ResourceSpans {
			svc := serviceOf(rs.Resource)
			for _, ss := range rs.ScopeSpans {
				for _, s := range ss.Spans {
					c := ""
					if s.Status != nil && s.Status.Code == 2 {
						c = "31"
					}
					dur := time.Duration(s.EndTimeUnixNano - s.StartTimeUnixNano)
					p.emit(map[string]any{"signal": "span", "time": tsOf(s.StartTimeUnixNano, 0), "service": svc, "name": s.Name,
						"duration": dur.Round(time.Microsecond).String(), "trace_id": hex.EncodeToString(s.TraceId), "attrs": kvMap(s.Attributes)}, c)
				}
			}
		}
	case *collmetrics.ExportMetricsServiceRequest:
		if !strings.Contains(p.show, "metrics") {
			return
		}
		for _, rm := range m.ResourceMetrics {
			svc := serviceOf(rm.Resource)
			for _, sm := range rm.ScopeMetrics {
				for _, mt := range sm.Metrics {
					p.emit(map[string]any{"signal": "metric", "time": time.Now().UTC().Format(time.RFC3339Nano), "service": svc, "name": mt.Name, "unit": mt.Unit}, "90")
				}
			}
		}
	}
}

// emit prints one record: a JSON line, or `time SIGNAL service level body {attrs}` (colored on a terminal).
func (p *devPrinter) emit(r map[string]any, color string) {
	if p.json {
		b, _ := json.Marshal(r)
		fmt.Fprintln(p.out, string(b))
		return
	}
	ts, _ := r["time"].(string)
	if len(ts) >= 23 {
		ts = ts[11:23]
	}
	head := fmt.Sprintf("%s %-6s %-14v", ts, r["signal"], r["service"])
	var msg string
	switch r["signal"] {
	case "log":
		msg = fmt.Sprintf("%-5v %v", r["level"], r["body"])
	case "span":
		msg = fmt.Sprintf("%v (%v)", r["name"], r["duration"])
	default:
		msg = fmt.Sprintf("%v %v", r["name"], r["unit"])
	}
	if a, _ := r["attrs"].(map[string]any); len(a) > 0 {
		keys := make([]string, 0, len(a))
		for k := range a {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = fmt.Sprintf("%s=%v", k, a[k])
		}
		msg += "  " + strings.Join(parts, " ")
	}
	if p.color && color != "" {
		msg = "\x1b[" + color + "m" + msg + "\x1b[0m"
	}
	fmt.Fprintln(p.out, head+" "+msg)
}

func levelColor(sev int) string {
	switch {
	case sev >= 17:
		return "31" // error, fatal
	case sev >= 13:
		return "33" // warn
	case sev > 0 && sev < 9:
		return "90" // trace, debug
	}
	return ""
}

func tsOf(ns, fallback uint64) string {
	if ns == 0 {
		ns = fallback
	}
	if ns == 0 {
		return time.Now().UTC().Format(time.RFC3339Nano)
	}
	return time.Unix(0, int64(ns)).UTC().Format(time.RFC3339Nano)
}

func serviceOf(r *resourcepb.Resource) string {
	if r == nil {
		return "-"
	}
	if s, ok := kvMap(r.Attributes)["service.name"].(string); ok {
		return s
	}
	return "-"
}

func kvMap(kvs []*commonpb.KeyValue) map[string]any {
	m := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		m[kv.Key] = anyString(kv.Value)
	}
	return m
}

func anyString(v *commonpb.AnyValue) string {
	if v == nil {
		return ""
	}
	switch x := v.Value.(type) {
	case *commonpb.AnyValue_StringValue:
		return x.StringValue
	case *commonpb.AnyValue_IntValue:
		return fmt.Sprint(x.IntValue)
	case *commonpb.AnyValue_DoubleValue:
		return fmt.Sprint(x.DoubleValue)
	case *commonpb.AnyValue_BoolValue:
		return fmt.Sprint(x.BoolValue)
	}
	b, _ := protojson.Marshal(v)
	return string(b)
}
