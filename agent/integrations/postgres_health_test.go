package integrations

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/agent/dbm"
	"github.com/watchtowerobservability/watchtower-cli/agent/sink"
)

func names(r *sink.Recorder) map[string]sink.Sample {
	m := map[string]sink.Sample{}
	for _, s := range r.Snapshot() {
		m[s.Name] = s
	}
	return m
}

func TestStatementsGaugeAndWarnOnce(t *testing.T) {
	var r sink.Recorder
	st := &pgState{}
	now := time.Now()
	st.statements(&r, errors.New(`relation "pg_stat_statements" does not exist`), now)
	st.statements(&r, errors.New("again"), now)
	if !st.warnedStatements {
		t.Fatal("missing extension must warn")
	}
	st.statements(&r, nil, now)
	got := r.Snapshot()
	if len(got) != 3 || got[0].Value != 0 || got[2].Value != 1 || got[0].Name != "postgresql.pg_stat_statements.enabled" {
		t.Fatalf("gauge: %+v", got)
	}
}

func TestTableHealthNeverAnalyzed(t *testing.T) {
	var r sink.Recorder
	now := time.Now()
	emitTable(&r, tableHealth{Name: "public.big", Size: 2 << 30, AnalyzeAge: -1}, now)
	m := names(&r)
	if _, ok := m["postgresql.table.analyze_age"]; ok {
		t.Fatal("analyze_age must be absent for a never-analyzed table")
	}
	if m["postgresql.table.never_analyzed"].Value != 1 || m["postgresql.table.size"].Attrs["table"] != "public.big" {
		t.Fatalf("got %+v", m)
	}
	var small sink.Recorder
	emitTable(&small, tableHealth{Name: "public.s", Size: 10, AnalyzeAge: 5}, now)
	if m := names(&small); m["postgresql.table.analyze_age"].Value != 5 || m["postgresql.table.never_analyzed"].Name != "" {
		t.Fatalf("small table: %+v", m)
	}
}

func TestStatsResetAndDuplicateWarnOnce(t *testing.T) {
	var r sink.Recorder
	st := &pgState{}
	now := time.Now()
	t0 := now.Add(-time.Hour)
	st.reset(&r, "app", t0, 3600, now)
	st.reset(&r, "app", t0, 3630, now)
	st.reset(&r, "app", now, 0, now)
	st.duplicate(&r, "public.t", "a_idx, b_idx", now)
	st.duplicate(&r, "public.t", "a_idx, b_idx", now)
	var warns []string
	for _, s := range r.Snapshot() {
		if s.Sev == "WARN" {
			warns = append(warns, s.Attrs["event.name"])
		}
	}
	if strings.Join(warns, ",") != "db.stats_reset,db.index.duplicate" {
		t.Fatalf("warnings: %v", warns)
	}
}

func TestVersionedColumns(t *testing.T) {
	if blkReadTimeCol(170002) != "shared_blk_read_time" || blkReadTimeCol(160004) != "blk_read_time" {
		t.Fatal("blk_read_time column")
	}
	if !strings.Contains(checkpointSQL(170000), "pg_stat_checkpointer") || !strings.Contains(checkpointSQL(160000), "pg_stat_bgwriter") {
		t.Fatal("checkpoint view")
	}
}

func TestStatementDeltasNewCounters(t *testing.T) {
	var d dbm.Deltas
	s := dbm.Statement{Key: "k", Calls: 1, TempBlksWritten: 5, WALBytes: 100, BlkReadMs: 2}
	d.Observe([]dbm.Statement{s}, 10)
	s.Calls, s.TempBlksWritten, s.WALBytes, s.BlkReadMs = 3, 8, 160, 2.5
	got := d.Observe([]dbm.Statement{s}, 10)
	if len(got) != 1 || got[0].TempBlksWritten != 3 || got[0].WALBytes != 60 || got[0].BlkReadMs != 0.5 {
		t.Fatalf("deltas: %+v", got)
	}
}
