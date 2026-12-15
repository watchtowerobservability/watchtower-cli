package integrations

// Table and index health of the connected database, every healthEvery rounds: sizes and scan
// counts of the 50 largest tables, tables that were never analyzed, a statistics reset, unused
// indexes and duplicate indexes. Sizes come from pg_total_relation_size, which waits behind an
// ACCESS EXCLUSIVE lock, so the session has pgConn's 2 s statement timeout.

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/watchtowerobservability/watchtower-cli/agent/sink"
)

const (
	healthEvery = 4       // rounds: 2 minutes at the default interval
	largeTable  = 1 << 30 // bytes; a table this big with no statistics gets bad plans
	maxDupSeen  = 1000
)

type tableHealth struct {
	Name                   string
	Size, SeqScan, IdxScan int64
	ModSinceAnalyze        int64
	AnalyzeAge             float64 // seconds; negative when the table was never analyzed
}

func emitTable(out sink.Sink, t tableHealth, now time.Time) {
	a := map[string]string{"table": t.Name}
	out.Gauge("postgresql.table.size", "By", float64(t.Size), a, now)
	out.Sum("postgresql.table.seq_scan", "{scans}", float64(t.SeqScan), a, now)
	out.Sum("postgresql.table.idx_scan", "{scans}", float64(t.IdxScan), a, now)
	out.Gauge("postgresql.table.mod_since_analyze", "{rows}", float64(t.ModSinceAnalyze), a, now)
	if t.AnalyzeAge >= 0 {
		out.Gauge("postgresql.table.analyze_age", "s", t.AnalyzeAge, a, now)
	}
	if t.Size > largeTable { // 0 is sent too, so the alert clears after ANALYZE
		v := 0.0
		if t.AnalyzeAge < 0 {
			v = 1
		}
		out.Gauge("postgresql.table.never_analyzed", "1", v, a, now)
	}
}

// reset emits the age of the database's statistics and logs when they were reset since the
// previous round (every cumulative counter of the database restarted, so rates dip).
func (st *pgState) reset(out sink.Sink, database string, at time.Time, age float64, now time.Time) {
	a := map[string]string{"database": database}
	out.Gauge("postgresql.database.stats_reset_age", "s", age, a, now)
	if !st.statsReset.IsZero() && !at.Equal(st.statsReset) {
		out.Log("WARN", "postgres statistics of database "+database+" were reset at "+at.UTC().Format(time.RFC3339)+
			": scan counts and unused-index findings start over",
			map[string]string{"db.system.name": "postgresql", "db.namespace": database, "event.name": "db.stats_reset"}, now)
	}
	st.statsReset = at
}

// duplicate logs one set of identical indexes of a table, once per process.
func (st *pgState) duplicate(out sink.Sink, table, indexes string, now time.Time) {
	k := table + "|" + indexes
	if st.dupWarned[k] || len(st.dupWarned) >= maxDupSeen {
		return
	}
	if st.dupWarned == nil {
		st.dupWarned = map[string]bool{}
	}
	st.dupWarned[k] = true
	out.Log("WARN", "duplicate indexes on "+table+": "+indexes+" index the same columns the same way; keep one and drop the rest",
		map[string]string{"db.system.name": "postgresql", "db.collection.name": table, "db.indexes": indexes,
			"event.name": "db.index.duplicate"}, now)
}

// CollectHealth runs one table and index health round against dsn.
func CollectHealth(ctx context.Context, dsn string, st *pgState, out sink.Sink, now time.Time) error {
	conn, err := pgConn(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	err = each(ctx, conn, `SELECT schemaname || '.' || relname, pg_total_relation_size(relid), seq_scan,
		COALESCE(idx_scan, 0), n_mod_since_analyze,
		COALESCE(EXTRACT(EPOCH FROM now() - GREATEST(last_analyze, last_autoanalyze)), -1)::float8
		FROM pg_stat_user_tables ORDER BY 2 DESC LIMIT 50`, func(r pgx.Rows) error {
		var t tableHealth
		if err := r.Scan(&t.Name, &t.Size, &t.SeqScan, &t.IdxScan, &t.ModSinceAnalyze, &t.AnalyzeAge); err != nil {
			return err
		}
		emitTable(out, t, now)
		return nil
	})
	if err != nil {
		return err
	}
	var database string
	var at time.Time
	var age float64
	// stats_reset is NULL until the first reset: nothing to report then.
	if conn.QueryRow(ctx, `SELECT datname, stats_reset, EXTRACT(EPOCH FROM now() - stats_reset)::float8
		FROM pg_stat_database WHERE datname = current_database() AND stats_reset IS NOT NULL`).Scan(&database, &at, &age) == nil {
		st.reset(out, database, at, age, now)
	}
	// Unique and primary-key indexes enforce a constraint whether or not they are scanned.
	_ = each(ctx, conn, `SELECT s.schemaname || '.' || s.indexrelname, s.schemaname || '.' || s.relname,
		pg_relation_size(s.indexrelid) FROM pg_stat_user_indexes s JOIN pg_index i ON i.indexrelid = s.indexrelid
		WHERE s.idx_scan = 0 AND NOT i.indisunique AND NOT i.indisprimary ORDER BY 3 DESC LIMIT 20`, func(r pgx.Rows) error {
		var index, table string
		var size int64
		if err := r.Scan(&index, &table, &size); err != nil {
			return err
		}
		out.Gauge("postgresql.index.unused_size", "By", float64(size), map[string]string{"index": index, "table": table}, now)
		return nil
	})
	// indoption (ASC/DESC, NULLS FIRST) is part of "the same way": an index that only differs
	// in order is not reported.
	return each(ctx, conn, `SELECT n.nspname || '.' || c.relname, string_agg(ic.relname, ', ' ORDER BY ic.relname)
		FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN pg_class ic ON ic.oid = i.indexrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
		GROUP BY i.indrelid, n.nspname, c.relname, i.indkey::text, i.indclass::text, i.indoption::text,
			COALESCE(pg_get_expr(i.indexprs, i.indrelid), ''), COALESCE(pg_get_expr(i.indpred, i.indrelid), '')
		HAVING count(*) > 1 ORDER BY 1 LIMIT 100`, func(r pgx.Rows) error {
		var table, indexes string
		if err := r.Scan(&table, &indexes); err != nil {
			return err
		}
		st.duplicate(out, table, indexes, now)
		return nil
	})
}
