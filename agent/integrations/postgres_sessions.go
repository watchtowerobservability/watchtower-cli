package integrations

// Sessions and capacity of a Postgres server, read every round on the main connection, and the
// two setup checks that warn once per process (pg_stat_statements missing, superuser role).

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/watchtowerobservability/watchtower-cli/agent/sink"
)

// pgState is what one postgres module remembers between rounds.
type pgState struct {
	warnedStatements bool
	checkedRole      bool
	statsReset       time.Time       // pg_stat_database.stats_reset of the previous health round
	dupWarned        map[string]bool // duplicate index sets already reported
}

// statements reports whether pg_stat_statements answered this round (err is its query's error)
// and says how to enable it, once.
func (st *pgState) statements(out sink.Sink, err error, now time.Time) {
	v := 1.0
	if err != nil {
		v = 0
		if !st.warnedStatements {
			st.warnedStatements = true
			slog.Warn("postgres: pg_stat_statements is not enabled, so there are no per-statement metrics. Fix: add pg_stat_statements to shared_preload_libraries in postgresql.conf, restart PostgreSQL, then run CREATE EXTENSION pg_stat_statements; in the database of the agent's DSN",
				"error", sink.Truncate(err.Error(), 300))
		}
	}
	out.Gauge("postgresql.pg_stat_statements.enabled", "1", v, nil, now)
}

// checkRole warns once when the agent connects as a superuser. It still collects.
func (st *pgState) checkRole(ctx context.Context, conn *pgx.Conn) {
	if st.checkedRole {
		return
	}
	var super bool
	if conn.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super) != nil {
		return
	}
	st.checkedRole = true
	if super {
		slog.Warn("postgres: the agent is connected as a superuser. Monitoring only needs to read statistics: create a role with LOGIN and GRANT pg_monitor to it (wt-agent postgres bootstrap prints the SQL) and use that role in the DSN")
	}
}

// collectSessions emits connection, transaction, checkpoint, WAL, vacuum and lock gauges. Each
// query is optional: a view the role cannot read or the server does not have is skipped.
func collectSessions(ctx context.Context, conn *pgx.Conn, out sink.Sink, now time.Time) {
	_ = each(ctx, conn, `SELECT COALESCE(application_name,''), COALESCE(state,''), count(*)
		FROM pg_stat_activity WHERE backend_type = 'client backend' GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 50`,
		func(r pgx.Rows) error {
			var app, state string
			var n int64
			if err := r.Scan(&app, &state, &n); err != nil {
				return err
			}
			out.Gauge("postgresql.connections", "{connections}", float64(n),
				map[string]string{"application_name": app, "state": state}, now)
			return nil
		})
	var maxConn, ver int
	if conn.QueryRow(ctx, `SELECT current_setting('max_connections')::int, current_setting('server_version_num')::int`).
		Scan(&maxConn, &ver) == nil {
		out.Gauge("postgresql.connections.max", "{connections}", float64(maxConn), nil, now)
	}
	// Idle-in-transaction age counts from the last state change: how long the session has sat
	// there holding its snapshot and locks.
	var longest, idleAge float64
	var idle int64
	if conn.QueryRow(ctx, `SELECT COALESCE(max(EXTRACT(EPOCH FROM now() - xact_start)) FILTER (WHERE state <> 'idle'), 0)::float8,
		count(*) FILTER (WHERE state LIKE 'idle in transaction%'),
		COALESCE(max(EXTRACT(EPOCH FROM now() - state_change)) FILTER (WHERE state LIKE 'idle in transaction%'), 0)::float8
		FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND backend_type = 'client backend'`).
		Scan(&longest, &idle, &idleAge) == nil {
		out.Gauge("postgresql.transactions.longest_age", "s", longest, nil, now)
		out.Gauge("postgresql.sessions.idle_in_transaction", "{sessions}", float64(idle), nil, now)
		out.Gauge("postgresql.sessions.idle_in_transaction_longest_age", "s", idleAge, nil, now)
	}
	var timed, requested int64
	if conn.QueryRow(ctx, checkpointSQL(ver)).Scan(&timed, &requested) == nil {
		out.Sum("postgresql.checkpoints.timed", "{checkpoints}", float64(timed), nil, now)
		out.Sum("postgresql.checkpoints.requested", "{checkpoints}", float64(requested), nil, now)
	}
	// The WAL position as bytes since 0/0 is a running total; a standby reports what it replayed.
	var wal float64
	if conn.QueryRow(ctx, `SELECT (CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn()
		ELSE pg_current_wal_lsn() END - '0/0')::float8`).Scan(&wal) == nil {
		out.Sum("postgresql.wal.bytes", "By", wal, nil, now)
	}
	var vac int64
	if conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_progress_vacuum`).Scan(&vac) == nil {
		out.Gauge("postgresql.vacuum.running", "{vacuums}", float64(vac), nil, now)
	}
	_ = each(ctx, conn, `SELECT mode, granted, count(*) FROM pg_locks
		WHERE pid IS DISTINCT FROM pg_backend_pid() GROUP BY 1, 2`, func(r pgx.Rows) error {
		var mode string
		var granted bool
		var n int64
		if err := r.Scan(&mode, &granted, &n); err != nil {
			return err
		}
		out.Gauge("postgresql.locks", "{locks}", float64(n), map[string]string{"mode": mode, "granted": strconv.FormatBool(granted)}, now)
		return nil
	})
}

// checkpointSQL reads the checkpoint counters: PostgreSQL 17 moved them out of pg_stat_bgwriter.
func checkpointSQL(ver int) string {
	if ver >= 170000 {
		return `SELECT num_timed, num_requested FROM pg_stat_checkpointer`
	}
	return `SELECT checkpoints_timed, checkpoints_req FROM pg_stat_bgwriter`
}
