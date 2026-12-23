// Package pg runs agent-written SQL under least-privilege Postgres logins.
//
// The permission boundary is the login role: Postgres decides what a statement
// may touch. Nothing in this package parses SQL to decide whether it is safe.
package pg

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aman99dex/postgres-mcp-raw/internal/mcp"
)

// Limits bound what one call can cost.
type Limits struct {
	Timeout     time.Duration // per statement, enforced by Postgres
	MaxRows     int           // rows returned; more sets truncated
	MaxBytes    int           // total size of returned values
	MaxAffected int64         // rows one write may touch before it is rolled back
	MaxConns    int32         // per login
}

func DefaultLimits() Limits {
	return Limits{Timeout: 10 * time.Second, MaxRows: 500, MaxBytes: 1 << 20, MaxAffected: 100, MaxConns: 4}
}

// Store holds one pool per login. writer is nil when writes are not configured.
type Store struct {
	reader, writer *pgxpool.Pool
	limits         Limits
}

// Open connects and refuses to start if a login can do more than its scope says.
func Open(ctx context.Context, readerURL, writerURL string, l Limits, log *slog.Logger) (*Store, error) {
	s := &Store{limits: l}
	var err error
	if s.reader, err = openPool(ctx, readerURL, l); err != nil {
		return nil, fmt.Errorf("reader: %w", err)
	}
	if err = checkPrivileges(ctx, s.reader, false, log); err != nil {
		s.Close()
		return nil, fmt.Errorf("reader: %w", err)
	}
	if writerURL == "" {
		return s, nil
	}
	if s.writer, err = openPool(ctx, writerURL, l); err != nil {
		s.Close()
		return nil, fmt.Errorf("writer: %w", err)
	}
	if err = checkPrivileges(ctx, s.writer, true, log); err != nil {
		s.Close()
		return nil, fmt.Errorf("writer: %w", err)
	}
	return s, nil
}

func (s *Store) Close() {
	for _, p := range []*pgxpool.Pool{s.reader, s.writer} {
		if p != nil {
			p.Close()
		}
	}
}

func openPool(ctx context.Context, url string, l Limits) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("invalid connection URL") // the parse error can echo the password
	}
	cfg.MaxConns = l.MaxConns
	cfg.ConnConfig.RuntimeParams["application_name"] = "postgres-mcp-raw"
	// The result cap is checked per row, but one row can be 1 GB. This bounds a
	// single wire message, so a huge value fails the call instead of the process.
	cfg.ConnConfig.MaxProtocolMessageBodyLen = l.MaxBytes + 64<<10
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// checkPrivileges looks at the login and at every role it could switch to.
func checkPrivileges(ctx context.Context, pool *pgxpool.Pool, writer bool, log *slog.Logger) error {
	var bad []string
	err := pool.QueryRow(ctx, `
		with me as (select * from pg_roles r where pg_has_role(current_user, r.oid, 'MEMBER')),
		rel as (select c.oid, c.oid::regclass::text as name, c.relowner from pg_class c
		        join pg_namespace n on n.oid = c.relnamespace
		        where c.relkind in ('r','p','v','m','f')
		          and n.nspname not in ('pg_catalog','information_schema') and n.nspname not like 'pg\_t%')
		select coalesce(array_agg(distinct p), '{}') from (
		  select 'role '||rolname||' is superuser' p from me where rolsuper
		  union all select 'role '||rolname||' has bypassrls' from me where rolbypassrls
		  union all select 'role '||rolname||' has createrole' from me where rolcreaterole
		  union all select 'role '||rolname||' has createdb' from me where rolcreatedb
		  union all select 'role '||rolname||' has replication' from me where rolreplication
		  union all select 'member of '||rolname from me where rolname like 'pg\_%'
		  union all select 'can create objects in schema '||nspname from me, pg_namespace n
		            where has_schema_privilege(me.oid, n.oid, 'CREATE')
		  union all select 'can create temporary tables' from me where has_database_privilege(me.oid, current_database(), 'TEMP')
		  union all select 'can create schemas' from me where has_database_privilege(me.oid, current_database(), 'CREATE')
		  union all select 'can execute '||p.proname||' (run setup.sql)' from me, pg_proc p
		            where p.pronamespace = 'pg_catalog'::regnamespace and has_function_privilege(me.oid, p.oid, 'EXECUTE')
		              and (p.proname in ('pg_stat_get_activity','pg_terminate_backend','pg_cancel_backend','pg_logical_emit_message','lowrite')
		                   or p.proname like 'pg\_stat\_get\_backend\_%' or p.proname like 'lo\_%')
		  union all select 'owns '||name from me, rel where relowner = me.oid
		  union all select 'can truncate '||name from me, rel where has_table_privilege(me.oid, rel.oid, 'TRUNCATE')
		  union all select 'can write to '||name from me, rel where not $1
		            and (has_any_column_privilege(me.oid, rel.oid, 'INSERT,UPDATE') or has_table_privilege(me.oid, rel.oid, 'DELETE'))
		) x`, writer).Scan(&bad)
	if err != nil {
		return fmt.Errorf("check privileges: %w", err)
	}
	if len(bad) > 0 {
		return fmt.Errorf("login has more privilege than its scope allows: %s", strings.Join(bad, "; "))
	}

	// A SECURITY DEFINER function runs as its owner, so it is a door in the wall.
	// It may be there on purpose, which only the admin can know: warn, don't refuse.
	var definers []string
	err = pool.QueryRow(ctx, `
		select coalesce(array_agg(p.oid::regprocedure::text), '{}') from pg_proc p
		join pg_namespace n on n.oid = p.pronamespace
		where p.prosecdef and n.nspname not in ('pg_catalog','information_schema')
		  and has_schema_privilege(n.oid, 'USAGE') and has_function_privilege(p.oid, 'EXECUTE')`).Scan(&definers)
	if err != nil {
		return fmt.Errorf("check functions: %w", err)
	}
	if len(definers) > 0 {
		log.Warn("agent SQL can call SECURITY DEFINER functions, which run as their owner", "functions", definers)
	}
	return nil
}

// Result is a capped result set. Rows are arrays because SQL allows two columns
// with the same name, which an object per row would silently merge.
type Result struct {
	Columns   []Column `json:"columns"`
	Rows      [][]any  `json:"rows"`
	Truncated bool     `json:"truncated"`
}

type Column struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Query runs one read-only statement through a cursor. The cursor makes Postgres
// stop producing rows at the cap, and only accepts SELECT, VALUES and WITH.
func (s *Store) Query(ctx context.Context, sql string, params []*string) (*Result, error) {
	var res *Result
	err := s.inTx(ctx, s.reader, false, func(ctx context.Context, c *pgconn.PgConn) error {
		if _, err := exec(ctx, c, "declare mcp_cursor cursor for "+sql, params, 0, 0); err != nil {
			return shiftPosition(err, len("declare mcp_cursor cursor for "))
		}
		var err error
		res, err = exec(ctx, c, fmt.Sprintf("fetch %d from mcp_cursor", s.limits.MaxRows+1), nil, s.limits.MaxRows, s.limits.MaxBytes)
		return err
	})
	return res, err
}

// WriteResult reports a committed write.
type WriteResult struct {
	RowsAffected int64   `json:"rowsAffected"`
	Returning    *Result `json:"returning,omitempty"`
}

// Execute runs one INSERT, UPDATE, DELETE or MERGE and commits it, unless it
// touched more than MaxAffected rows.
func (s *Store) Execute(ctx context.Context, sql string, params []*string) (*WriteResult, error) {
	// One statement is sent per call, so its first word fixes what it is. This is
	// for a clear message and to keep COPY from hijacking the connection; the
	// login's grants are what stop DDL.
	switch word := strings.ToUpper(firstWord(sql)); word {
	case "INSERT", "UPDATE", "DELETE", "MERGE", "WITH":
	default:
		return nil, toolErrorf("execute accepts one INSERT, UPDATE, DELETE or MERGE statement, with no leading comment; got %q", word)
	}
	out := &WriteResult{}
	err := s.inTx(ctx, s.writer, true, func(ctx context.Context, c *pgconn.PgConn) error {
		before, err := tuplesWritten(ctx, c)
		if err != nil {
			return err
		}
		res, err := exec(ctx, c, sql, params, s.limits.MaxRows, s.limits.MaxBytes)
		if err != nil {
			return err
		}
		if c.IsClosed() { // exec gave up on an oversized result, and the write with it
			return toolErrorf("rolled back: RETURNING produced more than %d bytes", s.limits.MaxBytes)
		}
		after, err := tuplesWritten(ctx, c)
		if err != nil {
			return err
		}
		out.RowsAffected = after - before
		if out.RowsAffected > s.limits.MaxAffected {
			return toolErrorf("rolled back: the statement changed %d rows and the limit is %d. Narrow the WHERE clause.", out.RowsAffected, s.limits.MaxAffected)
		}
		if len(res.Columns) > 0 {
			out.Returning = res
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// tuplesWritten reads this session's write counters. Unlike the command tag they
// include rows changed by CTEs, triggers and cascading deletes. They can still
// hold counts from an earlier transaction, so only a difference is meaningful.
func tuplesWritten(ctx context.Context, c *pgconn.PgConn) (int64, error) {
	res, err := exec(ctx, c, "select coalesce(sum(n_tup_ins + n_tup_upd + n_tup_del), 0)::bigint::text from pg_catalog.pg_stat_xact_user_tables", nil, 1, 64)
	if err != nil {
		return 0, err
	}
	var n int64
	_, err = fmt.Sscan(res.Rows[0][0].(string), &n)
	return n, err
}

// inTx runs fn in a transaction on a connection that carries nothing over from
// the previous caller. Reads are rolled back: they have nothing to commit, and
// their connection may already be gone if the result was cut short.
func (s *Store) inTx(ctx context.Context, pool *pgxpool.Pool, write bool, fn func(context.Context, *pgconn.PgConn) error) (err error) {
	// Postgres enforces Timeout. This longer one covers waiting for a connection
	// and a server that stops answering.
	ctx, cancel := context.WithTimeout(ctx, s.limits.Timeout+5*time.Second)
	defer cancel()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return toolErrorf("the database is busy: no connection became free in time")
		}
		return err
	}
	defer conn.Release() // the pool discards a connection that was closed
	c := conn.Conn().PgConn()

	mode := "read only"
	if write {
		mode = "read write"
	}
	begin := fmt.Sprintf("begin %s; set local statement_timeout = %d; set local lock_timeout = %d",
		mode, s.limits.Timeout.Milliseconds(), s.limits.Timeout.Milliseconds()/2)
	if err := c.Exec(ctx, begin).Close(); err != nil {
		return err
	}
	if err = fn(ctx, c); err == nil && write {
		err = c.Exec(ctx, "commit").Close()
	}
	// Settings, advisory locks and LISTENs outlive a transaction. If they cannot
	// be cleared, the connection must not be reused.
	if !c.IsClosed() {
		if rerr := c.Exec(ctx, "rollback").Close(); rerr == nil {
			rerr = c.Exec(ctx, "discard all").Close()
			if rerr != nil {
				_ = c.Close(ctx)
			}
		} else {
			_ = c.Close(ctx)
		}
	}
	return explain(err)
}

var typeNames = pgtype.NewMap()

// exec sends one statement over the extended protocol, which refuses several
// statements in one string, and reads at most maxRows rows and maxBytes bytes.
func exec(ctx context.Context, c *pgconn.PgConn, sql string, params []*string, maxRows, maxBytes int) (*Result, error) {
	values := make([][]byte, len(params))
	for i, p := range params {
		if p != nil {
			values[i] = []byte(*p)
		}
	}
	rr := c.ExecParams(ctx, sql, values, nil, nil, nil)
	res := &Result{Columns: []Column{}, Rows: [][]any{}}
	fields := rr.FieldDescriptions()
	size := 0
	for rr.NextRow() {
		if fields == nil {
			fields = rr.FieldDescriptions()
		}
		if len(res.Rows) == maxRows {
			res.Truncated = true
			break
		}
		row := make([]any, len(fields))
		for i, v := range rr.Values() {
			size += len(v)
			row[i] = toJSON(fields[i].DataTypeOID, v)
		}
		if size > maxBytes {
			// The rest of the result is still on the wire. Dropping the
			// connection is cheaper than reading it.
			_ = c.Close(ctx)
			res.Truncated = true
			res.Columns = columns(fields)
			return res, nil
		}
		res.Rows = append(res.Rows, row)
	}
	if fields == nil {
		fields = rr.FieldDescriptions()
	}
	res.Columns = columns(fields)
	_, err := rr.Close()
	return res, err
}

func columns(fields []pgconn.FieldDescription) []Column {
	out := make([]Column, len(fields))
	for i, f := range fields {
		out[i] = Column{Name: f.Name, Type: "unknown"}
		if t, ok := typeNames.TypeForOID(f.DataTypeOID); ok {
			out[i].Type = t.Name
		}
	}
	return out
}

// toJSON keeps a value's JSON type where that is lossless. bigint and numeric
// stay strings: a JSON reader using doubles would silently round them.
func toJSON(oid uint32, v []byte) any {
	if v == nil {
		return nil
	}
	switch oid {
	case pgtype.BoolOID:
		return v[0] == 't'
	case pgtype.Int2OID, pgtype.Int4OID, pgtype.Float4OID, pgtype.Float8OID, pgtype.JSONOID, pgtype.JSONBOID:
		// NaN and Infinity are valid floats but not valid JSON.
		if j := jsontext.Value(v).Clone(); j.IsValid() {
			return j
		}
	}
	return string(v)
}

// explain turns database errors the model can fix into tool errors.
func explain(err error) error {
	if err == nil {
		return nil
	}
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok {
		msg := fmt.Sprintf("%s (SQLSTATE %s)", pe.Message, pe.Code)
		if pe.Position > 0 {
			msg += fmt.Sprintf(" at character %d", pe.Position)
		}
		if pe.Hint != "" {
			msg += ". Hint: " + pe.Hint
		}
		return &mcp.ToolError{Message: msg}
	}
	if _, ok := errors.AsType[*pgproto3.ExceededMaxBodyLenErr](err); ok {
		return toolErrorf("one row is larger than the result limit; select fewer or shorter columns")
	}
	return err
}

func shiftPosition(err error, by int) error {
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok && pe.Position > int32(by) {
		pe.Position -= int32(by)
	}
	return err
}

func firstWord(sql string) string {
	sql = strings.TrimSpace(sql)
	if i := strings.IndexFunc(sql, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') }); i >= 0 {
		return sql[:i]
	}
	return sql
}

func toolErrorf(format string, args ...any) error {
	return &mcp.ToolError{Message: fmt.Sprintf(format, args...)}
}
