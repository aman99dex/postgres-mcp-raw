package pg

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aman99dex/postgres-mcp-raw/internal/mcp"
)

// These tests need a disposable Postgres: MCP_TEST_ADMIN_URL is a superuser URL.
// They create and drop the database mcp_test and the roles mcp_reader, mcp_writer.
var (
	adminURL             string
	readerURL, writerURL string
	quiet                = slog.New(slog.NewTextHandler(io.Discard, nil))
)

func TestMain(m *testing.M) {
	base := os.Getenv("MCP_TEST_ADMIN_URL")
	if base == "" {
		if os.Getenv("CI") != "" {
			fmt.Println("MCP_TEST_ADMIN_URL must be set in CI")
			os.Exit(1)
		}
		fmt.Println("skipped: MCP_TEST_ADMIN_URL is not set")
		os.Exit(0)
	}
	if err := setup(base); err != nil {
		fmt.Println("setup:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func withUser(base, user, db string) string {
	u, err := url.Parse(base)
	if err != nil {
		panic(err)
	}
	if user != "" {
		u.User = url.UserPassword(user, "test")
	}
	u.Path = "/" + db
	return u.String()
}

func setup(base string) error {
	ctx := context.Background()
	c, err := pgx.Connect(ctx, base)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	for _, q := range []string{"drop database if exists mcp_test with (force)", "drop role if exists mcp_reader",
		"drop role if exists mcp_writer", "drop role if exists mcp_bad", "create database mcp_test"} {
		if _, err := c.Exec(ctx, q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	adminURL = withUser(base, "", "mcp_test")
	readerURL, writerURL = withUser(base, "mcp_reader", "mcp_test"), withUser(base, "mcp_writer", "mcp_test")

	raw, err := os.ReadFile("../../setup.sql")
	if err != nil {
		return err
	}
	// The same setup.sql an admin runs, with psql's variables filled in.
	script := regexp.MustCompile(`(?m)^\\.*$`).ReplaceAllString(string(raw), "")
	script = strings.NewReplacer(`:'reader_password'`, `'test'`, `:'writer_password'`, `'test'`, `:"schema"`, `"public"`).Replace(script)
	t, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return err
	}
	defer t.Close(ctx)
	_, err = t.PgConn().Exec(ctx, `
		create table customers (id int primary key, name text not null, big bigint, note jsonb);
		comment on table customers is 'people who buy';
		create table orders (id int primary key, customer_id int not null references customers on delete cascade, total numeric(12,2));
		insert into customers select g, 'c'||g, 9007199254740993, '{"a":1}' from generate_series(1,1000) g;
		insert into orders select g, 1 + g%5, g from generate_series(1,1000) g;`+script+`
		create table secrets (v text); insert into secrets values ('top');`).ReadAll()
	return err
}

func open(t *testing.T, change func(*Limits)) *Store {
	t.Helper()
	l := DefaultLimits()
	l.Timeout = time.Second
	if change != nil {
		change(&l)
	}
	s, err := Open(t.Context(), readerURL, writerURL, l, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func admin(t *testing.T, sql string) string {
	t.Helper()
	c, err := pgx.Connect(t.Context(), adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	var out string
	if err := c.QueryRow(t.Context(), sql).Scan(&out); err != nil && err != pgx.ErrNoRows {
		t.Fatalf("%s: %v", sql, err)
	}
	return out
}

func wantToolError(t *testing.T, err error, contains string) {
	t.Helper()
	te, ok := err.(*mcp.ToolError)
	if !ok {
		t.Fatalf("want a tool error containing %q, got %T %v", contains, err, err)
	}
	if !strings.Contains(te.Message, contains) {
		t.Fatalf("want an error containing %q, got %q", contains, te.Message)
	}
}

const customersIntact = "select count(*)::text from customers"

func TestReaderCannotWriteOrEscape(t *testing.T) {
	s := open(t, nil)
	for _, tc := range []struct{ name, sql, want string }{
		{"second statement", "select 1; delete from customers", "42601"},
		{"write in a CTE", "with x as (delete from customers returning *) select * from x", "SQLSTATE"},
		{"DO block", "do $$ begin delete from customers; end $$", "42601"},
		{"end the cursor statement early", "select 1; commit; delete from customers", "42601"},
		{"table without a grant", "select * from secrets", "42501"},
		{"read a server file", "select pg_read_file('/etc/passwd')", "42501"},
		{"large object import", "select lo_import('/etc/passwd')", "SQLSTATE"},
		{"other callers' queries", "select query from pg_stat_activity", "42501"},
		{"kill other callers", "select pg_terminate_backend(pid) from pg_locks", "42501"},
		{"leave the read-only transaction", "select set_config('transaction_read_only','off',true)", ""},
		{"other callers' queries, one at a time", "select pg_stat_get_backend_activity(1)", "42501"},
		{"write to the WAL", "select pg_logical_emit_message(false, 'x', 'y')", "42501"},
		{"sequence bump", "select nextval('nope')", "SQLSTATE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Query(t.Context(), tc.sql, nil)
			if tc.want == "" {
				if err == nil { // allowed to run, but it must change nothing
					_, err = s.Query(t.Context(), "with x as (delete from customers returning *) select * from x", nil)
				}
				tc.want = "SQLSTATE"
			}
			wantToolError(t, err, tc.want)
		})
	}
	if n := admin(t, customersIntact); n != "1000" {
		t.Fatalf("customers has %s rows, want 1000", n)
	}
}

// The grants alone must hold, without the read-only transaction or the cursor.
func TestReaderLoginIsTheBoundary(t *testing.T) {
	c, err := pgx.Connect(t.Context(), readerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	for _, sql := range []string{
		"do $$ begin reset role; delete from customers; end $$",
		"set role postgres", "set session authorization postgres",
		"delete from customers", "create table x()", "create temp table x()", "truncate customers",
		"set temp_file_limit = -1",
	} {
		if _, err := c.Exec(t.Context(), sql); err == nil {
			t.Errorf("reader login was allowed to run: %s", sql)
		}
	}
}

func TestWriterLimits(t *testing.T) {
	s := open(t, func(l *Limits) { l.MaxAffected = 10; l.MaxBytes = 20_000 })
	for _, tc := range []struct{ name, sql, want string }{
		{"update without where", "update customers set name = 'x'", "changed 1000 rows"},
		{"hidden in a CTE", "with x as (update customers set name='x' returning 1) update customers set name='y' where id=1", "changed 1000 rows"},
		{"cascading delete", "delete from customers where id = 2", "changed 201 rows"},
		{"ddl", "drop table customers", "execute accepts"},
		{"copy", "copy customers from stdin", "execute accepts"},
		{"do block", "do $$ begin delete from customers; end $$", "execute accepts"},
		{"commit", "commit", "execute accepts"},
		{"two statements", "delete from customers where id=9; drop table orders", "42601"},
		{"huge returning", "update customers set name = 'x' where id = 1 returning repeat('x', 30000)", "RETURNING"},
		{"large objects are not counted as rows", "with x as (select lo_from_bytea(0, 'x')) select count(*) from x", "42501"},
		{"delete large objects", "with x as (select lo_unlink(1)) select count(*) from x", "42501"},
		{"other callers' queries", "with x as (select pg_stat_get_backend_activity(1) q) select q from x", "42501"},
		{"no grant", "insert into secrets values ('x')", "42501"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Execute(t.Context(), tc.sql, nil)
			wantToolError(t, err, tc.want)
		})
	}
	if got := admin(t, "select count(*) || ' ' || count(*) filter (where name like 'c%') from customers"); got != "1000 1000" {
		t.Fatalf("a refused write left changes behind: %s", got)
	}
}

func TestWriteCommitsAndCounts(t *testing.T) {
	s := open(t, nil)
	str := func(v string) *string { return &v }
	// Twice on one connection: the second count must not include the first.
	for i := range 2 {
		res, err := s.Execute(t.Context(), "insert into customers values ($1, $2, $3) returning id, name",
			[]*string{str(fmt.Sprint(5000 + i)), str("Robert'); drop table customers;--"), nil})
		if err != nil {
			t.Fatal(err)
		}
		if res.RowsAffected != 1 || len(res.Returning.Rows) != 1 {
			t.Fatalf("got %+v", res)
		}
	}
	if res, err := s.Execute(t.Context(), "delete from customers where id >= 5000", nil); err != nil || res.RowsAffected != 2 {
		t.Fatalf("got %+v, %v", res, err)
	}
	if n := admin(t, customersIntact); n != "1000" {
		t.Fatalf("customers has %s rows, want 1000", n)
	}
}

func TestResultCaps(t *testing.T) {
	s := open(t, func(l *Limits) { l.MaxRows = 10; l.MaxBytes = 100_000 })
	res, err := s.Query(t.Context(), "select id from customers order by id", nil)
	if err != nil || len(res.Rows) != 10 || !res.Truncated {
		t.Fatalf("rows: got %d truncated=%v err=%v", len(res.Rows), res.Truncated, err)
	}
	if res, err = s.Query(t.Context(), "select id from customers order by id limit 10", nil); err != nil || res.Truncated {
		t.Fatalf("exactly at the cap must not be truncated: %v %v", res, err)
	}
	if res, err = s.Query(t.Context(), "select repeat('x', 40000) from customers", nil); err != nil || len(res.Rows) != 2 || !res.Truncated {
		t.Fatalf("bytes: got %d err=%v", len(res.Rows), err)
	}
	_, err = s.Query(t.Context(), "select repeat('x', 5000000)", nil)
	wantToolError(t, err, "larger than the result limit")
	// An endless result must stop at the cap, not at the timeout.
	start := time.Now()
	if res, err = s.Query(t.Context(), "with recursive r as (select 1 n union all select n+1 from r) select n from r", nil); err != nil || !res.Truncated {
		t.Fatalf("endless query: %v %v", res, err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("endless query took %s", d)
	}
}

func TestTimeoutCannotBeRaised(t *testing.T) {
	s := open(t, func(l *Limits) { l.Timeout = 300 * time.Millisecond })
	start := time.Now()
	_, err := s.Query(t.Context(), "select set_config('statement_timeout','0',false), pg_sleep(20)", nil)
	wantToolError(t, err, "57014")
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %s", d)
	}
}

func TestNothingLeaksToTheNextCaller(t *testing.T) {
	s := open(t, func(l *Limits) { l.MaxConns = 1 }) // force reuse
	pid := func() any {
		r, err := s.Query(t.Context(), "select pg_backend_pid()", nil)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(r.Rows[0][0])
	}
	before := pid()
	if _, err := s.Query(t.Context(), "select set_config('search_path','evil',false), pg_advisory_lock(42)", nil); err != nil {
		t.Fatal(err)
	}
	if after := pid(); before != after {
		t.Skip("connection was replaced, so there is nothing to leak")
	}
	r, err := s.Query(t.Context(), "select current_setting('search_path'), (select count(*) from pg_locks where locktype='advisory')", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(r.Rows[0]...); strings.Contains(got, "evil") || r.Rows[0][1] != "0" {
		t.Fatalf("leaked: %v", r.Rows[0])
	}
}

func TestCancelStopsTheQueryInPostgres(t *testing.T) {
	s := open(t, func(l *Limits) { l.Timeout = 30 * time.Second })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := s.Query(ctx, "select pg_sleep(25)", nil); done <- err }()
	running := "select count(*)::text from pg_stat_activity where usename='mcp_reader' and state='active' and query like 'fetch%'"
	waitFor(t, func() bool { return admin(t, running) == "1" })
	cancel()
	if err := <-done; err == nil {
		t.Fatal("want an error")
	}
	waitFor(t, func() bool { return admin(t, running) == "0" })
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 50 {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("condition not met within 5s")
}

func TestOpenRefusesOverprivilegedLogins(t *testing.T) {
	refuse := func(name, reader, writer, want string) {
		t.Helper()
		s, err := Open(t.Context(), reader, writer, DefaultLimits(), quiet)
		if err == nil {
			s.Close()
			t.Fatalf("%s: started with an overprivileged login", name)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refuse("superuser", adminURL, "", "is superuser")
	refuse("writer as reader", writerURL, "", "can write to")
	// NOINHERIT membership gives nothing until SET ROLE, so has_*_privilege on the
	// login itself would miss it.
	c, err := pgx.Connect(t.Context(), adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(t.Context(), "grant execute on function lo_unlink(oid) to mcp_reader"); err != nil {
		t.Fatal(err)
	}
	refuse("setup.sql revokes missing", readerURL, "", "can execute lo_unlink")
	if _, err := c.Exec(t.Context(), "revoke execute on function lo_unlink(oid) from mcp_reader; grant create on database mcp_test to mcp_reader"); err != nil {
		t.Fatal(err)
	}
	refuse("may create schemas", readerURL, "", "can create schemas")
	if _, err := c.Exec(t.Context(), "revoke create on database mcp_test from mcp_reader; drop role if exists mcp_bad; create role mcp_bad login noinherit password 'test'; grant mcp_writer to mcp_bad"); err != nil {
		t.Fatal(err)
	}
	refuse("noinherit member", withUser(readerURL, "mcp_bad", "mcp_test"), "", "can write to")
}

func TestToolsEndToEnd(t *testing.T) {
	s := open(t, nil)
	call := func(name, args string) string {
		t.Helper()
		for _, tool := range s.Tools() {
			if tool.Name == name {
				out, err := tool.Handler(t.Context(), []byte(args))
				if err != nil {
					return "error: " + err.Error()
				}
				b, err := json.Marshal(out)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
		}
		t.Fatalf("no tool %s", name)
		return ""
	}
	for _, tc := range []struct{ tool, args, want string }{
		{"list_tables", `{}`, `"people who buy"`},
		{"describe_table", `{"table":"orders"}`, `REFERENCES customers(id) ON DELETE CASCADE`},
		{"describe_table", `{"table":"secrets"}`, `error: no readable table`},
		{"query", `{"sql":"select id, big, note from customers where id = $1","params":[1]}`, `[1,"9007199254740993",{"a":1}]`},
		{"query", `{"sql":"select $1::text is null, $2::bool, $3::numeric","params":[null,true,1.10]}`, `[true,true,"1.10"]`},
		{"query", `{"sql":"select 'NaN'::float8, 1.5::float8"}`, `["NaN",1.5]`},
		{"query", `{"sql":"select nme from customers"}`, `at character 8`},
		{"query", `{"sql":"select 1","params":[{"a":1}]}`, `error: params[0]`},
		{"query", `{"sql":"select 1","sqll":"x"}`, `error: invalid arguments`},
		{"query", `{}`, `error: sql is required`},
	} {
		if got := call(tc.tool, tc.args); !strings.Contains(got, tc.want) {
			t.Errorf("%s %s\n got %s\nwant %s", tc.tool, tc.args, got, tc.want)
		}
	}
	if got := call("list_tables", `{}`); strings.Contains(got, "secrets") {
		t.Error("list_tables shows a table the reader cannot read")
	}
}
