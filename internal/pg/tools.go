package pg

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"

	"github.com/aman99dex/postgres-mcp-raw/internal/mcp"
)

const (
	ScopeRead  = "db:read"
	ScopeWrite = "db:write"
)

const resultSchema = `{"type":"object","properties":{` +
	`"columns":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"type":{"type":"string"}},"required":["name","type"]}},` +
	`"rows":{"type":"array","items":{"type":"array"}},"truncated":{"type":"boolean"}},"required":["columns","rows","truncated"]}`

const sqlSchema = `{"type":"object","properties":{` +
	`"sql":{"type":"string","description":"One SQL statement. Use $1, $2 for values."},` +
	`"params":{"type":"array","items":{"type":["string","number","boolean","null"]},"description":"Values for $1, $2, ..."}},` +
	`"required":["sql"],"additionalProperties":false}`

// Tools returns the tools this store supports. execute exists only when a writer
// login is configured.
func (s *Store) Tools() []mcp.Tool {
	readOnly := map[string]any{"readOnlyHint": true, "openWorldHint": false}
	tools := []mcp.Tool{
		{
			Name: "list_tables", Title: "List tables", Scope: ScopeRead, Annotations: readOnly,
			Description:  "List the tables and views you can read, with estimated row counts.",
			InputSchema:  jsontext.Value(`{"type":"object","additionalProperties":false}`),
			OutputSchema: jsontext.Value(resultSchema),
			Handler: func(ctx context.Context, args jsontext.Value) (any, error) {
				if err := decode(args, &struct{}{}); err != nil {
					return nil, err
				}
				return s.Query(ctx, listTablesSQL, nil)
			},
		},
		{
			Name: "describe_table", Title: "Describe a table", Scope: ScopeRead, Annotations: readOnly,
			Description: "Show a table's columns, constraints and indexes.",
			InputSchema: jsontext.Value(`{"type":"object","properties":{"schema":{"type":"string","default":"public"},` +
				`"table":{"type":"string"}},"required":["table"],"additionalProperties":false}`),
			OutputSchema: jsontext.Value(resultSchema),
			Handler: func(ctx context.Context, args jsontext.Value) (any, error) {
				in := struct {
					Schema string `json:"schema"`
					Table  string `json:"table"`
				}{Schema: "public"}
				if err := decode(args, &in); err != nil {
					return nil, err
				}
				res, err := s.Query(ctx, describeTableSQL, []*string{&in.Schema, &in.Table})
				if err == nil && len(res.Rows) == 0 {
					return nil, toolErrorf("no readable table %s.%s; call list_tables to see what exists", in.Schema, in.Table)
				}
				return res, err
			},
		},
		{
			Name: "query", Title: "Run a read-only query", Scope: ScopeRead, Annotations: readOnly,
			Description:  "Run one SELECT, VALUES or WITH statement. Results are capped; truncated is true when rows were left out.",
			InputSchema:  jsontext.Value(sqlSchema),
			OutputSchema: jsontext.Value(resultSchema),
			Handler: func(ctx context.Context, args jsontext.Value) (any, error) {
				sql, params, err := decodeSQL(args)
				if err != nil {
					return nil, err
				}
				return s.Query(ctx, sql, params)
			},
		},
	}
	if s.writer == nil {
		return tools
	}
	return append(tools, mcp.Tool{
		Name: "execute", Title: "Change rows", Scope: ScopeWrite,
		Annotations: map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false},
		Description: "Run one INSERT, UPDATE, DELETE or MERGE and commit it. A statement that changes too many rows is rolled back.",
		InputSchema: jsontext.Value(sqlSchema),
		OutputSchema: jsontext.Value(`{"type":"object","properties":{"rowsAffected":{"type":"integer"},"returning":` + resultSchema +
			`},"required":["rowsAffected"]}`),
		Handler: func(ctx context.Context, args jsontext.Value) (any, error) {
			sql, params, err := decodeSQL(args)
			if err != nil {
				return nil, err
			}
			return s.Execute(ctx, sql, params)
		},
	})
}

func decode(args jsontext.Value, into any) error {
	if err := json.Unmarshal(args, into, json.RejectUnknownMembers(true)); err != nil {
		return toolErrorf("invalid arguments: %v", err)
	}
	return nil
}

func decodeSQL(args jsontext.Value) (string, []*string, error) {
	var in struct {
		SQL    string           `json:"sql"`
		Params []jsontext.Value `json:"params"`
	}
	if err := decode(args, &in); err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(in.SQL) == "" {
		return "", nil, toolErrorf("sql is required")
	}
	// Values travel as text and Postgres parses them as the type it inferred for
	// each placeholder, so no precision is lost here.
	params := make([]*string, len(in.Params))
	for i, p := range in.Params {
		switch p.Kind() {
		case 'n':
		case '"':
			var v string
			if err := json.Unmarshal(p, &v); err != nil {
				return "", nil, toolErrorf("params[%d]: %v", i, err)
			}
			params[i] = &v
		case '0', 't', 'f':
			v := string(p)
			params[i] = &v
		default:
			return "", nil, toolErrorf("params[%d] must be a string, number, boolean or null", i)
		}
	}
	return in.SQL, params, nil
}

const listTablesSQL = `
select n.nspname as schema, c.relname as name,
       case c.relkind when 'v' then 'view' when 'm' then 'materialized view' when 'f' then 'foreign table' else 'table' end as kind,
       nullif(c.reltuples, -1)::bigint as estimated_rows,
       obj_description(c.oid, 'pg_class') as comment
from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r','p','v','m','f') and not c.relispartition
  and n.nspname not in ('pg_catalog','information_schema')
  and has_schema_privilege(n.oid, 'USAGE') and has_any_column_privilege(c.oid, 'SELECT')
order by 1, 2`

const describeTableSQL = `
with t as (
  select c.oid from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace
  where n.nspname = $1 and c.relname = $2 and c.relkind in ('r','p','v','m','f')
    and has_schema_privilege(n.oid, 'USAGE') and has_any_column_privilege(c.oid, 'SELECT'))
select kind, name, definition, comment from (
  select 1 as o, a.attnum::int as i, 'column' as kind, a.attname::text as name,
         format_type(a.atttypid, a.atttypmod) || case when a.attnotnull then ' not null' else '' end
           || coalesce(' default ' || pg_get_expr(d.adbin, d.adrelid), '') as definition,
         col_description(a.attrelid, a.attnum) as comment
  from t join pg_catalog.pg_attribute a on a.attrelid = t.oid and a.attnum > 0 and not a.attisdropped
         left join pg_catalog.pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
  union all
  select 2, 0, 'constraint', k.conname, pg_get_constraintdef(k.oid), null
  from t join pg_catalog.pg_constraint k on k.conrelid = t.oid where k.contype <> 'n'
  union all
  select 3, 0, 'index', x.indexrelid::regclass::text, pg_get_indexdef(x.indexrelid), null
  from t join pg_catalog.pg_index x on x.indrelid = t.oid
) q order by o, i, name`
