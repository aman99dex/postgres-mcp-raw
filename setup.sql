-- Creates the two logins the server uses. Run once per database as an admin:
--   psql -v reader_password=... -v writer_password=... -v schema=public -f setup.sql
--
-- It also revokes a few defaults that every Postgres role gets through PUBLIC.
-- Those revokes affect other non-superuser roles in this database: read them first.
\set ON_ERROR_STOP on
begin;

create role mcp_reader login noinherit connection limit 20 password :'reader_password';
create role mcp_writer login noinherit connection limit 20 password :'writer_password';

grant usage on schema :"schema" to mcp_reader, mcp_writer;
grant select on all tables in schema :"schema" to mcp_reader;
grant select, insert, update, delete on all tables in schema :"schema" to mcp_writer;
grant usage on all sequences in schema :"schema" to mcp_writer;

-- Only a superuser may change temp_file_limit, so a query cannot raise it again.
alter role mcp_reader set temp_file_limit = '256MB';
alter role mcp_writer set temp_file_limit = '256MB';

-- Every caller with the same scope shares one login. Without these revokes one
-- caller's SQL could read another's running queries, or kill its connection.
-- Large objects and logical messages write data that no table grant covers and
-- that the changed-rows cap cannot see. The server checks this list at startup.
revoke select on pg_stat_activity from public;
do $$ declare f regprocedure; begin
  for f in select oid from pg_proc where pronamespace = 'pg_catalog'::regnamespace and (
      proname in ('pg_stat_get_activity', 'pg_terminate_backend', 'pg_cancel_backend', 'pg_logical_emit_message', 'lowrite')
      or proname like 'pg\_stat\_get\_backend\_%' or proname like 'lo\_%')
  loop execute format('revoke execute on function %s from public', f); end loop;
end $$;

-- Temp tables are searched before real ones, so they could shadow a real table.
do $$ begin execute format('revoke temporary on database %I from public', current_database()); end $$;
revoke create on schema public from public;

commit;
