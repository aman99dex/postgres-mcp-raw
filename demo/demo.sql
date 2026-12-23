create table customers (
  id int generated always as identity primary key,
  name text not null, email text not null unique, created_at timestamptz not null default '2026-01-01');
create table invoices (
  id int generated always as identity primary key,
  customer_id int not null references customers on delete cascade,
  amount numeric(12,2) not null check (amount > 0),
  status text not null default 'open' check (status in ('open','paid','void')), due_on date not null);
create index on invoices (customer_id);
comment on table invoices is 'one row per invoice sent';
insert into customers (name, email) select 'Customer '||g, 'c'||g||'@example.test' from generate_series(1,50) g;
insert into invoices (customer_id, amount, status, due_on)
  select 1 + g % 50, 100 + g, case when g % 3 = 0 then 'paid' else 'open' end, date '2026-01-01' + g from generate_series(1,2000) g;
analyze;
