-- taintwall tables for Postgres. Run once, or call migrate(sql) from taintwall/postgres.
-- Every statement is safe to run again.

create table if not exists taintwall_approvals (
  id text primary key,
  run_id text not null,
  requester text not null,
  agent text not null,
  tool text not null,
  args jsonb,
  call_hash text not null,
  summary text not null,
  level text not null,
  tainted boolean not null default false,
  injection jsonb,
  status text not null check (status in ('pending', 'running', 'executed', 'denied', 'expired', 'failed', 'unknown')),
  created_at bigint not null,
  decided_at bigint,
  decided_by text,
  result jsonb,
  error text
);
create index if not exists taintwall_approvals_pending on taintwall_approvals (status, call_hash, created_at);
-- Before the unique index: an older version could leave two pending rows for one call and requester. Keep the newest.
update taintwall_approvals a set status = 'expired' where a.status = 'pending' and exists (
  select 1 from taintwall_approvals b where b.status = 'pending' and b.call_hash = a.call_hash and b.requester = a.requester
    and (b.created_at > a.created_at or (b.created_at = a.created_at and b.id > a.id)));
create unique index if not exists taintwall_approvals_one_pending on taintwall_approvals (call_hash, requester) where status = 'pending';

create table if not exists taintwall_rate_events (
  id bigserial primary key,
  bucket text not null,
  at bigint not null
);
create index if not exists taintwall_rate_events_bucket on taintwall_rate_events (bucket, at);

create table if not exists taintwall_egress (
  day text not null,
  kind text not null,
  count bigint not null default 0,
  tokens bigint not null default 0,
  primary key (day, kind)
);

create table if not exists taintwall_state (
  name text primary key,
  value text not null
);

create table if not exists taintwall_devices (
  id text primary key,
  name text not null,
  public_jwk jsonb not null,
  approve_jwk jsonb,
  created_at bigint not null,
  revoked_at bigint
);

create table if not exists taintwall_seen_requests (
  key text primary key,
  at bigint not null
);
create index if not exists taintwall_seen_requests_at on taintwall_seen_requests (at);

-- The audit chain (new after 0.4.0; only written with the guard's auditChain option). entry is the exact JSON that was
-- hashed. seq is the primary key, so two servers can never both add the same place in the chain. at and hash are
-- copies for queries; they are not verified.
create table if not exists taintwall_audit (
  seq bigint primary key,
  at bigint not null,
  hash text not null,
  entry text not null
);
