// Postgres stores. Works with node-postgres (`new pg.Pool()`), PGlite, or anything with
// `query(text, params) => Promise<{ rows }>`. Run migrate(sql) once to create the tables (same as schema.sql).
//
//   import { Pool } from "pg";
//   import { postgresStores, migrate } from "taintwall/postgres";
//   const sql = new Pool({ connectionString: process.env.DATABASE_URL });
//   await migrate(sql);
//   const guard = createGuard({ stores: postgresStores(sql), ... });
import { parseAuditLine } from "../audit-chain.js";
import type { AuditEvent } from "../types.js";
import type { ApprovalRecord, ApprovalStatus, ApprovalStore, AuditStore, DeviceRecord, DeviceStore, EgressStore, KillStore, RateStore, Stores } from "./types.js";

export interface SqlClient {
  query(text: string, params?: unknown[]): Promise<{ rows: any[] }>;
}

export const SCHEMA = `-- taintwall tables for Postgres. Run once, or call migrate(sql) from taintwall/postgres.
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
`;

export async function migrate(sql: SqlClient): Promise<void> {
  const statements = SCHEMA.replace(/--[^\n]*/g, "").split(";").map((x) => x.trim()).filter(Boolean);
  for (let i = 0; i < statements.length; i++) {
    try {
      await sql.query(statements[i]!);
    } catch (e) {
      // During a rolling deploy an older server can add a duplicate between the clean-up and the unique index: clean up
      // once more and retry the index.
      if (!/taintwall_approvals_one_pending/.test(statements[i]!)) throw e;
      await sql.query(statements[i - 1]!);
      await sql.query(statements[i]!);
    }
  }
}

const num = (v: unknown) => (v === null || v === undefined ? null : Number(v));
// node-postgres and PGlite already parse jsonb: never parse again (a stored string result would break or change).
const json = (v: unknown): any => (v === undefined ? null : v);

function row(r: any): ApprovalRecord {
  return {
    id: r.id, runId: r.run_id, requester: r.requester, agent: r.agent, tool: r.tool, args: json(r.args), callHash: r.call_hash,
    summary: r.summary, level: r.level, tainted: !!r.tainted, injection: json(r.injection), status: r.status,
    createdAt: Number(r.created_at), decidedAt: num(r.decided_at), decidedBy: r.decided_by ?? null, result: json(r.result), error: r.error ?? null,
  };
}

export class PgApprovalStore implements ApprovalStore {
  constructor(private readonly sql: SqlClient) {}
  async insert(a: ApprovalRecord) {
    // The partial unique index on pending (call_hash, requester) makes this atomic across servers.
    const r = await this.sql.query(
      `insert into taintwall_approvals (id, run_id, requester, agent, tool, args, call_hash, summary, level, tainted, injection, status, created_at, decided_at, decided_by, result, error)
       values ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15,$16::jsonb,$17) on conflict do nothing returning id`,
      [a.id, a.runId, a.requester, a.agent, a.tool, JSON.stringify(a.args ?? null), a.callHash, a.summary, a.level, a.tainted,
        a.injection ? JSON.stringify(a.injection) : null, a.status, a.createdAt, a.decidedAt, a.decidedBy, a.result === null ? null : JSON.stringify(a.result), a.error]);
    return r.rows.length > 0;
  }
  async get(id: string) {
    const r = await this.sql.query(`select * from taintwall_approvals where id = $1`, [id]);
    return r.rows[0] ? row(r.rows[0]) : null;
  }
  async findPending(hash: string, since: number, requester: string) {
    const r = await this.sql.query(`select * from taintwall_approvals where status = 'pending' and call_hash = $1 and requester = $3 and created_at >= $2 order by created_at limit 1`, [hash, since, requester]);
    return r.rows[0] ? row(r.rows[0]) : null;
  }
  async countPending(since: number, requester?: string) {
    const r = await this.sql.query(`select count(*)::int as n from taintwall_approvals where status = 'pending' and created_at >= $1 and ($2::text is null or requester = $2::text)`, [since, requester ?? null]);
    return Number(r.rows[0]?.n ?? 0);
  }
  async mergeRisk(id: string, tainted: boolean, injection: ApprovalRecord["injection"]) {
    await this.sql.query(
      `update taintwall_approvals set tainted = tainted or $2,
         injection = case when $3::jsonb is not null and ($3::jsonb->>'score')::float8 > coalesce((injection->>'score')::float8, -1) then $3::jsonb else injection end
       where id = $1`, [id, tainted, injection ? JSON.stringify(injection) : null]);
  }
  async transition(id: string, from: ApprovalStatus[], to: ApprovalStatus, patch: Partial<ApprovalRecord> = {}, createdSince?: number) {
    const r = await this.sql.query(
      `update taintwall_approvals set status = $3,
         decided_at = coalesce($4, decided_at), decided_by = coalesce($5, decided_by),
         result = case when $6::boolean then $7::jsonb else result end, error = coalesce($8, error)
       where id = $1 and status = any($2::text[]) and ($9::bigint is null or created_at >= $9::bigint) returning *`,
      [id, from, to, patch.decidedAt ?? null, patch.decidedBy ?? null, "result" in patch, "result" in patch ? JSON.stringify(patch.result ?? null) : null, patch.error ?? null, createdSince ?? null]);
    return r.rows[0] ? row(r.rows[0]) : null;
  }
  async expire(before: number) {
    const r = await this.sql.query(`update taintwall_approvals set status = 'expired' where status = 'pending' and created_at < $1 returning id`, [before]);
    return r.rows.length;
  }
  async expireAll() {
    const r = await this.sql.query(`update taintwall_approvals set status = 'expired' where status = 'pending' returning id`);
    return r.rows.length;
  }
  async markStuck(before: number) {
    const r = await this.sql.query(`update taintwall_approvals set status = 'unknown' where status = 'running' and coalesce(decided_at, 0) < $1 returning *`, [before]);
    return r.rows.map(row);
  }
  async list(status: ApprovalStatus, limit = 100) {
    const r = await this.sql.query(`select * from taintwall_approvals where status = $1 order by created_at limit $2`, [status, limit]);
    return r.rows.map(row);
  }
}

export class PgRateStore implements RateStore {
  constructor(private readonly sql: SqlClient) {}
  // Insert first, then count: parallel calls can each see the others' rows, so the limit can only over-refuse under a
  // race, never over-admit. An over-limit call removes its own rows.
  async take(buckets: { name: string; limit: number; windowMs: number }[], now: number) {
    const mine: number[] = [];
    for (const b of buckets) {
      const r = await this.sql.query(`insert into taintwall_rate_events (bucket, at) values ($1, $2) returning id`, [b.name, now]);
      mine.push(Number(r.rows[0].id));
    }
    for (const b of buckets) {
      const r = await this.sql.query(`select count(*)::int as n from taintwall_rate_events where bucket = $1 and at > $2`, [b.name, now - b.windowMs]);
      if (Number(r.rows[0]?.n ?? 0) > b.limit) {
        await this.sql.query(`delete from taintwall_rate_events where id = any($1::bigint[])`, [mine]);
        return b.name;
      }
    }
    if (Math.random() < 0.02) await this.sql.query(`delete from taintwall_rate_events where at < $1`, [now - 2 * 86_400_000]).catch(() => {});
    return null;
  }
}

export class PgEgressStore implements EgressStore {
  constructor(private readonly sql: SqlClient) {}
  async add(day: string, kind: string, count: number, tokens: number) {
    await this.sql.query(
      `insert into taintwall_egress (day, kind, count, tokens) values ($1, $2, $3, $4)
       on conflict (day, kind) do update set count = taintwall_egress.count + excluded.count, tokens = taintwall_egress.tokens + excluded.tokens`,
      [day, kind, count, tokens]);
  }
  async report(sinceDay: string) {
    const r = await this.sql.query(`select day, kind, count, tokens from taintwall_egress where day >= $1 order by day desc, kind`, [sinceDay]);
    return r.rows.map((x) => ({ day: String(x.day), kind: String(x.kind), count: Number(x.count), tokens: Number(x.tokens) }));
  }
}

export class PgKillStore implements KillStore {
  constructor(private readonly sql: SqlClient) {}
  async isKilled() {
    const r = await this.sql.query(`select value from taintwall_state where name = 'killed'`);
    return r.rows[0]?.value === "true";
  }
  async setKilled(k: boolean) {
    await this.sql.query(`insert into taintwall_state (name, value) values ('killed', $1) on conflict (name) do update set value = excluded.value`, [String(k)]);
  }
}

function deviceRow(r: any): DeviceRecord {
  return { id: r.id, name: r.name, publicJwk: json(r.public_jwk), approveJwk: json(r.approve_jwk), createdAt: Number(r.created_at), revokedAt: num(r.revoked_at) };
}

export class PgDeviceStore implements DeviceStore {
  constructor(private readonly sql: SqlClient) {}
  async insert(d: DeviceRecord, replaceRevoked = false) {
    const r = await this.sql.query(
      `insert into taintwall_devices (id, name, public_jwk, approve_jwk, created_at, revoked_at) values ($1, $2, $3::jsonb, $4::jsonb, $5, $6)
       on conflict (id) do update set name = excluded.name, public_jwk = excluded.public_jwk, approve_jwk = excluded.approve_jwk,
         created_at = excluded.created_at, revoked_at = null where taintwall_devices.revoked_at is not null and $7::boolean returning id`,
      [d.id, d.name, JSON.stringify(d.publicJwk), d.approveJwk ? JSON.stringify(d.approveJwk) : null, d.createdAt, d.revokedAt, replaceRevoked]);
    return r.rows.length > 0;
  }
  async get(id: string) {
    const r = await this.sql.query(`select * from taintwall_devices where id = $1`, [id]);
    return r.rows[0] ? deviceRow(r.rows[0]) : null;
  }
  async revoke(id: string, at: number) {
    const r = await this.sql.query(`update taintwall_devices set revoked_at = $2 where id = $1 and revoked_at is null returning id`, [id, at]);
    return r.rows.length > 0;
  }
  async revokeAll(at: number) {
    const r = await this.sql.query(`update taintwall_devices set revoked_at = $1 where revoked_at is null returning id`, [at]);
    return r.rows.length;
  }
  async remember(key: string, at: number) {
    const r = await this.sql.query(`insert into taintwall_seen_requests (key, at) values ($1, $2) on conflict do nothing returning key`, [key, at]);
    return r.rows.length > 0;
  }
  async forgetBefore(before: number) {
    await this.sql.query(`delete from taintwall_seen_requests where at < $1`, [before]);
  }
}

export class PgAuditStore implements AuditStore {
  readonly chainId = "postgres:taintwall_audit";
  /** Appends from this process run one at a time, so it never races itself. */
  private queue: Promise<unknown> = Promise.resolve();
  constructor(private readonly sql: SqlClient) {}

  // Read the end, then insert at seq + 1 with "on conflict do nothing". If another server took that seq first, nothing
  // is written and we read the new end and try again. Rows are never updated, so an entry's prev is always the hash
  // of the row before it. One statement at a time, so this works through a pool (no transaction needed).
  // prev comes from the stored entry JSON (what is verified), never from the `hash` and `at` columns, which are
  // convenience copies for queries and are not checked.
  append(seal: (prev: string | null, seq: number) => AuditEvent): Promise<AuditEvent> {
    const run = this.queue.then(() => this.appendNow(seal));
    this.queue = run.catch(() => {});
    return run;
  }

  private async appendNow(seal: (prev: string | null, seq: number) => AuditEvent): Promise<AuditEvent> {
    for (let attempt = 0; attempt < 100; attempt++) {
      const r = await this.sql.query(`select seq, entry from taintwall_audit order by seq desc limit 1`);
      let prev: string | null = null, seq = 0;
      if (r.rows[0]) {
        const last = parseAuditLine(String(r.rows[0].entry));
        if (!last || typeof last.hash !== "string" || last.seq !== Number(r.rows[0].seq)) throw new Error("taintwall: the last audit entry in taintwall_audit is damaged; fix it before adding more");
        prev = last.hash; seq = last.seq + 1;
      }
      const e = seal(prev, seq);
      const ins = await this.sql.query(`insert into taintwall_audit (seq, at, hash, entry) values ($1, $2, $3, $4) on conflict (seq) do nothing returning seq`,
        [e.seq, e.at, e.hash, JSON.stringify(e)]);
      if (ins.rows.length > 0) return e;
      await new Promise((res) => setTimeout(res, Math.random() * Math.min(50, 2 ** attempt)));
    }
    throw new Error("taintwall: could not add to the audit chain (too many parallel writers)");
  }

  async list() {
    const r = await this.sql.query(`select entry from taintwall_audit order by seq`);
    return r.rows.map((x) => parseAuditLine(String(x.entry)));
  }
}

export function postgresStores(sql: SqlClient): Stores {
  return { approvals: new PgApprovalStore(sql), rate: new PgRateStore(sql), egress: new PgEgressStore(sql), kill: new PgKillStore(sql), devices: new PgDeviceStore(sql), audit: new PgAuditStore(sql) };
}
