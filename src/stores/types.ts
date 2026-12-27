// What taintwall needs to keep between calls. Use memoryStores() for tests and single-process apps, postgresStores()
// for anything that runs on more than one server, or write your own against these interfaces.
import type { AuditEvent, InjectionScore, Level } from "../types.js";

export type ApprovalStatus = "pending" | "running" | "executed" | "denied" | "expired" | "failed" | "unknown";

export interface ApprovalRecord {
  id: string;
  runId: string;
  requester: string;
  agent: string;
  tool: string;
  args: unknown;
  /** Hash of the exact tool and arguments. An approval answer must carry the same hash. */
  callHash: string;
  summary: string;
  level: Level;
  tainted: boolean;
  injection: InjectionScore | null;
  status: ApprovalStatus;
  createdAt: number;
  decidedAt: number | null;
  decidedBy: string | null;
  result: unknown;
  error: string | null;
}

export interface ApprovalStore {
  /** Adds a record. Returns false (and adds nothing) if a pending record with the same callHash and requester exists. */
  insert(rec: ApprovalRecord): Promise<boolean>;
  get(id: string): Promise<ApprovalRecord | null>;
  /** A pending record for this requester with this hash, created at or after `since`, or null. */
  findPending(callHash: string, since: number, requester: string): Promise<ApprovalRecord | null>;
  /** Pending records created at or after `since`, for one requester or (without one) for everyone. */
  countPending(since: number, requester?: string): Promise<number>;
  /** Keep the worst of what a reused card has seen: tainted if either was, the higher injection score. */
  mergeRisk(id: string, tainted: boolean, injection: InjectionScore | null): Promise<void>;
  /** Moves a record from one of `from` to `to` in one step, only if it was created at or after `createdSince` (when
   *  given). Returns the updated record, or null if it was not in one of those states. This is what makes an approval
   *  run at most once. */
  transition(id: string, from: ApprovalStatus[], to: ApprovalStatus, patch?: Partial<Pick<ApprovalRecord, "decidedAt" | "decidedBy" | "result" | "error">>, createdSince?: number): Promise<ApprovalRecord | null>;
  /** Marks pending records created before `before` as expired. */
  expire(before: number): Promise<number>;
  /** Marks every pending record as expired (kill switch). */
  expireAll(): Promise<number>;
  /** Marks running records decided before `before` as unknown (they may or may not have happened). */
  markStuck(before: number): Promise<ApprovalRecord[]>;
  list(status: ApprovalStatus, limit?: number): Promise<ApprovalRecord[]>;
}

export interface RateStore {
  /** Counts one event in each bucket, then returns the name of the first bucket now over its limit (its events from
   *  this call are removed again), or null. Parallel calls may over-refuse under a race, never over-admit. */
  take(buckets: { name: string; limit: number; windowMs: number }[], now: number): Promise<string | null>;
}

export interface EgressStore {
  add(day: string, kind: string, count: number, tokens: number): Promise<void>;
  report(sinceDay: string): Promise<{ day: string; kind: string; count: number; tokens: number }[]>;
}

export interface KillStore {
  isKilled(): Promise<boolean>;
  setKilled(killed: boolean): Promise<void>;
}

export interface DeviceRecord {
  id: string;
  name: string;
  /** Public key for ordinary signed requests (JWK: EC P-256 or Ed25519). */
  publicJwk: JsonWebKey;
  /** Separate key that can sign approvals (on a phone, one that needs a fingerprint). Null: this device cannot approve. */
  approveJwk: JsonWebKey | null;
  createdAt: number;
  revokedAt: number | null;
}

export interface DeviceStore {
  /** Adds a device. With replaceRevoked, a revoked device with the same id is replaced. Returns false (and changes
   *  nothing) if the id is taken. */
  insert(device: DeviceRecord, replaceRevoked?: boolean): Promise<boolean>;
  get(id: string): Promise<DeviceRecord | null>;
  revoke(id: string, at: number): Promise<boolean>;
  revokeAll(at: number): Promise<number>;
  /** Remembers a signed request. Returns false if it was seen before (a replay). */
  remember(key: string, at: number): Promise<boolean>;
  /** Forgets remembered requests older than `before`. */
  forgetBefore(before: number): Promise<void>;
}

/** Holds the audit chain (only used with the guard's `auditChain` option). One chain per store. */
export interface AuditStore {
  /** Default chain id for this store (hashed into the first entry's prev), e.g. its file path or table name. */
  readonly chainId?: string;
  /** Appends one entry at the end of the chain. `seal` gets the last entry's hash (null when the chain is empty) and
   *  the next seq, and returns the entry to keep. Reading the end and writing the new entry must be one step, even
   *  with many writers, or the chain forks. Throws if it cannot add the entry. */
  append(seal: (prev: string | null, seq: number) => AuditEvent): Promise<AuditEvent>;
  /** Every entry, oldest first. An entry that cannot be read back (a line that is not JSON) is null, so
   *  verifyAuditChain points at it. */
  list(): Promise<(AuditEvent | null)[]>;
}

export interface Stores {
  approvals: ApprovalStore;
  rate: RateStore;
  egress: EgressStore;
  kill: KillStore;
  devices: DeviceStore;
  /** Optional, so stores written before 0.5 still fit. */
  audit?: AuditStore;
}
