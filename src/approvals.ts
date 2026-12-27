// Approvals. A critical call never runs inside the agent loop: it becomes a request, a person sees it on a screen you
// build (phone, Slack, web), and the stored call runs only after a valid answer for that exact call. Ported from Nat.
//
// The answer is bound to the exact action: it carries the hash of the tool and arguments, and the approver's proof
// signs that hash. If the arguments change after the person looked, the hash no longer matches and nothing runs. The
// call that runs is the stored one, so the model cannot change it between the card and the approval.
import { createHmac, createPublicKey, hkdfSync, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from "node:crypto";
import type { ApprovalRecord, ApprovalStore } from "./stores/types.js";
import type { AuditSink, InjectionScore, Level, Run, ToolCall } from "./types.js";
import { redactDeep, redactText } from "./redact.js";
import { callHash, MINUTE, randomId, safeEqual, ToolStoppedError, ToolTimeoutError } from "./util.js";

/** Longest approval card text. Anything longer is cut with a visible marker. */
export const MAX_SUMMARY = 2000;
const cutSummary = (t: string) => (t.length <= MAX_SUMMARY ? t : `${t.slice(0, MAX_SUMMARY)} [+${t.length - MAX_SUMMARY} more characters not shown: open the full request before approving]`);

/** What the approval screen sends back. */
export interface ApprovalAnswer {
  approvalId: string;
  /** Must equal the request's callHash. */
  callHash: string;
  approve: boolean;
  /** Who approved (a user or device id). */
  approver: string;
  /** When the person decided (ms since epoch). */
  at: number;
  /** The approver's proof: a signature, an HMAC, or one proof per approver name for allOf(). */
  proof: string | Record<string, string>;
}

/** The exact text an approver signs. */
export function canonicalAnswer(a: Omit<ApprovalAnswer, "proof">): string {
  return ["taintwall-approval-v1", a.approvalId, a.callHash, a.approve ? "approve" : "deny", a.approver, String(a.at)].join("\n");
}

/** The plug-in point for checking who approved. Bring your own: a fingerprint-bound device key, a Slack signature,
 *  a voice check, or several at once with allOf(). */
export interface Approver {
  readonly name: string;
  /** True for allOf/anyOf: they receive the whole proof object and hand each approver its own part. */
  readonly composite?: boolean;
  verify(answer: ApprovalAnswer & { proof: string }, request: ApprovalRecord): boolean | Promise<boolean>;
}

const proofFor = (answer: ApprovalAnswer, name: string): string | null =>
  typeof answer.proof === "string" ? answer.proof : typeof answer.proof?.[name] === "string" ? answer.proof[name]! : null;

/** Every approver must agree (for example a device signature and a voice check). Each reads proof[its name]. */
export function allOf(...approvers: Approver[]): Approver {
  if (!approvers.length) throw new Error("allOf needs at least one approver");
  return {
    name: `allOf(${approvers.map((a) => a.name).join(",")})`,
    composite: true,
    async verify(answer, request) {
      for (const a of approvers) {
        const p = proofFor(answer as ApprovalAnswer, a.name);
        if (p === null || !(await a.verify({ ...answer, proof: p }, request))) return false;
      }
      return true;
    },
  };
}

/** Any one approver is enough (for example the phone or the Mac). */
export function anyOf(...approvers: Approver[]): Approver {
  if (!approvers.length) throw new Error("anyOf needs at least one approver");
  return {
    name: `anyOf(${approvers.map((a) => a.name).join(",")})`,
    composite: true,
    async verify(answer, request) {
      for (const a of approvers) {
        const p = proofFor(answer as ApprovalAnswer, a.name);
        if (p !== null && (await Promise.resolve().then(() => a.verify({ ...answer, proof: p }, request)).catch(() => false))) return true;
      }
      return false;
    },
  };
}

/** A shared secret per approver (simple setups: a server-side Slack handler that has already checked the user). */
export function hmacApprover(secrets: Record<string, string | Buffer> | string | Buffer, name = "hmac"): Approver {
  const lookup = (who: string) => (typeof secrets === "string" || Buffer.isBuffer(secrets) ? secrets : Object.prototype.hasOwnProperty.call(secrets, who) ? secrets[who] : undefined);
  return {
    name,
    verify(answer) {
      const secret = lookup(answer.approver);
      if (!secret || secret.length < 16) return false;   // string characters or Buffer bytes
      return safeEqual(signAnswerHmac(answer, secret), answer.proof);
    },
  };
}

export function signAnswerHmac(answer: Omit<ApprovalAnswer, "proof">, secret: string | Buffer): string {
  return createHmac("sha256", secret).update(canonicalAnswer(answer)).digest("base64url");
}

type KeyLike = JsonWebKey | KeyObject | string;
const toPublicKey = (k: KeyLike): KeyObject =>
  typeof k === "string" ? createPublicKey(k) : "type" in (k as KeyObject) && typeof (k as KeyObject).export === "function" ? (k as KeyObject) : createPublicKey({ key: k as import("node:crypto").JsonWebKey, format: "jwk" });

/** Verifies an Ed25519 or ECDSA P-256 signature over the answer. ECDSA accepts both raw (r||s, what WebCrypto makes)
 *  and DER encodings. */
export function verifySignature(publicKey: KeyLike, data: string, signatureB64url: string): boolean {
  try {
    const key = toPublicKey(publicKey);
    const sig = Buffer.from(signatureB64url, "base64url");
    if (key.asymmetricKeyType === "ed25519") return cryptoVerify(null, Buffer.from(data), key, sig);
    if (key.asymmetricKeyType === "ec") {
      if (cryptoVerify("sha256", Buffer.from(data), { key, dsaEncoding: "ieee-p1363" }, sig)) return true;
      return cryptoVerify("sha256", Buffer.from(data), { key, dsaEncoding: "der" }, sig);
    }
    return false;
  } catch { return false; }
}

/** Public-key signatures: `keys(approver)` returns that approver's public key, or null. */
export function signatureApprover(keys: (approver: string) => KeyLike | null | undefined | Promise<KeyLike | null | undefined>, name = "signature"): Approver {
  return {
    name,
    async verify(answer) {
      const k = await keys(answer.approver);
      return !!k && verifySignature(k, canonicalAnswer(answer), answer.proof);
    },
  };
}

/** Signs an answer with a private key (Ed25519 or EC P-256). For tests and server-side approvers; a phone would sign
 *  on the device. */
export function signAnswer(answer: Omit<ApprovalAnswer, "proof">, privateKey: KeyObject): string {
  const data = Buffer.from(canonicalAnswer(answer));
  const sig = privateKey.asymmetricKeyType === "ed25519" ? cryptoSign(null, data, privateKey) : cryptoSign("sha256", data, { key: privateKey, dsaEncoding: "ieee-p1363" });
  return sig.toString("base64url");
}

export interface ApprovalsOptions {
  approver?: Approver;
  /** A request expires after this long. Default 30 minutes. */
  ttlMs?: number;
  /** At most this many requests wait at once per requester, so a looping or injected model cannot flood the person.
   *  Default 10. */
  maxPending?: number;
  /** At most this many requests wait at once across all requesters. Default 50. This is what protects the person
   *  approving when requester ids are cheap to make (anonymous sessions). */
  maxPendingTotal?: number;
  /** Key for the call hash (recommended when the store is shared). */
  hashKey?: string | Buffer;
  /** An answer must be at most this old. Default 5 minutes. */
  answerWindowMs?: number;
  /** A run that was approved but never finished is marked "unknown" after this long. Default 5 minutes. */
  stuckAfterMs?: number;
  /** Only for local development: accept answers without checking a proof. Refused when NODE_ENV is "production". */
  allowUnverified?: boolean;
  audit?: AuditSink;
  /** Do not run an approved call if its "approved" audit entry could not be written (set by the guard's
   *  auditFailClosed). Default false. */
  auditFailClosed?: boolean;
  /** Told about bookkeeping failures that are otherwise not fatal (set by the guard to its onAuditError). */
  onError?: (err: unknown) => void;
  now?: () => number;
}

export type DecideResult =
  | { ok: true; status: "executed"; result: unknown }
  | { ok: true; status: "denied" }
  | { ok: false; status: "failed"; error: string }
  | { ok: false; status: "unknown"; error: string }
  | { ok: false; code: "no_approver" | "bad_proof" | "wrong_action" | "stale" | "not_waiting" | "unknown_request"; error: string };

export type RequestResult = { ok: true; id: string; callHash: string; reused: boolean } | { ok: false; reason: string };

export class Approvals {
  private readonly ttl: number;
  private readonly maxPending: number;
  private readonly window: number;
  private readonly stuckAfter: number;
  private readonly now: () => number;

  constructor(readonly store: ApprovalStore, private readonly opts: ApprovalsOptions = {}) {
    this.ttl = opts.ttlMs ?? 30 * MINUTE;
    this.maxPending = opts.maxPending ?? 10;
    this.window = opts.answerWindowMs ?? 5 * MINUTE;
    this.stuckAfter = opts.stuckAfterMs ?? 5 * MINUTE;
    this.now = opts.now ?? Date.now;
    if (opts.allowUnverified && process.env.NODE_ENV === "production") throw new Error("taintwall: allowUnverified cannot be used when NODE_ENV is production");
  }

  /** Returns false if the write failed. Never throws: auditing must not break a decision. */
  private async log(e: Parameters<AuditSink["write"]>[0]): Promise<boolean> {
    try { await this.opts.audit?.write(e); return true; } catch { return false; }
  }

  /** A key derived (HKDF-SHA256) from `hashKey` for another purpose named by `label`, or null without a hashKey. The
   *  hashKey itself is never handed out. Used by adapters that need a key every server shares. Throws if the hashKey
   *  is shorter than 16 bytes, which is too short to key anything else. */
  derivedKey(label: string): Buffer | null {
    const k = this.opts.hashKey;
    if (k === undefined || k.length === 0) return null;
    if ((typeof k === "string" ? Buffer.byteLength(k) : k.length) < 16) throw new Error("taintwall: approvals.hashKey must be at least 16 bytes to derive a key from it. Use a longer hashKey, or pass the adapter its own secret.");
    return Buffer.from(hkdfSync("sha256", k, "taintwall", label, 32));
  }

  hashOf(tool: string, args: unknown): string {
    return callHash(tool, args, this.opts.hashKey);
  }

  /** A waiting request from this requester for the exact same call, or null. */
  async findReusable(run: Pick<Run, "requester">, call: ToolCall): Promise<ApprovalRecord | null> {
    return this.store.findPending(this.hashOf(call.tool, call.args), this.now() - this.ttl, run.requester);
  }

  /** Creates a request, or reuses an identical one from the same requester that is still waiting (a reused card keeps
   *  the worst risk). Requests are never shared between requesters. */
  async request(run: Run, call: ToolCall, level: Level, summary: string, injection: InjectionScore | null): Promise<RequestResult> {
    const now = this.now();
    const hash = this.hashOf(call.tool, call.args);
    const since = now - this.ttl;
    await this.store.expire(since);
    for (let attempt = 0; attempt < 2; attempt++) {
      const same = await this.store.findPending(hash, since, run.requester);
      if (same) {
        await this.store.mergeRisk(same.id, run.taint.tainted, injection);
        return { ok: true, id: same.id, callHash: hash, reused: true };
      }
      if ((await this.store.countPending(since, run.requester)) >= this.maxPending) return { ok: false, reason: `${this.maxPending} approvals are already waiting; clear them first` };
      if ((await this.store.countPending(since)) >= (this.opts.maxPendingTotal ?? 50)) return { ok: false, reason: "too many approvals are waiting across all users; try again later" };
      const rec: ApprovalRecord = {
        id: randomId(), runId: run.id, requester: run.requester, agent: run.agent, tool: call.tool, args: call.args, callHash: hash,
        // The person must see who gets the money, so account numbers, UPI ids and IFSC codes stay on the card; secrets,
        // card numbers, Aadhaar, PAN and one-time codes are hidden. Redacted before it is cut, so a cut can never leave
        // half a secret. The args stay exact, to run.
        summary: cutSummary(redactText(summary, { keep: ["account", "upi", "ifsc"] }).text), level, tainted: run.taint.tainted, injection, status: "pending", createdAt: now, decidedAt: null, decidedBy: null, result: null, error: null,
      };
      if (await this.store.insert(rec)) return { ok: true, id: rec.id, callHash: hash, reused: false };
      // Another server inserted the same request a moment ago: reuse it.
    }
    return { ok: false, reason: "could not create the approval request; try again" };
  }

  /** Requests waiting for a person, oldest first. Also expires old ones and marks stuck runs "unknown". */
  async pending(): Promise<ApprovalRecord[]> {
    const now = this.now();
    await this.store.expire(now - this.ttl);
    await this.store.markStuck(now - this.stuckAfter);
    return this.store.list("pending");
  }

  /** Checks the answer and, if approved, runs the exact stored call with `execute`. Runs at most once. */
  async decide(answer: ApprovalAnswer, execute: (request: ApprovalRecord) => Promise<unknown>): Promise<DecideResult> {
    const now = this.now();
    const rec = await this.store.get(answer.approvalId);
    if (!rec) return { ok: false, code: "unknown_request", error: "No such approval request." };
    if (rec.status !== "pending") return { ok: false, code: "not_waiting", error: notWaiting(rec.status) };
    if (typeof answer.approve !== "boolean") return { ok: false, code: "bad_proof", error: "The answer must say approve true or false." };
    // Defence in depth: the stored arguments must still hash to the stored hash (catches a tampered database row).
    let storedHash: string;
    try { storedHash = this.hashOf(rec.tool, rec.args); } catch { storedHash = ""; }
    if (!safeEqual(storedHash, rec.callHash)) return { ok: false, code: "wrong_action", error: "The stored request no longer matches its hash. Nothing was run." };
    if (rec.createdAt < now - this.ttl) return { ok: false, code: "not_waiting", error: "This request expired. Ask the agent again if you still want it." };
    if (!safeEqual(String(answer.callHash ?? ""), rec.callHash)) return { ok: false, code: "wrong_action", error: "This answer is for a different action than the one waiting. Nothing was run." };
    if (!Number.isFinite(answer.at) || answer.at > now + MINUTE || answer.at < now - this.window || answer.at < rec.createdAt - MINUTE) return { ok: false, code: "stale", error: "This answer is too old or has the wrong time." };
    if (!this.opts.approver) {
      if (!this.opts.allowUnverified) return { ok: false, code: "no_approver", error: "No approver is set up, so nothing can be approved." };
    } else {
      const approver = this.opts.approver;
      const proof = approver.composite ? answer.proof : proofFor(answer, approver.name);
      const ok = proof !== null && (await Promise.resolve().then(() => approver.verify({ ...answer, proof } as ApprovalAnswer & { proof: string }, rec)).catch(() => false));
      if (!ok) return { ok: false, code: "bad_proof", error: "The approval could not be verified. Nothing was run." };
    }
    const moved = await this.store.transition(rec.id, ["pending"], answer.approve ? "running" : "denied", { decidedAt: now, decidedBy: answer.approver }, now - this.ttl);
    if (!moved) {
      const cur = await this.store.get(rec.id);
      return { ok: false, code: "not_waiting", error: notWaiting(cur?.status ?? "expired") };
    }
    const base = { at: now, runId: moved.runId, requester: moved.requester, agent: moved.agent, tool: moved.tool, level: moved.level, approvalId: moved.id };
    if (!answer.approve) {
      await this.log({ ...base, outcome: "denied", reason: `denied by ${answer.approver}` });
      return { ok: true, status: "denied" };
    }
    const logged = await this.log({ ...base, outcome: "approved", reason: `approved by ${answer.approver}` });
    if (!logged && this.opts.auditFailClosed) {
      // This call's own audit entry failed: it never starts, so "failed" (not "unknown") is true.
      const error = "the audit log could not be written; nothing was run";
      await this.store.transition(moved.id, ["running"], "failed", { error }).catch((err) => { try { this.opts.onError?.(err); } catch { /* never breaks a decision */ } return null; });
      await this.log({ ...base, at: this.now(), outcome: "failed", reason: error });
      return { ok: false, status: "failed", error };
    }
    let result: unknown;
    try {
      result = await execute(moved);
    } catch (e) {
      const error = (e as Error)?.message ?? String(e);
      if (e instanceof ToolTimeoutError || e instanceof ToolStoppedError) {
        // It may have done its work: never "failed", which would invite a second try.
        await this.store.transition(moved.id, ["running"], "unknown", { error: redactText(error).text }).catch(() => null);
        await this.log({ ...base, at: this.now(), outcome: "unknown", reason: e instanceof ToolTimeoutError ? "timed out; may or may not have run" : "stopped; may or may not have run" });
        return { ok: false, status: "unknown", error };
      }
      await this.store.transition(moved.id, ["running"], "failed", { error: redactText(error.slice(0, 2000)).text }).catch(() => null);
      await this.log({ ...base, at: this.now(), outcome: "failed", reason: redactText(error.slice(0, 300)).text });
      return { ok: false, status: "failed", error };
    }
    // The tool has run. A bookkeeping failure from here on must not be reported as "failed", or someone retries it.
    // (If the record cannot be updated it stays "running", and pending() later marks it "unknown".)
    await this.store.transition(moved.id, ["running"], "executed", { result: safeJson(redactDeep(result)) }).catch(() => null);
    await this.log({ ...base, at: this.now(), outcome: "executed" });
    return { ok: true, status: "executed", result };
  }
}

function notWaiting(status: string): string {
  switch (status) {
    case "running": case "executed": return "Already approved.";
    case "denied": return "Already declined.";
    case "expired": case "pending": return "This request expired. Ask the agent again if you still want it.";
    case "failed": return "This was already tried and failed. Ask the agent again.";
    case "unknown": return "This was approved but stopped part way: it may or may not have run. Check before asking again.";
    default: return "This request is no longer waiting.";
  }
}

function safeJson(v: unknown): unknown {
  try { return JSON.parse(JSON.stringify(v ?? null)); } catch { return String(v); }
}
