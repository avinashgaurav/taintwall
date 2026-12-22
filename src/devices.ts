// Device keys: only signed, approved devices can send commands or approvals. Each device keeps its private key in its
// own secure hardware (or a non-extractable browser key); the server checks the signature, the time window and that
// the same signed request was never seen before, so a captured request cannot be replayed. A device can have a
// second key just for approvals (on a phone, one that needs a fingerprint). Ported from Nat (lib/auth.ts).
import type { Approver } from "./approvals.js";
import { canonicalAnswer, verifySignature } from "./approvals.js";
import type { DeviceRecord, DeviceStore } from "./stores/types.js";
import { MINUTE, sha256Hex } from "./util.js";

export class DeviceAuthError extends Error {
  readonly status = 401;
}

export interface SignedRequest {
  deviceId: string;
  /** ms since epoch, as the device signed it. */
  timestamp: number | string;
  method: string;
  path: string;
  body: string;
  /** base64url signature over canonicalRequest(). */
  signature: string;
  /** Verify with the device's approval key instead of its ordinary key. */
  approval?: boolean;
}

/** The exact text a device signs. */
export function canonicalRequest(ts: string, method: string, path: string, bodySha256Hex: string): string {
  return `taintwall-request-v1\n${ts}\n${method.toUpperCase()}\n${path}\n${bodySha256Hex}`;
}

export interface DeviceRegistryOptions {
  /** How far a signed request's time may be from now. Default 60 seconds. */
  windowMs?: number;
  now?: () => number;
}

export class DeviceRegistry {
  private readonly window: number;
  private readonly now: () => number;

  constructor(private readonly store: DeviceStore, opts: DeviceRegistryOptions = {}) {
    this.window = opts.windowMs ?? MINUTE;
    this.now = opts.now ?? Date.now;
  }

  /** Adds a device. A revoked id stays revoked unless you pass replaceRevoked: true, which gives it new keys (do this
   *  only after you have checked the person, for example after a kill switch, never from an open enrolment form). */
  async register(d: { id: string; name: string; publicJwk: JsonWebKey; approveJwk?: JsonWebKey | null }, opts: { replaceRevoked?: boolean } = {}): Promise<DeviceRecord> {
    if (!/^[\w.-]{3,64}$/.test(d.id)) throw new Error("device id must be 3 to 64 letters, digits, dots, dashes or underscores");
    for (const k of [d.publicJwk, d.approveJwk]) if (k && typeof k === "object" && "d" in k) throw new Error("that key includes private key material; send only the public key");
    const rec: DeviceRecord = { id: d.id, name: String(d.name).slice(0, 80), publicJwk: d.publicJwk, approveJwk: d.approveJwk ?? null, createdAt: this.now(), revokedAt: null };
    if (!(await this.store.insert(rec, opts.replaceRevoked === true))) throw new Error("a device with this id already exists (to give a revoked device new keys, pass replaceRevoked: true)");
    return rec;
  }

  async get(id: string): Promise<DeviceRecord | null> {
    const d = await this.store.get(id);
    return d && d.revokedAt === null ? d : null;
  }

  revoke(id: string) { return this.store.revoke(id, this.now()); }
  revokeAll() { return this.store.revokeAll(this.now()); }

  /** Checks a signed request and returns the device. Throws DeviceAuthError. */
  async verify(req: SignedRequest): Promise<DeviceRecord> {
    const now = this.now();
    const ts = String(req.timestamp ?? "");
    const t = Number(ts);
    if (!req.deviceId || !ts || !req.signature) throw new DeviceAuthError("unsigned request");
    if (!Number.isFinite(t) || Math.abs(now - t) > this.window) throw new DeviceAuthError("stale request");
    const device = await this.get(req.deviceId);
    if (!device) throw new DeviceAuthError("unknown or revoked device");
    if (req.approval && !device.approveJwk) throw new DeviceAuthError("this device cannot approve");
    const bodyHash = sha256Hex(req.body ?? "");
    const data = canonicalRequest(ts, req.method, req.path, bodyHash);
    const key = req.approval ? device.approveJwk! : device.publicJwk;
    if (!verifySignature(key, data, req.signature)) throw new DeviceAuthError("bad signature");
    // Replay guard on WHAT was signed, not the signature's spelling (one ECDSA signature has many valid encodings).
    const replayKey = sha256Hex(`${device.id}|${ts}|${req.method.toUpperCase()}|${req.path}|${bodyHash}|${req.approval ? "approve" : "device"}`);
    if (!(await this.store.remember(replayKey, now))) throw new DeviceAuthError("replayed request");
    if (Math.random() < 0.02) await this.store.forgetBefore(now - 2 * this.window).catch(() => {});
    return device;
  }
}

/** An Approver that accepts answers signed by a registered device's approval key. answer.approver is the device id. */
export function deviceApprover(registry: DeviceRegistry, name = "device"): Approver {
  return {
    name,
    async verify(answer) {
      const d = await registry.get(answer.approver);
      return !!d?.approveJwk && verifySignature(d.approveJwk, canonicalAnswer(answer), answer.proof);
    },
  };
}
