// The MCP proxy's Telegram button tokens, kept in a private file in the approvals folder (0600, written in one step
// under a lock). Several proxies can share one folder and one bot: only one of them gets each button press from
// Telegram, and the file lets it act on a card another proxy sent.
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { checkPrivate, ensurePrivateDir, withFileLock, writeFileAtomic } from "../stores/file.js";
import type { TelegramTokenEntry, TelegramTokenStore } from "../telegram.js";

/** Most tokens kept at once; the oldest go first. */
const MAX_TOKENS = 500;

export const TELEGRAM_TOKEN_SECRET = "telegram-bot-token";

export class FileTelegramTokens implements TelegramTokenStore {
  private readonly path: string;
  constructor(dir: string, private readonly now: () => number = Date.now) {
    ensurePrivateDir(dir);
    this.path = join(dir, "telegram-tokens.json");
  }

  private read(): Record<string, TelegramTokenEntry> {
    if (!existsSync(this.path)) return {};
    const st = lstatSync(this.path);
    if (!st.isFile()) throw new Error(`taintwall: ${this.path} is not a plain file`);
    checkPrivate(this.path, st, "file");
    try {
      const j = JSON.parse(readFileSync(this.path, "utf8"));
      return j && typeof j === "object" && !Array.isArray(j) ? Object.assign(Object.create(null), j) : {};
    } catch { return {}; }
  }

  private change<T>(fn: (d: Record<string, TelegramTokenEntry>) => T): Promise<T> {
    return withFileLock(`${this.path}.lock`, () => {
      const d = this.read();
      const out = fn(d);
      const now = this.now();
      const live = Object.entries(d).filter(([, e]) => e && typeof e.expiresAt === "number" && e.expiresAt >= now).sort((a, b) => b[1].expiresAt - a[1].expiresAt).slice(0, MAX_TOKENS);
      writeFileAtomic(this.path, JSON.stringify(Object.fromEntries(live)));
      return out;
    });
  }

  async put(token: string, entry: TelegramTokenEntry) { await this.change((d) => { d[token] = entry; }); }

  async get(token: string) {
    const d = this.read();
    return Object.prototype.hasOwnProperty.call(d, token) ? d[token]! : null;
  }

  async take(token: string) {
    return this.change((d) => {
      if (!Object.prototype.hasOwnProperty.call(d, token)) return null;
      const e = d[token]!;
      delete d[token];
      return e;
    });
  }

  async prune() { await this.change(() => {}); }

  /** A lease so only one proxy sharing this folder polls the bot at a time (Telegram allows one). Renewed before
   *  every poll; taken over once it runs out. */
  pollLease(ttlMs = 90_000) {
    const path = join(this.path, "..", "telegram-poller.json");
    const me = `${process.pid}-${Math.random().toString(36).slice(2)}`;
    const readLease = (): { owner?: string; until?: number } => {
      try { const st = lstatSync(path); if (!st.isFile()) return {}; checkPrivate(path, st, "file"); return JSON.parse(readFileSync(path, "utf8")) ?? {}; } catch { return {}; }
    };
    return {
      acquire: () => withFileLock(`${path}.lock`, () => {
        const l = readLease();
        const now = this.now();
        if (l.owner && l.owner !== me && typeof l.until === "number" && l.until > now) return false;
        writeFileAtomic(path, JSON.stringify({ owner: me, until: now + ttlMs }));
        return true;
      }),
      release: () => withFileLock(`${path}.lock`, () => {
        if (readLease().owner === me) writeFileAtomic(path, JSON.stringify({}));
      }),
    };
  }
}
