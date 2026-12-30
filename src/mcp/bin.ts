#!/usr/bin/env node
// taintwall-mcp: guard any stdio MCP server, or a remote one (Streamable HTTP), without writing code.
//
//   taintwall-mcp [--config taintwall.mcp.json] [--preset filesystem] [--dir ~/.taintwall] [--approver telegram] [--quiet] -- <server command> [args...]
//   taintwall-mcp [options] --remote https://mcp.example.com/mcp [--header "Authorization: Bearer @secret:name"]
//   taintwall-mcp pending [--dir d] [--json]
//   taintwall-mcp approve <id> [--dir d]
//   taintwall-mcp deny <id> [--dir d]
//   taintwall-mcp show <id> [--dir d]
//   taintwall-mcp secret set|list|delete [name] [--secret-store keychain|libsecret|file]
import { homedir } from "node:os";
import { join } from "node:path";
import { approveCommand, denyCommand, pendingCommand, readHidden, secretCommand, showCommand, terminalIO } from "./cli.js";
import { applyPreset, loadConfig, PRESETS, resolvePath, type ProxyConfig } from "./config.js";
import {
  commandFingerprint, envPassphrase, secretDir, serverEnv, type Binding, MIN_PASSPHRASE_LENGTH, openSecretStore, parseEnvSecret, resolveEnvSecrets, SecretBindings, shellQuote,
  type PassphraseSource,
} from "./secrets.js";
import { redactText } from "../redact.js";
import { McpProxy } from "./proxy.js";
import { INVALID_HOST, checkGithubToken, checkSlackToken, cloudKeyNotes, describeFinding, describeSlack, enterpriseHost, findGithubToken, findToken, holdWrites, isGithubServer, isSlackServer, provenClean, slackProvenClean, SLACK_TOKEN_VARS, type TokenCheckMode } from "./token-scope.js";
import { TELEGRAM_TOKEN_SECRET } from "./telegram.js";
import { checkHeaderSet, checkRemoteUrl, fillHeaders, parseHeader, remoteFingerprint, type HeaderSpec, type ServerRequestKind } from "./remote.js";

const HELP = `taintwall-mcp: a safety proxy for any MCP server that runs over stdio, or a remote one (Streamable HTTP).

Run a server through it:
  taintwall-mcp [--config taintwall.mcp.json] [--preset name] [--dir ~/.taintwall] [--quiet] -- <command> [args...]
  taintwall-mcp [same options] --remote https://mcp.example.com/mcp [--header "Authorization: Bearer @secret:<name>"]

Answer approvals (in a terminal):
  taintwall-mcp pending [--json]
  taintwall-mcp approve <id>
  taintwall-mcp deny <id>
  taintwall-mcp show <id>       every argument of a waiting call, in full

Keep API keys out of the AI app (the proxy gives them only to the server):
  taintwall-mcp secret set <name>      asks for the value; never takes it from the command line
  taintwall-mcp secret allow <name> -- <server command>   in a terminal: which server may get it
  taintwall-mcp secret list | delete <name>               (see: taintwall-mcp secret help)

Options:
  --config <file>  JSON (or .js/.mjs) config: which tools bring in outside text, which are risky, budgets.
  --preset <name>  Built-in tool levels for a known server: ${Object.keys(PRESETS).join(", ")}. A tool listed in
                   --config replaces the preset's setting for that tool.
  --dir <folder>   Where waiting approvals and the signing key live. Default ~/.taintwall or $TAINTWALL_DIR.
                   Secrets always live in ~/.taintwall under your real home folder; --dir does not move them.
  --token-check <warn|hold|off>
                   For a GitHub server (--preset github, github-mcp-server, or @modelcontextprotocol/server-github):
                   ask GitHub which scopes its token has, and warn (default) about scopes an agent rarely needs,
                   such as delete_repo, admin:org or workflow. "hold" also makes every tool that is not read-only
                   wait for your OK unless the token is proven clean. The token is sent only to api.github.com;
                   GitHub Enterprise Server (GITHUB_HOST, --gh-host) is skipped.
  --approver <kind>  terminal (default) or telegram: also send each held call to your phone with Approve and Deny
                   buttons. Needs approvals.telegram in --config and: taintwall-mcp secret set telegram-bot-token
  --quiet          Log only errors and alerts (logs go to stderr; stdout is the MCP protocol).
  --env-secret VAR=name   Give the server the secret <name> as $VAR (repeatable; same as "env" in the config).
  --secret-store <kind>   keychain, libsecret or file. Default: Keychain on macOS, secret-tool on Linux, else file.
  --remote <url>          Guard a remote server over Streamable HTTP instead of running a command. https only
                          (http only for localhost). Servers that need an interactive OAuth sign-in: not yet.
  --header "Name: value"  A header for --remote (repeatable). Credentials only as @secret:<name>, allowed with:
                          taintwall-mcp secret allow <name> --remote <url>
  --remote-timeout <s>    Seconds to wait for the remote server (default 120).
  --remote-allow <kinds>  Requests the remote server may send to the client: sampling, roots, elicitation
                          (comma-separated). Default: none, they are refused.
  --remote-private        Let the server's name resolve to a private network address (a server on your LAN/VPN).

Docs: https://github.com/avinashgaurav/taintwall/blob/main/docs/mcp-proxy.md`;

interface Parsed { tokenCheck?: string; config?: string; preset?: string; approver?: string; dir?: string; secretDir?: string; secretStore?: string; envSecrets: [string, string][]; remote?: string; headers: HeaderSpec[]; remoteTimeout?: number; remoteAllow: ServerRequestKind[]; remotePrivate: boolean; quiet: boolean; json: boolean; help: boolean; positional: string[]; command: string[] }

export function parseArgs(argv: string[]): Parsed {
  const p: Parsed = { quiet: false, json: false, help: false, envSecrets: [], headers: [], remoteAllow: [], remotePrivate: false, positional: [], command: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--") { p.command = argv.slice(i + 1); break; }
    const takeValue = (name: string) => {
      const eq = a.indexOf("=");
      if (eq > 0) return a.slice(eq + 1);
      const v = argv[++i];
      if (v === undefined) throw new Error(`${name} needs a value`);
      return v;
    };
    if (a === "--config" || a.startsWith("--config=")) p.config = takeValue("--config");
    else if (a === "--preset" || a.startsWith("--preset=")) p.preset = takeValue("--preset");
    else if (a === "--token-check" || a.startsWith("--token-check=")) p.tokenCheck = takeValue("--token-check");
    else if (a === "--dir" || a.startsWith("--dir=")) p.dir = takeValue("--dir");
    else if (a === "--approver" || a.startsWith("--approver=")) p.approver = takeValue("--approver");
    else if (a === "--secret-dir" || a.startsWith("--secret-dir=")) p.secretDir = takeValue("--secret-dir");
    else if (a === "--secret-store" || a.startsWith("--secret-store=")) p.secretStore = takeValue("--secret-store");
    else if (a === "--env-secret" || a.startsWith("--env-secret=")) p.envSecrets.push(parseEnvSecret(takeValue("--env-secret")));
    else if (a === "--remote" || a.startsWith("--remote=")) p.remote = takeValue("--remote");
    else if (a === "--header" || a.startsWith("--header=")) p.headers.push(parseHeader(takeValue("--header")));
    else if (a === "--remote-timeout" || a.startsWith("--remote-timeout=")) {
      const v = takeValue("--remote-timeout");
      if (!/^\d{1,5}$/.test(v) || Number(v) < 1) throw new Error("--remote-timeout needs a number of seconds, for example 300");
      p.remoteTimeout = Number(v) * 1000;
    }
    else if (a === "--remote-allow" || a.startsWith("--remote-allow=")) {
      for (const k of takeValue("--remote-allow").split(",").map((x) => x.trim()).filter(Boolean)) {
        if (k !== "sampling" && k !== "roots" && k !== "elicitation") throw new Error("--remote-allow takes sampling, roots or elicitation");
        p.remoteAllow.push(k);
      }
    }
    else if (a === "--remote-private") p.remotePrivate = true;
    else if (a === "--quiet" || a === "-q") p.quiet = true;
    else if (a === "--json") p.json = true;
    else if (a === "--help" || a === "-h") p.help = true;
    // Anything else is a positional, even if it starts with "-" (approval ids can).
    else p.positional.push(a);
  }
  return p;
}

/** The secret commands. They never read the config, and use the fixed per-user folder unless --secret-dir names
 *  another (for a person in a terminal; the proxy itself never takes it). */
async function secretMain(p: Parsed, io: ReturnType<typeof terminalIO>): Promise<number> {
  const dir = p.secretDir ? resolvePath(p.secretDir, process.cwd()) : secretDir();
  // In a terminal the passphrase (file store only) is asked for, twice when the file is new.
  const passphrase: PassphraseSource = async (creating) => {
    const fromEnv = await envPassphrase(creating);
    if (fromEnv) return fromEnv;
    const a = await readHidden(creating ? `New passphrase for the encrypted secrets file (at least ${MIN_PASSPHRASE_LENGTH} characters): ` : "Passphrase for the encrypted secrets file: ");
    if (!a || !creating) return a;
    const b = await readHidden("Type it again: ");
    if (a !== b) throw new Error("taintwall-mcp: the two passphrases differ; nothing was saved");
    return a;
  };
  try {
    return await secretCommand(p.positional.slice(1), {
      store: () => openSecretStore({ dir, ...(p.secretStore ? { kind: p.secretStore } : {}), passphrase }),
      bindings: new SecretBindings(dir),
      command: p.command,
      ...(p.remote !== undefined ? { remote: p.remote } : {}),
    }, io);
  } catch (e) {
    io.err(redactText((e as Error).message).text);
    return 1;
  }
}

const defaultDir = () => process.env.TAINTWALL_DIR ? resolvePath(process.env.TAINTWALL_DIR, process.cwd()) : join(homedir(), ".taintwall");

async function main(argv: string[]): Promise<number> {
  let p: Parsed;
  try { p = parseArgs(argv); } catch (e) { process.stderr.write(`taintwall-mcp: ${(e as Error).message}\n`); return 2; }
  // "secret allow <name> -- <command>" has a command after "--" too.
  const sub = p.positional[0] === "secret" ? "secret" : p.command.length ? undefined : p.positional[0];
  if (p.help || (!sub && !p.command.length && p.remote === undefined)) { (p.help ? process.stdout : process.stderr).write(`${HELP}\n`); return p.help ? 0 : 2; }

  const io = terminalIO();
  if (sub === "secret") return secretMain(p, io);
  if (p.remote !== undefined && sub !== undefined && ["pending", "approve", "deny", "show"].includes(sub)) { process.stderr.write("taintwall-mcp: --remote is for running the proxy, not for the approval commands\n"); return 2; }
  if ((p.headers.length || p.remoteTimeout !== undefined || p.remoteAllow.length || p.remotePrivate) && p.remote === undefined) { process.stderr.write("taintwall-mcp: --header, --remote-timeout, --remote-allow and --remote-private work only with --remote\n"); return 2; }
  try { checkHeaderSet(p.headers); } catch (e) { process.stderr.write(`taintwall-mcp: ${(e as Error).message}\n`); return 2; }
  if (p.secretDir) { process.stderr.write("taintwall-mcp: --secret-dir works only with the secret commands; the proxy always reads secrets from ~/.taintwall\n"); return 2; }

  let config: ProxyConfig = {};
  let base = process.cwd();
  if (p.config) {
    try { ({ config, base } = await loadConfig(p.config)); } catch (e) { process.stderr.write(`${(e as Error).message}\n`); return 2; }
  }
  if (p.preset !== undefined) {
    try { config = applyPreset(config, p.preset); } catch (e) { process.stderr.write(`${(e as Error).message}\n`); return 2; }
  }
  const dir = p.dir ? resolvePath(p.dir, process.cwd()) : config.approvals?.dir ? resolvePath(config.approvals.dir, base) : defaultDir();
  if (config.paths?.root) config.paths = { ...config.paths, root: resolvePath(config.paths.root, base) };

  try {
    if (sub === "pending") return await pendingCommand(dir, io, p.json);
    if (sub === "approve") return await approveCommand(dir, p.positional[1] ?? "", io);
    if (sub === "deny") return await denyCommand(dir, p.positional[1] ?? "", io);
    if (sub === "show") return await showCommand(dir, p.positional[1] ?? "", io);
  } catch (e) {
    io.err(`taintwall-mcp: ${(e as Error).message}`);
    return 1;
  }
  if (sub) {
    // A server command given without "--" (taintwall-mcp npx some-server): allowed, but only when it is not a typo
    // of a subcommand.
    if (/^(approve|deny|pending|show|list|help|secrets?)$/i.test(sub)) { process.stderr.write(`${HELP}\n`); return 2; }
    p.command = p.positional;
  }

  const log = p.quiet ? () => {} : (m: string) => process.stderr.write(`[taintwall-mcp] ${m}\n`);
  const tokenMode = (p.tokenCheck ?? "warn") as TokenCheckMode;
  if (!["warn", "hold", "off"].includes(tokenMode)) { process.stderr.write("taintwall-mcp: --token-check must be warn, hold or off\n"); return 2; }
  if (p.remote !== undefined) {
    if (p.command.length) { process.stderr.write("taintwall-mcp: give either --remote or a server command after --, not both\n"); return 2; }
    return remoteMain(p, config, dir, log);
  }
  const [command, ...args] = p.command;
  if (!command) { process.stderr.write(`${HELP}\n`); return 2; }
  if (!p.config && p.preset === undefined) process.stderr.write(NO_CONFIG);
  // Secrets for the server: each must be allowed for this exact command, then read now and set only in the server's
  // environment. One missing or not allowed means no start.
  const envMap = new Map<string, string>();
  for (const [k, v] of Object.entries(config.env ?? {})) envMap.set(k, v.secret);
  for (const [k, v] of p.envSecrets) envMap.set(k, v);
  let secretEnv: Map<string, string> | undefined;
  let runCommand = command;
  let serverEnvVars: NodeJS.ProcessEnv | undefined;
  if (envMap.size) {
    try {
      const f = commandFingerprint(command, args);
      // Always the fixed per-user folder, never --dir: see secretDir().
      const sdir = secretDir();
      const bindings = new SecretBindings(sdir);
      const names = [...new Set(envMap.values())];
      const checks = names.map((name) => ({ name, c: bindings.check(name, f) }));
      const changed = checks.filter((x) => x.c.status === "changed");
      const refused = checks.filter((x) => x.c.status === "no");
      if (changed.length || refused.length) {
        const lines = [`taintwall-mcp: the server was not started.`];
        if (changed.length) lines.push(`Secret ${changed.map((x) => `"${x.name}"`).join(", ")} was allowed for this command, but the program or a file it was given has changed since. Check it, then allow it again.`);
        if (refused.length) lines.push(`Secret ${refused.map((x) => `"${x.name}"`).join(", ")} is not allowed for this server command.`);
        lines.push(
          "If you trust it, allow it yourself in a terminal. The program path below is what the AI app's PATH found; check this path before running it:",
          ...[...changed, ...refused].map((x) => `  npx -y taintwall-mcp secret allow ${x.name} -- ${shellQuote(f.argv)}`),
        );
        process.stderr.write(`${redactText(lines.join("\n")).text}\n`);
        return 1;
      }
      const allowed = checks.map((x) => (x.c as { binding: Binding }).binding);
      secretEnv = await resolveEnvSecrets(envMap, openSecretStore({ dir: sdir, ...(p.secretStore ? { kind: p.secretStore } : {}) }));
      // Not the proxy's environment (the client's config controls it): PATH and HOME from the allow, a few safe
      // variables, and the names the allow passes.
      serverEnvVars = serverEnv(process.env, allowed, secretEnv);
      // Run the program that was allowed (its real path), not whatever PATH finds later.
      runCommand = f.argv[0]!;
    } catch (e) {
      process.stderr.write(`${redactText((e as Error).message).text}\n`);
      return 1;
    }
    log(`gave the server ${secretEnv.size} secret(s): ${[...secretEnv.keys()].sort().join(", ")}`);
  }
  // Over-broad key check: a GitHub token that can delete repositories, manage organisations and the like. Only for
  // a GitHub server, so no token is sent anywhere for other servers; never for GitHub Enterprise Server.
  const serverVars = serverEnvVars ?? process.env;   // what the server is given (all of it when no secrets are set)
  const say = (warning: boolean, line: string) => (warning ? process.stderr.write(`[taintwall-mcp] ${redactText(line).text}\n`) : log(redactText(line).text));
  const heldNote = tokenMode === "hold" ? " With --token-check hold, every tool that is not read-only waits for your OK." : "";
  if (tokenMode !== "off" && isGithubServer(p.preset, command, args)) {
    // GitHub Enterprise Server: the token is checked against that server's own API, never api.github.com.
    const ghes = enterpriseHost(args, secretEnv, serverVars);
    const found = ghes === INVALID_HOST ? null : findGithubToken(secretEnv, serverVars);
    if (ghes === INVALID_HOST) say(true, `token check skipped: the GitHub Enterprise host setting (GITHUB_HOST or --gh-host) is not a plain host name.${heldNote}`);
    else if (!found) say(tokenMode === "hold", `token check: no GitHub token found in the server's environment.${heldNote}`);
    let clean = false;
    if (found) {
      const finding = await checkGithubToken(found.variable, found.token, ghes ? { apiBase: `https://${ghes}/api/v3` } : {});
      const d = describeFinding(finding, tokenMode);
      for (const line of d.lines) say(d.warning, line);
      clean = provenClean(finding);
    }
    if (tokenMode === "hold" && !clean) config = holdWrites(config);
  } else if (tokenMode !== "off" && isSlackServer(p.preset, command, args)) {
    const found = findToken(SLACK_TOKEN_VARS, secretEnv, serverVars);
    if (!found) say(tokenMode === "hold", `token check: no Slack token found in the server's environment.${heldNote}`);
    let clean = false;
    if (found) {
      const finding = await checkSlackToken(found.variable, found.token);
      const d = describeSlack(finding, tokenMode);
      for (const line of d.lines) say(d.warning, line);
      clean = slackProvenClean(finding);
    }
    if (tokenMode === "hold" && !clean) config = holdWrites(config);
  }
  // Long-lived cloud keys that taintwall itself gives the server from the secret store: checked offline.
  if (tokenMode !== "off" && secretEnv) for (const line of cloudKeyNotes(secretEnv)) say(false, line);
  const tg = await telegramSetup(p, config, log);
  if (typeof tg === "number") return tg;
  const telegram = tg;
  // Only for tests: a smaller message limit.
  const maxEnv = Number(process.env.TAINTWALL_MCP_MAX_LINE_BYTES);
  let proxy: McpProxy;
  try {
    proxy = new McpProxy({ config, dir, customDir: dir !== join(homedir(), ".taintwall"), command: runCommand, args, log, alertLog: (m: string) => process.stderr.write(`[taintwall-mcp] ${m}\n`), ...(secretEnv ? { secretEnv } : {}), ...(telegram ? { telegram } : {}), ...(serverEnvVars ? { env: serverEnvVars } : {}), ...(Number.isSafeInteger(maxEnv) && maxEnv > 0 ? { maxLineBytes: maxEnv } : {}) });
  } catch (e) {
    process.stderr.write(`taintwall-mcp: ${(e as Error).message.replace(/^taintwall-mcp: /, "")}\n`);
    return 1;
  }
  for (const s of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(s, () => proxy.kill(s));
  return proxy.done;
}

const NO_CONFIG = "[taintwall-mcp] no --config or --preset given: every tool call will wait for a person's approval. See docs/mcp-proxy.md to list your tools.\n";

type TelegramOpts = { token: string; chatId: number | string; allowedUserIds: Array<number | string> };

/** Approve from your phone: the bot token is read from the secret store (never argv or the client's config) and goes
 *  only to the Telegram Bot API. Asked for but not usable means no start, so nobody thinks the phone is watching.
 *  Returns an exit code on failure. */
async function telegramSetup(p: Parsed, config: ProxyConfig, log: (m: string) => void): Promise<TelegramOpts | undefined | number> {
  const approverKind = p.approver ?? config.approvals?.approver ?? "terminal";
  if (approverKind !== "terminal" && approverKind !== "telegram") { process.stderr.write("taintwall-mcp: --approver must be terminal or telegram\n"); return 2; }
  if (approverKind !== "telegram") return undefined;
  const t = config.approvals?.telegram;
  if (!t) { process.stderr.write("taintwall-mcp: --approver telegram needs approvals.telegram in the config, with chatId and allowedUserIds. See docs/approvals.md\n"); return 2; }
  const secretName = t.tokenSecret ?? TELEGRAM_TOKEN_SECRET;
  try {
    const token = await openSecretStore({ dir: secretDir(), ...(p.secretStore ? { kind: p.secretStore } : {}) }).get(secretName);
    if (!token) { process.stderr.write(`taintwall-mcp: no Telegram bot token saved. Save it in a terminal with: taintwall-mcp secret set ${secretName}\n`); return 1; }
    log("held calls are also sent to Telegram");
    return { token: token.trim(), chatId: t.chatId, allowedUserIds: t.allowedUserIds };
  } catch (e) {
    process.stderr.write(`${redactText((e as Error).message).text}\n`);
    return 1;
  }
}

/** taintwall-mcp --remote <url>: the secrets a --header names must be allowed for the server's origin, then are read
 *  now and sent only there. One missing or not allowed means no start. */
async function remoteMain(p: Parsed, config: ProxyConfig, dir: string, log: (m: string) => void): Promise<number> {
  let url: URL;
  try { url = checkRemoteUrl(p.remote!); } catch (e) { process.stderr.write(`${(e as Error).message}\n`); return 2; }
  if (p.envSecrets.length || Object.keys(config.env ?? {}).length) {
    process.stderr.write("taintwall-mcp: --env-secret and \"env\" give secrets to a local server; for --remote, send them with --header \"Name: @secret:<name>\"\n");
    return 2;
  }
  if (!p.config && p.preset === undefined) process.stderr.write(NO_CONFIG);
  let headers: Record<string, string> | undefined;
  let secretValues: string[] = [];
  const names = [...new Set(p.headers.flatMap((h) => h.secrets))];
  if (p.headers.length) {
    try {
      const sdir = secretDir();
      const f = remoteFingerprint(url);
      const bindings = new SecretBindings(sdir);
      const refused = names.filter((n) => bindings.check(n, f).status !== "ok");
      if (refused.length) {
        process.stderr.write(`${redactText([
          "taintwall-mcp: the proxy was not started.",
          `Secret ${refused.map((n) => `"${n}"`).join(", ")} is not allowed for ${url.origin}.`,
          "If you trust that server, allow it yourself in a terminal:",
          ...refused.map((n) => `  npx -y taintwall-mcp secret allow ${n} --remote ${url.origin}`),
        ].join("\n")).text}\n`);
        return 1;
      }
      const byName = new Map<string, string>();
      if (names.length) {
        const store = openSecretStore({ dir: sdir, ...(p.secretStore ? { kind: p.secretStore } : {}) });
        const missing: string[] = [];
        for (const n of names) { const v = await store.get(n); if (v === undefined) missing.push(`"${n}"`); else byName.set(n, v); }
        if (missing.length) throw new Error(`taintwall-mcp: secret ${missing.join(", ")} is not set in the ${store.kind} store, so the proxy was not started. Set it with: taintwall-mcp secret set <name>`);
      }
      secretValues = [...byName.values()];
      headers = fillHeaders(p.headers, byName);
    } catch (e) {
      process.stderr.write(`${redactText((e as Error).message).text}\n`);
      return 1;
    }
    if (names.length) log(`sending ${names.length} secret(s) in headers to ${url.origin} only`);
  }
  // GitHub's remote MCP server (api.githubcopilot.com): check the token sent in Authorization against GitHub's own
  // API. This is the one place a header secret goes to a second address (always https://api.github.com, the same
  // issuer); the log says so, and --token-check off stops it.
  const tokenMode = (p.tokenCheck ?? "warn") as TokenCheckMode;
  if (tokenMode !== "off" && /(^|\.)githubcopilot\.com$/.test(url.hostname)) {
    const auth = Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === "authorization")?.[1];
    const token = auth?.match(/^(?:Bearer|token)\s+(\S+)$/i)?.[1];
    let clean = false;
    if (token) {
      log("token check: asking api.github.com (GitHub's own API) which scopes the remote server's token has.");
      let finding = await checkGithubToken("the Authorization header", token);
      // A Copilot-only token is not a GitHub API token: a 401 here means "could not check", not "invalid".
      if (finding.error === "GitHub says the token is not valid") finding = { ...finding, error: "GitHub's API does not accept this token (it may be a Copilot-only token), so its scopes are unknown" };
      const d = describeFinding(finding, tokenMode);
      for (const line of d.lines) (d.warning ? process.stderr.write(`[taintwall-mcp] ${redactText(line).text}\n`) : log(redactText(line).text));
      clean = provenClean(finding);
    } else {
      log("token check: no GitHub token in an Authorization header for the remote server.");
    }
    if (tokenMode === "hold" && !clean) config = holdWrites(config);
  }
  const tg = await telegramSetup(p, config, log);
  if (typeof tg === "number") return tg;
  const maxEnv = Number(process.env.TAINTWALL_MCP_MAX_LINE_BYTES);
  let proxy: McpProxy;
  try {
    proxy = new McpProxy({
      config, dir, ...(tg ? { telegram: tg } : {}), customDir: dir !== join(homedir(), ".taintwall"), log, alertLog: (m: string) => process.stderr.write(`[taintwall-mcp] ${m}\n`),
      remote: { url, ...(headers ? { headers } : {}), secretValues, ...(p.remoteAllow.length ? { allow: p.remoteAllow } : {}), ...(p.remotePrivate ? { allowPrivate: true } : {}), ...(p.remoteTimeout !== undefined ? { timeoutMs: p.remoteTimeout } : {}) },
      ...(Number.isSafeInteger(maxEnv) && maxEnv > 0 ? { maxLineBytes: maxEnv } : {}),
    });
  } catch (e) {
    process.stderr.write(`taintwall-mcp: ${redactText((e as Error).message.replace(/^taintwall-mcp: /, "")).text}\n`);
    return 1;
  }
  for (const s of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(s, () => proxy.kill(s));
  return proxy.done;
}

main(process.argv.slice(2)).then((code) => process.exit(code), (e) => {
  process.stderr.write(`taintwall-mcp: ${(e as Error)?.message ?? e}\n`);
  process.exit(1);
});
