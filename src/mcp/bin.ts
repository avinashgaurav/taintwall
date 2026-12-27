#!/usr/bin/env node
// taintwall-mcp: guard any stdio MCP server without writing code.
//
//   taintwall-mcp [--config taintwall.mcp.json] [--dir ~/.taintwall] [--quiet] -- <server command> [args...]
//   taintwall-mcp pending [--dir d] [--json]
//   taintwall-mcp approve <id> [--dir d]
//   taintwall-mcp deny <id> [--dir d]
//   taintwall-mcp show <id> [--dir d]
//   taintwall-mcp secret set|list|delete [name] [--secret-store keychain|libsecret|file]
import { homedir } from "node:os";
import { join } from "node:path";
import { approveCommand, denyCommand, pendingCommand, readHidden, secretCommand, showCommand, terminalIO } from "./cli.js";
import { loadConfig, resolvePath, type ProxyConfig } from "./config.js";
import { envPassphrase, openSecretStore, parseEnvSecret, resolveEnvSecrets, type PassphraseSource } from "./secrets.js";
import { redactText } from "../redact.js";
import { McpProxy } from "./proxy.js";

const HELP = `taintwall-mcp: a safety proxy for any MCP server that runs over stdio.

Run a server through it:
  taintwall-mcp [--config taintwall.mcp.json] [--dir ~/.taintwall] [--quiet] -- <command> [args...]

Answer approvals (in a terminal):
  taintwall-mcp pending [--json]
  taintwall-mcp approve <id>
  taintwall-mcp deny <id>
  taintwall-mcp show <id>       every argument of a waiting call, in full

Keep API keys out of the AI app (the proxy gives them only to the server):
  taintwall-mcp secret set <name>      asks for the value; never takes it from the command line
  taintwall-mcp secret list | delete <name>

Options:
  --config <file>  JSON (or .js/.mjs) config: which tools bring in outside text, which are risky, budgets.
  --dir <folder>   Where waiting approvals and the signing key live. Default ~/.taintwall or $TAINTWALL_DIR.
  --quiet          Log only errors (logs go to stderr; stdout is the MCP protocol).
  --env-secret VAR=name   Give the server the secret <name> as $VAR (repeatable; same as "env" in the config).
  --secret-store <kind>   keychain, libsecret or file. Default: Keychain on macOS, secret-tool on Linux, else file.

Docs: https://github.com/avinashgaurav/taintwall/blob/main/docs/mcp-proxy.md`;

interface Parsed { config?: string; dir?: string; secretStore?: string; envSecrets: [string, string][]; quiet: boolean; json: boolean; help: boolean; positional: string[]; command: string[] }

export function parseArgs(argv: string[]): Parsed {
  const p: Parsed = { quiet: false, json: false, help: false, envSecrets: [], positional: [], command: [] };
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
    else if (a === "--dir" || a.startsWith("--dir=")) p.dir = takeValue("--dir");
    else if (a === "--secret-store" || a.startsWith("--secret-store=")) p.secretStore = takeValue("--secret-store");
    else if (a === "--env-secret" || a.startsWith("--env-secret=")) p.envSecrets.push(parseEnvSecret(takeValue("--env-secret")));
    else if (a === "--quiet" || a === "-q") p.quiet = true;
    else if (a === "--json") p.json = true;
    else if (a === "--help" || a === "-h") p.help = true;
    // Anything else is a positional, even if it starts with "-" (approval ids can).
    else p.positional.push(a);
  }
  return p;
}

const defaultDir = () => process.env.TAINTWALL_DIR ? resolvePath(process.env.TAINTWALL_DIR, process.cwd()) : join(homedir(), ".taintwall");

async function main(argv: string[]): Promise<number> {
  let p: Parsed;
  try { p = parseArgs(argv); } catch (e) { process.stderr.write(`taintwall-mcp: ${(e as Error).message}\n`); return 2; }
  const sub = p.command.length ? undefined : p.positional[0];
  if (p.help || (!sub && !p.command.length)) { (p.help ? process.stdout : process.stderr).write(`${HELP}\n`); return p.help ? 0 : 2; }

  let config: ProxyConfig = {};
  let base = process.cwd();
  if (p.config) {
    try { ({ config, base } = await loadConfig(p.config)); } catch (e) { process.stderr.write(`${(e as Error).message}\n`); return 2; }
  }
  const dir = p.dir ? resolvePath(p.dir, process.cwd()) : config.approvals?.dir ? resolvePath(config.approvals.dir, base) : defaultDir();
  if (config.paths?.root) config.paths = { ...config.paths, root: resolvePath(config.paths.root, base) };

  const io = terminalIO();
  if (sub === "secret") {
    // In a terminal the passphrase (file store only) is asked for, twice when the file is new.
    const passphrase: PassphraseSource = async (confirm) => {
      const fromEnv = await envPassphrase(confirm);
      if (fromEnv) return fromEnv;
      const a = await readHidden("Passphrase for the encrypted secrets file: ");
      if (!a || !confirm) return a;
      const b = await readHidden("Type it again: ");
      if (a !== b) throw new Error("taintwall-mcp: the two passphrases differ; nothing was saved");
      return a;
    };
    try {
      return await secretCommand(p.positional.slice(1), openSecretStore({ dir, ...(p.secretStore ? { kind: p.secretStore } : {}), passphrase }), io);
    } catch (e) {
      io.err(redactText((e as Error).message).text);
      return 1;
    }
  }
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

  const [command, ...args] = p.command;
  if (!command) { process.stderr.write(`${HELP}\n`); return 2; }
  const log = p.quiet ? () => {} : (m: string) => process.stderr.write(`[taintwall-mcp] ${m}\n`);
  if (!p.config) process.stderr.write("[taintwall-mcp] no --config given: every tool call will wait for a person's approval. See docs/mcp-proxy.md to list your tools.\n");
  // Secrets for the server: read now, set only in the server's environment. One missing means no start.
  const envMap: Record<string, string> = {};
  for (const [k, v] of Object.entries(config.env ?? {})) envMap[k] = v.secret;
  for (const [k, v] of p.envSecrets) envMap[k] = v;
  let secretEnv: Record<string, string> = {};
  if (Object.keys(envMap).length) {
    try {
      secretEnv = await resolveEnvSecrets(envMap, openSecretStore({ dir, ...(p.secretStore ? { kind: p.secretStore } : {}) }));
    } catch (e) {
      process.stderr.write(`${redactText((e as Error).message).text}\n`);
      return 1;
    }
    log(`gave the server ${Object.keys(secretEnv).length} secret(s): ${Object.keys(secretEnv).sort().join(", ")}`);
  }
  // Only for tests: a smaller message limit.
  const maxEnv = Number(process.env.TAINTWALL_MCP_MAX_LINE_BYTES);
  let proxy: McpProxy;
  try {
    proxy = new McpProxy({ config, dir, customDir: dir !== join(homedir(), ".taintwall"), command, args, log, secretEnv, ...(Number.isSafeInteger(maxEnv) && maxEnv > 0 ? { maxLineBytes: maxEnv } : {}) });
  } catch (e) {
    process.stderr.write(`taintwall-mcp: ${(e as Error).message}\n`);
    return 1;
  }
  for (const s of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(s, () => proxy.kill(s));
  return proxy.done;
}

main(process.argv.slice(2)).then((code) => process.exit(code), (e) => {
  process.stderr.write(`taintwall-mcp: ${(e as Error)?.message ?? e}\n`);
  process.exit(1);
});
