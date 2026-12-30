#!/usr/bin/env node
// Bumps every place that carries the release version, or checks that they all match.
//
//   node scripts/bump-version.mjs 0.7.0             write the new version everywhere
//   node scripts/bump-version.mjs 0.7.0 --dry-run   print the changes, write nothing
//   node scripts/bump-version.mjs 0.7.0-rc.1 --allow-prerelease   pre-releases need the flag
//   node scripts/bump-version.mjs --check v0.7.0    exit 1 unless every place says 0.7.0 (used by release.yml)
//
// Options: --root <dir> (default: the repo root), --date YYYY-MM-DD (default: today, UTC).
//
// Edits are targeted string replacements, so files keep their formatting. Each JSON file is parsed again after the
// edit and compared with the expected object, so an edit that touched anything else fails before writing.
// The new version must be higher than the current one. Every file is written to a temp file first and then renamed
// into place, so a failed run leaves the files as they were.
import { readFileSync, writeFileSync, readdirSync, existsSync, renameSync, rmSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const MCP_DIR = "packages/taintwall-mcp";

function parseArgs(argv) {
  const opts = { root: join(dirname(fileURLToPath(import.meta.url)), ".."), dryRun: false, check: false, allowPrerelease: false, date: null, version: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--check") opts.check = true;
    else if (a === "--allow-prerelease") opts.allowPrerelease = true;
    else if (a === "--root") opts.root = argv[++i];
    else if (a === "--date") opts.date = argv[++i];
    else if (a.startsWith("-")) throw new Error(`unknown option ${a}`);
    else if (opts.version === null) opts.version = a.replace(/^v/, "");
    else throw new Error(`unexpected argument ${a}`);
  }
  if (!opts.version) throw new Error("usage: bump-version.mjs <x.y.z> [--dry-run] | --check <vX.Y.Z>");
  if (!SEMVER.test(opts.version)) throw new Error(`not a version: ${opts.version}`);
  if (opts.date !== null && !/^\d{4}-\d{2}-\d{2}$/.test(opts.date)) throw new Error(`not a date: ${opts.date}`);
  return opts;
}

/** Semver precedence: negative if a < b, 0 if equal, positive if a > b. */
function compareVersions(a, b) {
  const split = (v) => {
    const [core, pre] = v.split(/-(.*)/s);
    return { nums: core.split(".").map(Number), pre: pre ? pre.split(".") : [] };
  };
  const x = split(a);
  const y = split(b);
  for (let i = 0; i < 3; i++) if (x.nums[i] !== y.nums[i]) return x.nums[i] - y.nums[i];
  if (!x.pre.length || !y.pre.length) return y.pre.length - x.pre.length; // a release outranks its pre-releases
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    if (x.pre[i] === undefined) return -1;
    if (y.pre[i] === undefined) return 1;
    if (x.pre[i] === y.pre[i]) continue;
    const xn = /^\d+$/.test(x.pre[i]);
    const yn = /^\d+$/.test(y.pre[i]);
    if (xn && yn) return Number(x.pre[i]) - Number(y.pre[i]);
    if (xn !== yn) return xn ? -1 : 1;
    return x.pre[i] < y.pre[i] ? -1 : 1;
  }
  return 0;
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Files that pin taintwall or taintwall-mcp by version (test/gemini-extension.test.ts checks the same set). */
function pinFiles(root) {
  const toml = existsSync(join(root, "commands/taintwall"))
    ? readdirSync(join(root, "commands/taintwall")).filter((f) => f.endsWith(".toml")).sort().map((f) => `commands/taintwall/${f}`)
    : [];
  return ["gemini-extension.json", "TAINTWALL.md", ...toml, "docs/mcp-proxy.md"].filter((f) => existsSync(join(root, f)));
}

const PIN = /\btaintwall(?:-mcp)?@([0-9A-Za-z.+-]+)/g;

/** Replace `pattern` in text; fail unless it matched exactly `count` times (or at least once if count is null). */
function replaceCounted(file, text, pattern, replacement, count) {
  const n = (text.match(pattern.global ? pattern : new RegExp(pattern.source, `${pattern.flags}g`)) ?? []).length;
  const out = text.replace(pattern, replacement);
  if (count === null ? n === 0 : n !== count) {
    throw new Error(`${file}: expected ${count === null ? "at least one" : count} match(es) of ${pattern}, found ${n}`);
  }
  return out;
}

function bump(root, version, date, allowPrerelease) {
  const read = (f) => readFileSync(join(root, f), "utf8");
  const pkg = JSON.parse(read("package.json"));
  const old = pkg.version;
  if (old === version) throw new Error(`package.json is already at ${version}`);
  if (compareVersions(version, old) < 0) throw new Error(`${version} is lower than the current ${old}; refusing to downgrade`);
  if (version.includes("-") && !allowPrerelease) {
    throw new Error(`${version} is a pre-release (published under the npm "next" tag); pass --allow-prerelease if you mean it`);
  }
  // Every other version field must already agree with package.json, so the bump starts from a consistent state.
  const before = check(root, old).filter((m) => !m.startsWith("CHANGELOG.md"));
  if (before.length) throw new Error(`these do not match package.json (${old}); fix them by hand first:\n  ${before.join("\n  ")}`);
  const v = (x) => new RegExp(`("version":\\s*")${escape(x)}(")`);
  const changes = new Map(); // file -> new text

  const json = (file, edit, expect) => {
    const before = read(file);
    const after = edit(before);
    const want = JSON.parse(before);
    expect(want);
    let got;
    try {
      got = JSON.parse(after);
    } catch (err) {
      throw new Error(`${file}: the edit broke the JSON (${err.message})`);
    }
    if (!isDeepStrictEqual(got, want)) throw new Error(`${file}: the edit changed more than the version fields`);
    changes.set(file, after);
  };

  // package.json: the top-level "version" is the first one in the file.
  json("package.json", (t) => t.replace(v(old), `$1${version}$2`), (o) => { o.version = version; });

  // package-lock.json: the root and packages[""] carry the version, as its first two "version" keys.
  json(
    "package-lock.json",
    (t) => t.replace(v(old), `$1${version}$2`).replace(v(old), `$1${version}$2`),
    (o) => { o.version = version; o.packages[""].version = version; },
  );

  // The taintwall-mcp wrapper: its own version and its dependency on taintwall.
  json(
    `${MCP_DIR}/package.json`,
    (t) => replaceCounted(`${MCP_DIR}/package.json`, t.replace(/("version":\s*")[^"]*(")/, `$1${version}$2`), /("taintwall":\s*")[^"]*(")/g, `$1^${version}$2`, 1),
    (o) => { o.version = version; o.dependencies.taintwall = `^${version}`; },
  );

  // server.json: the server version and the npm package version.
  json(
    `${MCP_DIR}/server.json`,
    (t) => replaceCounted(`${MCP_DIR}/server.json`, t, /("version":\s*")[^"]*(")/g, `$1${version}$2`, 2),
    (o) => { o.version = version; o.packages[0].version = version; },
  );

  // Pins in the Gemini extension files and docs. gemini-extension.json also gets its own version.
  for (const file of pinFiles(root)) {
    let text = changes.get(file) ?? read(file);
    if (file === "gemini-extension.json") text = text.replace(/("version":\s*")[^"]*(")/, `$1${version}$2`);
    const stale = [...text.matchAll(PIN)].filter((m) => m[1] !== old);
    if (stale.length) throw new Error(`${file}: pin ${stale[0][0]} is not at ${old}; fix it by hand first`);
    text = text.replace(new RegExp(`(\\btaintwall(?:-mcp)?@)${escape(old)}(?![0-9A-Za-z.+-])`, "g"), `$1${version}`);
    if (file === "gemini-extension.json") {
      const want = JSON.parse(read(file));
      want.version = version;
      want.mcpServers = JSON.parse(JSON.stringify(want.mcpServers).replace(new RegExp(`(\\btaintwall(?:-mcp)?@)${escape(old)}(?![0-9A-Za-z.+-])`, "g"), `$1${version}`));
      if (!isDeepStrictEqual(JSON.parse(text), want)) throw new Error(`${file}: the edit changed more than the version fields`);
    }
    changes.set(file, text);
  }

  // CHANGELOG.md: "## Unreleased" becomes the release heading.
  changes.set(
    "CHANGELOG.md",
    replaceCounted("CHANGELOG.md", read("CHANGELOG.md"), /^## Unreleased[ \t]*$/m, `## ${version} (${date})`, 1),
  );

  return { old, changes };
}

/** Every place that must equal `version`. Returns a list of mismatches. */
function check(root, version) {
  const read = (f) => readFileSync(join(root, f), "utf8");
  const bad = [];
  const eq = (where, got, want) => { if (got !== want) bad.push(`${where}: ${got} (want ${want})`); };
  const pkg = JSON.parse(read("package.json"));
  const lock = JSON.parse(read("package-lock.json"));
  const mcp = JSON.parse(read(`${MCP_DIR}/package.json`));
  const server = JSON.parse(read(`${MCP_DIR}/server.json`));
  const gemini = JSON.parse(read("gemini-extension.json"));
  eq("package.json version", pkg.version, version);
  eq("package-lock.json version", lock.version, version);
  eq('package-lock.json packages[""].version', lock.packages[""].version, version);
  eq(`${MCP_DIR}/package.json version`, mcp.version, version);
  eq(`${MCP_DIR}/package.json dependencies.taintwall`, mcp.dependencies?.taintwall, `^${version}`);
  eq(`${MCP_DIR}/server.json version`, server.version, version);
  eq(`${MCP_DIR}/server.json packages[0].version`, server.packages?.[0]?.version, version);
  eq("gemini-extension.json version", gemini.version, version);
  for (const file of pinFiles(root)) for (const m of read(file).matchAll(PIN)) eq(`${file} ${m[0]}`, m[1], version);
  if (!new RegExp(`^## ${escape(version)} \\(\\d{4}-\\d{2}-\\d{2}\\)[ \\t]*$`, "m").test(read("CHANGELOG.md"))) {
    bad.push(`CHANGELOG.md: no "## ${version} (YYYY-MM-DD)" heading`);
  }
  return bad;
}

function printDiff(root, changes) {
  for (const [file, after] of changes) {
    const a = readFileSync(join(root, file), "utf8").split("\n");
    const b = after.split("\n");
    console.log(`--- ${file}\n+++ ${file}`);
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      if (a[i] !== b[i]) {
        if (a[i] !== undefined) console.log(`${i + 1}: -${a[i]}`);
        if (b[i] !== undefined) console.log(`${i + 1}: +${b[i]}`);
      }
    }
  }
}

try {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.check) {
    const bad = check(opts.root, opts.version);
    if (bad.length) {
      console.error(`Version mismatch for ${opts.version}:\n  ${bad.join("\n  ")}`);
      process.exit(1);
    }
    console.log(`Every version field and pin is ${opts.version}.`);
  } else {
    const date = opts.date ?? new Date().toISOString().slice(0, 10);
    const { old, changes } = bump(opts.root, opts.version, date, opts.allowPrerelease);
    if (opts.dryRun) {
      printDiff(opts.root, changes);
      console.log(`\nDry run: ${old} -> ${opts.version}, ${changes.size} files, nothing written.`);
    } else {
      // Write every temp file first; only when all are written, rename them into place.
      const tmp = [...changes].map(([file, text]) => [join(opts.root, file), `${join(opts.root, file)}.bump-tmp`, text]);
      try {
        for (const [, t, text] of tmp) writeFileSync(t, text);
      } catch (err) {
        for (const [, t] of tmp) rmSync(t, { force: true });
        throw new Error(`could not write the new files, nothing was changed (${err.message})`);
      }
      for (const [f, t] of tmp) renameSync(t, f);
      const bad = check(opts.root, opts.version);
      if (bad.length) {
        throw new Error(`FILES WERE CHANGED (${[...changes.keys()].join(", ")}), but these still disagree; review with git diff:\n  ${bad.join("\n  ")}`);
      }
      console.log(`Bumped ${old} -> ${opts.version} in ${changes.size} files:\n  ${[...changes.keys()].join("\n  ")}`);
    }
  }
} catch (err) {
  console.error(`bump-version: ${err.message}`);
  process.exit(2);
}
