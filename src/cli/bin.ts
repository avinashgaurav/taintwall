#!/usr/bin/env node
// taintwall: the command line. See ./main.ts.
import { runCli } from "./main.js";

runCli(process.argv.slice(2), { out: (t) => process.stdout.write(`${t}\n`), err: (t) => process.stderr.write(`${t}\n`), raw: (t) => process.stdout.write(t) }).then(
  (code) => { process.exitCode = code; },
  (e) => {
    process.stderr.write(`taintwall: ${(e as Error)?.message ?? e}\n`);
    // Antigravity lets a call through when its hook fails, so a crash there still answers with a deny.
    const a = process.argv.slice(2);
    if (a[0] === "hook" && a[1] === "antigravity" && !a.some((x) => ["--status", "--clear", "--clear-all", "-h", "--help"].includes(x))) {
      process.stdout.write(`${JSON.stringify({ decision: "deny", reason: "taintwall could not run its Antigravity hook, so it stopped this call. Tell the user to run taintwall hook antigravity in a terminal to see the error." })}\n`);
      process.exitCode = 0;
      return;
    }
    process.exitCode = 2;
  },
);
