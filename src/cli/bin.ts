#!/usr/bin/env node
// taintwall: the command line. See ./main.ts.
import { agHookDeny, isAntigravityHookCall } from "./antigravity-guard.js";

const argv = process.argv.slice(2);
// Antigravity lets a call through when its hook fails, so a hook call that crashes (even while taintwall loads) still
// answers with a deny.
const agHook = argv[0] === "hook" && isAntigravityHookCall(argv.slice(1));
const fail = (e: unknown) => {
  try { process.stderr.write(`taintwall: ${(e as Error)?.message ?? e}\n`); } catch { /* stderr closed */ }
  if (agHook) { process.stdout.write(agHookDeny()); process.exitCode = 0; } else process.exitCode = 2;
};

try {
  const { runCli } = await import("./main.js");
  await runCli(argv, { out: (t) => process.stdout.write(`${t}\n`), err: (t) => process.stderr.write(`${t}\n`), raw: (t) => process.stdout.write(t) }).then(
    (code) => { process.exitCode = code; },
    fail,
  );
} catch (e) { fail(e); }
