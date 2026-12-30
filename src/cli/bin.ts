#!/usr/bin/env node
// taintwall: the command line. See ./main.ts.
import { runCli } from "./main.js";

runCli(process.argv.slice(2), { out: (t) => process.stdout.write(`${t}\n`), err: (t) => process.stderr.write(`${t}\n`), raw: (t) => process.stdout.write(t) }).then(
  (code) => { process.exitCode = code; },
  (e) => { process.stderr.write(`taintwall: ${(e as Error)?.message ?? e}\n`); process.exitCode = 2; },
);
