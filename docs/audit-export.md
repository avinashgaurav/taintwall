# Audit export

`taintwall audit export` turns taintwall's audit logs into one file you can hand to an auditor, a security team or a
customer: what happened, when, in which agent, and whether each log's tamper check still holds.

```bash
taintwall audit export                                # a readable report on screen (Markdown)
taintwall audit export --out audit.md                 # the same, to a file
taintwall audit export --format csv --out audit.csv   # one row per event, for a spreadsheet
taintwall audit export --format json --since 2026-12-01
```

## What it reads

- The hook logs in the taintwall folder (default `~/.taintwall`, or `$TAINTWALL_DIR`, or `--dir`):
  `claude-code/audit.jsonl`, `codex/audit.jsonl`, `copilot/audit.jsonl` and `antigravity/audit.jsonl`.
- Any other taintwall audit log you name with `--file path/to/audit.jsonl` (for example one written by
  `FileAuditStore` in your own app). Its `key` file must be in the same folder.

It only reads. It never changes a log, and it never creates a key.

## What the report shows

1. **Logs:** each file, its agent, how many entries, the first and last time, and the **chain** result.
2. **Events by agent and outcome:** counts of `tainted` (the session read outside text or secrets),
   `needs_approval` (a call waited for a person), `approved` (a person let it through) and `blocked`.
3. **Events:** every entry, oldest first: time (UTC), agent, session, tool, outcome and reason.

Each log is a hash chain: every entry is signed (HMAC-SHA256, with the `key` file next to the log) together with the
entry before it. A changed, inserted or reordered entry, or one removed from the middle, breaks the chain from that
point, and the report says which entry: `NOT intact: entry 12 was changed`. A log with no key, or a key that is not a
private plain file in taintwall's format, is shown as not checked. The Logs table also lists each log's last entry
(its place and hash): keep a copy of the report elsewhere, and a later export shows whether entries were removed from
the end, which the chain alone cannot tell.

Reasons are redacted again on the way out, and secret values were never written to the log in the first place.
CSV cells that start with `=`, `+`, `-` or `@` get a leading `'`, so a spreadsheet does not run them as formulas.

## Exit codes

`0` every chain checks out, `1` a chain is not intact or could not be checked (or no logs were found), `2` usage error.
So `taintwall audit export --out audit.md || echo "check the chains"` works in a script or a scheduled job.

## Limits

- **The MCP proxy (`taintwall-mcp`) prints its events to stderr; it does not keep a log file**, so it is not in the
  export. Capture its stderr if you need it.
- "Checks out" shows the log was not edited by someone without the key. Anyone who can read the `key` file (you, and
  anything running as you) could rewrite the whole log and re-sign it, so it is not independent proof; keep a copy of
  the export somewhere else if that matters.
- Entries removed from the end are not detected by the chain itself (compare with an earlier export's last entry).
- A log copied or moved to another folder fails with "belongs to another chain", because the chain includes the log's
  full path. Export it where it was written.
- The Markdown report lists at most 5,000 events (`--limit`); CSV and JSON list all.
- Logs over 200 MB are not read.
