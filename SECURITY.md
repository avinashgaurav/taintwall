# Security

taintwall is a safety library, so a bug in it can let an agent do something it shouldn't. Reports are very welcome.

## Reporting a vulnerability

**Please don't open a public issue.** Report it privately on GitHub instead:
[Security, then "Report a vulnerability"](https://github.com/avinashgaurav/taintwall/security/advisories/new).

Helpful to include:
- what an attacker can do (for example: a critical tool runs without a valid approval, or a secret is not redacted)
- the smallest code or input that shows it
- the version you used

You'll get a reply within 7 days. Once a fix is out, the advisory is published with credit to you, unless you'd rather stay anonymous.

## What counts

In scope: any way to run a gated tool without a valid approval, replay or reuse an approval, skip taint gating, get past
the path rules or the safe fetch checks, leak a value that redaction claims to hide, or make the library slow down badly
on hostile input.

Not a vulnerability on its own: anything listed under "What taintwall does not do" in the README (for example, a tool
you marked `read` that actually sends email), or a prompt injection that fools the model but whose actions are still
stopped by the gate.

## Supported versions

Only the latest release gets security fixes while the version is 0.x.
