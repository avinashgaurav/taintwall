# Contributing

Thanks for helping. Bug reports, docs fixes and new adapters are all welcome.

## Before you start

- For a bug, open an issue with the smallest example that shows it.
- For a new feature or adapter, open an issue first so we can agree on the shape before you write code.
- For a security problem, don't open an issue: see [SECURITY.md](SECURITY.md).

## Set up

```bash
git clone https://github.com/avinashgaurav/taintwall.git
cd taintwall
npm ci
npm test            # all tests
npm run typecheck
npm run build
```

Node 20 or later. The Postgres tests use an in-memory database (PGlite), so you don't need Postgres installed.

The dev dependencies `@opentelemetry/exporter-trace-otlp-http` and `@opentelemetry/sdk-trace-node` are not used by
taintwall. They are pinned only so npm can install `genkit` next to `@strands-agents/sdk`: without them, genkit's
older OpenTelemetry packages clash with the Strands SDK's optional peers and `npm install` fails. Remove them when that
clash is gone.

## Pull requests

- One change per pull request, with a test that fails without it.
- Keep the one runtime dependency (`undici`). A new dependency needs a strong reason.
- Fail closed: if the library can't tell whether something is safe, it should ask for approval or block, never allow.
- If you change what the README promises, change the README in the same pull request.
- Write plainly in docs and messages: short sentences, no jargon where a plain word works.

## The benchmark

`bench/agentdojo` is Python. See its README to run it. The free run needs no API key.
