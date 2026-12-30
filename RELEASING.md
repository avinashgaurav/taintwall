# Releasing

A release is one tag push. `.github/workflows/release.yml` then checks the tag, runs the tests, publishes
`taintwall` and `taintwall-mcp` to npm (trusted publishing, with provenance), publishes
`packages/taintwall-mcp/server.json` to the MCP Registry, and creates the GitHub release from the CHANGELOG.

The build and tests run in a job with no publish credential. It packs both packages; the publishing job only
uploads those tarballs and runs no project code (no install, no build, no lifecycle scripts).

## Steps

1. On a branch, bump every version field and pin, and turn `## Unreleased` in CHANGELOG.md into the release heading:

   ```
   node scripts/bump-version.mjs 0.7.0 --dry-run   # look first
   node scripts/bump-version.mjs 0.7.0
   ```

   It edits package.json, package-lock.json, packages/taintwall-mcp/package.json and server.json,
   gemini-extension.json, the pins in TAINTWALL.md, commands/taintwall/*.toml and docs/mcp-proxy.md, and
   CHANGELOG.md.

2. Open a PR named `Release 0.7.0`, let CI pass, and merge it to main.

3. Right after the merge, tag the merge commit on main and push the tag. Do not wait: the merged docs and the
   Gemini extension already pin `taintwall@0.7.0`, which does not exist on npm until the release runs.

   ```
   git switch main && git pull
   git tag v0.7.0
   git push origin v0.7.0
   ```

4. Watch the `release` run in the Actions tab.

**Pre-releases.** A version with a hyphen (`0.7.0-rc.1`) needs `--allow-prerelease`, is published under the npm
`next` tag and is marked as a pre-release on GitHub. Avoid them unless you need one: the bump also moves the pins in
the docs and the Gemini extension to the pre-release, and the MCP Registry lists it as the server's newest version.

## What the workflow checks

- The tag's commit is on main.
- `node scripts/bump-version.mjs --check vX.Y.Z`: every version field and pin equals the tag, and CHANGELOG.md has a
  `## X.Y.Z (YYYY-MM-DD)` heading.
- Typecheck, the full test suite, the build and `npm pack --dry-run` for both packages.

If any check fails, nothing is published. Delete the tag (`git push origin :refs/tags/v0.7.0 && git tag -d v0.7.0`),
fix it on main, and tag again.

## If a publishing job fails

Fix the cause (for example a trusted publisher setting on npmjs.com), then open the failed run and click
**Re-run failed jobs**. Do not push a new tag or start a new run for the same version. npm trusts this repository
and the workflow filename `release.yml`; renaming the file breaks publishing until the npm setting is updated. Each publishing step checks first and skips what already exists
(the npm version, the MCP Registry version, the GitHub release), so a re-run only does what is missing.

There is no manual trigger on purpose.

## One-time setup (repository owner)

1. **npm trusted publisher, for both packages.** On npmjs.com open `taintwall` > Settings > Trusted Publisher >
   GitHub Actions and enter: owner `avinashgaurav`, repository `taintwall`, workflow filename `release.yml`,
   environment left empty. Do the same for `taintwall-mcp`.
2. **Then lock npm tokens out (recommended).** In the same settings page choose "Require two-factor authentication
   and disallow tokens", for both packages. Trusted publishing keeps working.
3. **Tag protection (recommended).** Repository Settings > Rules > Rulesets > New tag ruleset: target `v*`, turn on
   **Restrict creations** and **Restrict deletions**, and add yourself to the bypass list. Then only you can push or
   delete release tags.
4. Nothing to set up for the MCP Registry: `mcp-publisher login github-oidc` proves the repository owns the
   `io.github.avinashgaurav/*` namespace. No secrets are needed for any step.

## Updating pinned tools

Actions are pinned to full commit SHAs, with the version in a comment. mcp-publisher is pinned by version and the
SHA-256 of its linux_amd64 tarball (`MCP_PUBLISHER_VERSION` and `MCP_PUBLISHER_SHA256` at the top of release.yml).
