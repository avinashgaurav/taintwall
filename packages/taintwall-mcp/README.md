<h1>
  <img alt="taintwall" src="https://raw.githubusercontent.com/avinashgaurav/taintwall/main/docs/assets/logo-light-bg.png" height="48">
</h1>

**taintwall-mcp**: a safety proxy for any stdio MCP server, or a remote one over Streamable HTTP (`--remote`). Once your AI client has read outside text (an email, a web page, a file), risky tool calls wait for your approval, and results are redacted.

[![npm](https://img.shields.io/npm/v/taintwall-mcp?color=1C3FAA)](https://www.npmjs.com/package/taintwall-mcp) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-listed-1C3FAA)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.avinashgaurav/taintwall-mcp) [![license](https://img.shields.io/badge/license-MIT-1C3FAA)](https://github.com/avinashgaurav/taintwall/blob/main/LICENSE)

The short name for the MCP proxy in [taintwall](https://github.com/avinashgaurav/taintwall). It holds no code of its own: it installs `taintwall` and starts the proxy that ships inside it.

```
npx -y taintwall-mcp -- <your MCP server command> [args...]
```

For the filesystem server, `--preset filesystem` sets sensible tool levels without a config file:

```
npx -y taintwall-mcp --preset filesystem -- npx -y @modelcontextprotocol/server-filesystem /path/to/folder
```

This is the same as `npx -y -p taintwall taintwall-mcp ...`. Setup, config and the approve / deny commands are in the [proxy guide](https://github.com/avinashgaurav/taintwall/blob/main/docs/mcp-proxy.md).

Install one or the other globally, not both: each one adds a `taintwall-mcp` command.

MIT licence.
