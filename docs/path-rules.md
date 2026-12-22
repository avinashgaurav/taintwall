# Path rules

[Back to the README](../README.md)

```ts
createGuard({
  tools: [defineTool({ name: "write_file", level: "write", pathArgs: ["path"], run: writeFile })],
  paths: { root: "/work/repo", allow: ["src/**", "docs/**"], deny: ["test/**", ".github/**", "**/*.env"] },
});
```

Paths are resolved against `root` first, so `../` and absolute paths outside it are refused. Paths starting with `~` or containing `$` are refused too. `deny` wins over `allow`. Matching ignores case on macOS and Windows (set `caseInsensitive` to change it). Symbolic links are not followed: if your tool can follow a link out of the folder, resolve the real path in the tool.
