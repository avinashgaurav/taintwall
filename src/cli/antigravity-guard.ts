// Antigravity CLI lets a tool call through when its hook exits non-zero or prints no valid decision. These helpers let
// the command line answer a hook call with a deny (exit 0, JSON) on any failure, even before the rest of taintwall
// loads. No imports, so a broken install still reaches them.

/** A hook call to taintwall hook antigravity, as opposed to --status, --clear, --clear-all or --help. */
export function isAntigravityHookCall(argv: readonly string[]): boolean {
  return argv[0] === "antigravity" && !argv.some((a) => ["--status", "--clear", "--clear-all", "-h", "--help"].includes(a));
}

export const AG_HOOK_ERROR = "taintwall could not run its Antigravity hook (a bad option in hooks.json, or an internal error), so it stopped this call. Tell the user to run taintwall hook antigravity in a terminal to see the error. Do not try another way.";

export const agHookDeny = (): string => `${JSON.stringify({ decision: "deny", reason: AG_HOOK_ERROR })}\n`;
