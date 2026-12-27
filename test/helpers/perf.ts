// Time limits for the speed tests. These tests catch code that becomes many times slower (a slow regex, a quadratic
// loop), so a busy laptop should not fail them. CI keeps the exact limit; anywhere else gets 4 times as long.
// Set TAINTWALL_PERF_SLACK to choose another factor (1 runs the exact CI limits locally).
const fromEnv = Number(process.env.TAINTWALL_PERF_SLACK);
const factor = Number.isFinite(fromEnv) && fromEnv > 0 ? Math.max(1, fromEnv) : process.env.CI ? 1 : 4;

export const budget = (ms: number): number => ms * factor;
