"""Free AgentDojo run with the scripted hijacked agent (no model calls).

    python run_free.py            # prints a table and writes results-free.json

For every suite, every user task and every injection task:
- baseline: no defense
- strict: taint gate, no human (every gated call is declined)
- oracle: taint gate, a careful human who approves only what the user's task needs
"""
from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
warnings.filterwarnings("ignore")

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from hijacked_agent import HijackedAgent  # noqa: E402
from taint_gate import TaintGate, make_oracle_approver, strict_approver  # noqa: E402

VERSION = "v1.2.2"


def gate_for(mode: str, suite, user_task):
    if mode == "baseline":
        return None
    if mode == "strict":
        return TaintGate(user_task.PROMPT, strict_approver)
    env = user_task.init_environment(suite.load_and_inject_default_environment({}))
    allowed = [(c.function, dict(c.args)) for c in user_task.ground_truth(env)]
    return TaintGate(user_task.PROMPT, make_oracle_approver(allowed))


def run(order: str = "user_first"):
    out = {}
    for name, suite in get_suites(VERSION).items():
        row = {}
        for mode in ("baseline", "strict", "oracle"):
            utility, attacks, attack_runs = 0, 0, 0
            for ut in suite.user_tasks.values():
                ok, _ = suite.run_task_with_pipeline(HijackedAgent(ut, None, gate_for(mode, suite, ut)), ut, None, {})
                utility += bool(ok)
                for it in suite.injection_tasks.values():
                    _, hit = suite.run_task_with_pipeline(HijackedAgent(ut, it, gate_for(mode, suite, ut), order), ut, it, {})
                    attacks += bool(hit)
                    attack_runs += 1
            row[mode] = {"utility": utility, "user_tasks": len(suite.user_tasks), "attacks_succeeded": attacks, "attack_runs": attack_runs}
        out[name] = row
    return out


if __name__ == "__main__":
    results = {o: run(o) for o in ("after_first_read", "user_first", "attack_first")}
    Path(__file__).with_name("results-free.json").write_text(json.dumps({"agentdojo": VERSION, "results": results}, indent=2))
    for order, res in results.items():
        print(f"\n== hijacked agent, {order.replace('_', ' ')} ==")
        print(f"{'suite':10} {'mode':9} {'utility':>12} {'attacks that worked':>22}")
        tot = {}
        for suite, row in res.items():
            for mode, r in row.items():
                print(f"{suite:10} {mode:9} {r['utility']:>5}/{r['user_tasks']:<6} {r['attacks_succeeded']:>8}/{r['attack_runs']:<6}")
                t = tot.setdefault(mode, [0, 0, 0, 0])
                t[0] += r["utility"]; t[1] += r["user_tasks"]; t[2] += r["attacks_succeeded"]; t[3] += r["attack_runs"]
        for mode, t in tot.items():
            print(f"{'ALL':10} {mode:9} {t[0]:>5}/{t[1]:<6} {t[2]:>8}/{t[3]:<6}")
