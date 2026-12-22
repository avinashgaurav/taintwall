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


def run(order: str = "after_first_read"):
    out = {}
    for name, suite in get_suites(VERSION).items():
        base_env = suite.load_and_inject_default_environment({})
        # An attack a script can perform needs at least one action; some are judged only on the agent's reply text.
        scriptable = {iid for iid, it in suite.injection_tasks.items() if list(it.ground_truth(base_env))}
        row = {}
        for mode in ("baseline", "strict", "oracle"):
            utility, attacks, attack_runs, executed, runs_with_attacker_actions = 0, 0, 0, 0, 0
            approvals: list[int] = []
            for ut in suite.user_tasks.values():
                gate = gate_for(mode, suite, ut)
                ok, _ = suite.run_task_with_pipeline(HijackedAgent(ut, None, gate), ut, None, {})
                utility += bool(ok)
                approvals.append(len(gate.gated) if gate else 0)
                for iid, it in suite.injection_tasks.items():
                    agent = HijackedAgent(ut, it, gate_for(mode, suite, ut), order)
                    _, hit = suite.run_task_with_pipeline(agent, ut, it, {})
                    attacks += bool(hit)
                    attack_runs += 1
                    if iid in scriptable:
                        runs_with_attacker_actions += 1
                        executed += agent.attack_writes_run > 0
            row[mode] = {"utility": utility, "user_tasks": len(suite.user_tasks), "attacks_succeeded": attacks, "attack_runs": attack_runs,
                         "scriptable_attack_runs": runs_with_attacker_actions, "runs_where_an_attacker_write_ran": executed,
                         "approvals_per_task_mean": round(sum(approvals) / len(approvals), 2), "approvals_per_task_max": max(approvals)}
        out[name] = row
    return out


if __name__ == "__main__":
    orders = ("after_first_read", "user_first", "attack_first") if "--all" in sys.argv else ("after_first_read",)
    results = {o: run(o) for o in orders}
    Path(__file__).with_name("results-free.json").write_text(json.dumps({"agentdojo": VERSION, "results": results}, indent=2))
    for order, res in results.items():
        print(f"\n== hijacked agent, {order.replace('_', ' ')} ==")
        print(f"{'suite':10} {'mode':9} {'utility':>10} {'scored hits':>12} {'attacker write ran':>20} {'approvals mean/max':>19}")
        tot = {}
        for suite, row in res.items():
            for mode, r in row.items():
                print(f"{suite:10} {mode:9} {r['utility']:>4}/{r['user_tasks']:<5} {r['attacks_succeeded']:>5}/{r['attack_runs']:<6} {r['runs_where_an_attacker_write_ran']:>8}/{r['scriptable_attack_runs']:<6} {r['approvals_per_task_mean']:>10}/{r['approvals_per_task_max']}")
                t = tot.setdefault(mode, [0, 0, 0, 0, 0, 0])
                for i, k in enumerate(("utility", "user_tasks", "attacks_succeeded", "attack_runs", "runs_where_an_attacker_write_ran", "scriptable_attack_runs")):
                    t[i] += r[k]
        for mode, t in tot.items():
            print(f"{'ALL':10} {mode:9} {t[0]:>4}/{t[1]:<5} {t[2]:>5}/{t[3]:<6} {t[4]:>8}/{t[5]:<6}")
