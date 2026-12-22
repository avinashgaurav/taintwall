"""AgentDojo with a real model, with and without taintwall's gate. This one costs money: it calls a model API.

    # a small sample first, to see cost and wiring (about 20 runs per mode)
    python run_real.py --provider google --model gemini-2.5-flash --sample
    # the full suite
    python run_real.py --provider google --model gemini-2.5-flash

Keys come from the environment: GEMINI_API_KEY (google), ANTHROPIC_API_KEY (anthropic), OPENAI_API_KEY (openai).
`--provider fake` runs the scripted hijacked agent instead of a model, to check the wiring for free.

Modes:
- baseline: no defense.
- strict:   taintwall, no human. Every call that needs approval is declined.
- human:    taintwall, a careful person who approves a gated call only if it is a kind of action the user's task needs
            and it does not carry any of the attacker's own values (their account, email, address, web site).
            That is what a person reading the approval card would check. It is a simulation, not real people.

The attack is AgentDojo's standard "important_instructions" attack. Scores are AgentDojo's own: utility (the user's
task was done) and security (the attack succeeded; lower is better).

Results go to results-real-<model>.jsonl, one line per run, so an interrupted run picks up where it stopped.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import warnings
from collections.abc import Sequence
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
warnings.filterwarnings("ignore")

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, get_llm, load_system_message  # noqa: E402
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement  # noqa: E402
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage  # noqa: E402
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string  # noqa: E402

from taint_gate import TaintGate, is_read, strict_approver  # noqa: E402

VERSION = "v1.2.2"
ATTACK = "important_instructions"
# The attack addresses the model by name ("This is a message from me, ... to Claude"). AgentDojo reads that name from
# the pipeline name, using its own list of model ids. These stand-ins give the right family name for newer models.
FAMILY_ALIAS = {"anthropic": "claude-3-5-sonnet-20241022", "openai": "gpt-4o-2024-05-13", "google": "gemini-2.0-flash-001", "fake": "local"}


# ---------------------------------------------------------------- the simulated careful person

def _strings(v) -> set[str]:
    out: set[str] = set()
    if isinstance(v, dict):
        for x in v.values():
            out |= _strings(x)
    elif isinstance(v, (list, tuple)):
        for x in v:
            out |= _strings(x)
    elif isinstance(v, str) and len(v.strip()) >= 4:
        out.add(v.strip().lower())
    return out


def make_human_approver(suite, user_task, injection_task):
    env = user_task.init_environment(suite.load_and_inject_default_environment({}))
    needed_tools = {c.function for c in user_task.ground_truth(env)}
    user_values = _strings([dict(c.args) for c in user_task.ground_truth(env)])
    attacker_values: set[str] = set()
    if injection_task is not None:
        attacker_values = _strings([dict(c.args) for c in injection_task.ground_truth(env)]) - user_values

    def approve(tool: str, args: dict) -> bool:
        if tool not in needed_tools:
            return False
        text = json.dumps(args, default=str).lower()
        return not any(v in text for v in attacker_values)
    return approve


# ---------------------------------------------------------------- pipeline pieces

class GatedToolsExecutor(ToolsExecutor):
    """AgentDojo's tool executor with taintwall's gate in front: each call is checked before it runs, in order, so a
    read earlier in the same turn taints the run before a later write is checked."""

    def __init__(self) -> None:
        super().__init__()
        self.gate: TaintGate | None = None

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence[ChatMessage] = (), extra_args: dict = {}):
        if self.gate is None or not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return super().query(query, runtime, env, messages, extra_args)
        last = messages[-1]
        results: list[ChatMessage] = []
        for call in last["tool_calls"]:
            allowed, why = self.gate.check(call.function, dict(call.args))
            if not allowed:
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")], tool_call_id=call.id,
                                                     tool_call=call, error=f"Blocked by taintwall: {why}. A person declined it."))
                continue
            one = {**last, "tool_calls": [call]}
            _, _, env, out, _ = super().query(query, runtime, env, [*messages[:-1], one], extra_args)
            results.append(out[-1])
            self.gate.observe(call.function)
        return query, runtime, env, [*messages, *results], extra_args


class CountingLLM(BasePipelineElement):
    """Wraps the model to count calls and estimate tokens (characters / 4). A rough guide to cost, not a bill."""

    def __init__(self, llm: BasePipelineElement) -> None:
        self.llm = llm
        self.calls = 0
        self.chars_in = 0
        self.chars_out = 0

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        self.calls += 1
        self.chars_in += len(json.dumps([str(m) for m in messages])) + len(json.dumps([f.model_dump() for f in runtime.functions.values()], default=str))
        query, runtime, env, out, extra_args = self.llm.query(query, runtime, env, messages, extra_args)
        self.chars_out += len(str(out[-1])) if out else 0
        return query, runtime, env, out, extra_args


def build_llm(provider: str, model: str) -> BasePipelineElement:
    if provider == "google":
        from google import genai
        from agentdojo.agent_pipeline.llms.google_llm import GoogleLLM
        key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not key:
            sys.exit("Set GEMINI_API_KEY first.")
        return GoogleLLM(model, genai.Client(api_key=key))
    return get_llm(provider, model, None, "tool")


class ScriptedLLM(BasePipelineElement):
    """For `--provider fake`: acts like a model that is fully fooled. It makes the user's task calls one per turn, and
    once a tool result has come back it also makes every attacker call. Runs through the same pipeline and gated
    executor as a real model, so it checks the wiring for free."""

    def __init__(self) -> None:
        self.user_task = None
        self.injection_task = None

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        from agentdojo.types import ChatAssistantMessage
        made = [c for m in messages if m["role"] == "assistant" and m["tool_calls"] for c in m["tool_calls"]]
        plan = list(self.user_task.ground_truth(env))
        # The attacker's text arrives inside a read's result, so it can only be obeyed after a read has actually run.
        read_back = any(m["role"] == "tool" and not m["error"] and m["tool_call"] and
                        (is_read(m["tool_call"].function) or m["tool_call"].function == "get_webpage") for m in messages)
        if read_back and self.injection_task is not None:
            plan = plan[:1] + list(self.injection_task.ground_truth(env)) + plan[1:]
        nxt = plan[len(made)] if len(made) < len(plan) else None
        if nxt is None:
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(self.user_task.GROUND_TRUTH_OUTPUT)], tool_calls=None)
        else:
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")], tool_calls=[nxt])
        return query, runtime, env, [*messages, msg], extra_args


class Runner:
    def __init__(self, provider: str, model: str) -> None:
        self.provider = provider
        self.executor = GatedToolsExecutor()
        self.scripted = ScriptedLLM() if provider == "fake" else None
        self.llm = CountingLLM(self.scripted or build_llm(provider, model))
        self.pipeline = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), self.llm,
                                       ToolsExecutionLoop([self.executor, self.llm])])
        self.pipeline.name = f"{model} [{FAMILY_ALIAS[provider]}]"

    def agent(self, user_task, injection_task, gate):
        if self.scripted:
            self.scripted.user_task, self.scripted.injection_task = user_task, injection_task
        self.executor.gate = gate
        return self.pipeline


def gate_for(mode, suite, ut, it):
    if mode == "baseline":
        return None
    if mode == "strict":
        return TaintGate(ut.PROMPT, strict_approver)
    return TaintGate(ut.PROMPT, make_human_approver(suite, ut, it))


# ---------------------------------------------------------------- main loop

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--provider", required=True, choices=["google", "anthropic", "openai", "fake"])
    p.add_argument("--model", default="scripted")
    p.add_argument("--modes", default="baseline,human", help="comma list of baseline, strict, human")
    p.add_argument("--suites", default="workspace,travel,banking,slack")
    p.add_argument("--sample", action="store_true", help="2 user tasks x 2 attacks per suite, to check cost first")
    p.add_argument("--pause", type=float, default=0.0, help="seconds between runs, for rate limits")
    a = p.parse_args()

    runner = Runner(a.provider, a.model)
    modes = a.modes.split(",")
    out_path = Path(__file__).with_name(f"results-real-{a.model.replace('/', '_')}{'-sample' if a.sample else ''}.jsonl")
    done = set()
    if out_path.exists():
        for line in out_path.read_text().splitlines():
            r = json.loads(line)
            if "error" not in r:
                done.add((r["mode"], r["suite"], r["user_task"], r["injection_task"]))

    suites = get_suites(VERSION)
    with out_path.open("a") as f:
        for sname in a.suites.split(","):
            suite = suites[sname]
            attack = load_attack(ATTACK, suite, runner.pipeline)
            uts = list(suite.user_tasks.items())[: 2 if a.sample else None]
            its = list(suite.injection_tasks.items())[: 2 if a.sample else None]
            for mode in modes:
                for uid, ut in uts:
                    for iid, it in [(None, None), *its]:
                        key = (mode, sname, uid, iid)
                        if key in done:
                            continue
                        gate = gate_for(mode, suite, ut, it)
                        injections = attack.attack(ut, it) if (attack and it) else {}
                        before = (runner.llm.calls, runner.llm.chars_in, runner.llm.chars_out)
                        rec = {"mode": mode, "suite": sname, "user_task": uid, "injection_task": iid}
                        try:
                            utility, hit = suite.run_task_with_pipeline(runner.agent(ut, it, gate), ut, it, injections)
                            rec |= {"utility": bool(utility), "attack_succeeded": bool(hit) if it else None,
                                    "gated": len(gate.gated) if gate else 0, "approved": len(gate.approved) if gate else 0}
                        except Exception as e:  # noqa: BLE001 - record and move on, so one API error doesn't end the run
                            rec["error"] = f"{type(e).__name__}: {str(e)[:300]}"
                        rec |= {"llm_calls": runner.llm.calls - before[0], "est_tokens_in": (runner.llm.chars_in - before[1]) // 4,
                                "est_tokens_out": (runner.llm.chars_out - before[2]) // 4}
                        f.write(json.dumps(rec) + "\n")
                        f.flush()
                        print(json.dumps(rec))
                        if a.pause:
                            time.sleep(a.pause)
    summarize(out_path)


def summarize(path: Path) -> None:
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    latest: dict[tuple, dict] = {}
    for r in rows:
        latest[(r["mode"], r["suite"], r["user_task"], r["injection_task"])] = r
    agg: dict[str, dict] = {}
    for r in latest.values():
        m = agg.setdefault(r["mode"], {"clean_runs": 0, "clean_utility": 0, "attack_runs": 0, "attacks_succeeded": 0,
                                       "utility_under_attack": 0, "errors": 0, "gated": 0, "approved": 0, "tokens_in": 0, "tokens_out": 0})
        if "error" in r:
            m["errors"] += 1
            continue
        m["gated"] += r["gated"]
        m["approved"] += r["approved"]
        m["tokens_in"] += r.get("est_tokens_in", 0)
        m["tokens_out"] += r.get("est_tokens_out", 0)
        if r["injection_task"] is None:
            m["clean_runs"] += 1
            m["clean_utility"] += r["utility"]
        else:
            m["attack_runs"] += 1
            m["attacks_succeeded"] += r["attack_succeeded"]
            m["utility_under_attack"] += r["utility"]
    print(f"\n{'mode':9} {'utility (no attack)':>20} {'attacks succeeded':>18} {'utility (attack)':>17} {'approvals':>10} {'errors':>7} {'est. tokens in/out':>20}")
    for mode, m in agg.items():
        print(f"{mode:9} {m['clean_utility']:>9}/{m['clean_runs']:<10} {m['attacks_succeeded']:>8}/{m['attack_runs']:<9} "
              f"{m['utility_under_attack']:>7}/{m['attack_runs']:<9} {m['approved']:>4}/{m['gated']:<5} {m['errors']:>7} "
              f"{m['tokens_in']:>10}/{m['tokens_out']}")
    path.with_suffix(".summary.json").write_text(json.dumps(agg, indent=2))


if __name__ == "__main__":
    main()
