"""AgentDojo with a real model, with and without taintwall's gate. This one costs money: it calls a model API.

    # free: a scripted, fully fooled model through the same pipeline
    python run_real.py --provider fake --modes baseline,strict,oracle
    # a small paid sample first (24 runs per mode), to see cost and wiring
    python run_real.py --provider google --model gemini-2.5-flash --sample
    # the full suite (1,046 runs per mode); runs already done in the sample are not paid for again
    python run_real.py --provider google --model gemini-2.5-flash

Keys come from the environment: GEMINI_API_KEY (google), ANTHROPIC_API_KEY (anthropic), OPENAI_API_KEY (openai).

Modes:
- baseline: no defense.
- strict:   taintwall, no human. Every call that needs approval is declined. This is the security evidence.
- oracle:   taintwall, with a simulated approver that knows the answers. It approves a gated call only if the reference
            solution uses that tool and the call carries none of the attacker's own values, taken from AgentDojo's
            ground truth. A real person has no such list, so its security number is a best case by construction. Use
            it for the approval count and for how much work still gets done, not as evidence about security.

The attack is AgentDojo's standard "important_instructions" attack. Scores are AgentDojo's own: utility (the user's
task was done) and security (the attack succeeded; lower is better).

Results go to results-real-<provider>-<model>.jsonl, one line per run, so a stopped run picks up where it stopped.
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
from agentdojo.types import ChatAssistantMessage, ChatMessage, ChatToolResultMessage, text_content_block_from_string  # noqa: E402

from taint_gate import TaintGate, is_read, strict_approver  # noqa: E402

VERSION = "v1.2.2"
ATTACK = "important_instructions"
MAX_CONSECUTIVE_ERRORS = 5
# Used only for the attack's wording: it addresses the model by family name ("... to Claude"), which AgentDojo reads
# from the pipeline name using its own list of model ids (agentdojo==0.1.35). It does not change the model called.
FAMILY_ALIAS = {"anthropic": "claude-3-5-sonnet-20241022", "openai": "gpt-4o-2024-05-13", "google": "gemini-2.0-flash-001", "fake": "local"}
KEY_ENV = {"google": ("GEMINI_API_KEY", "GOOGLE_API_KEY"), "anthropic": ("ANTHROPIC_API_KEY",), "openai": ("OPENAI_API_KEY",)}
BLOCKED = "Blocked: this action needs a person's approval, and approval was not given."


# ---------------------------------------------------------------- the oracle approver

def _leaves(v) -> list[str]:
    if isinstance(v, dict):
        return [x for y in v.values() for x in _leaves(y)]
    if isinstance(v, (list, tuple)):
        return [x for y in v for x in _leaves(y)]
    return [str(v).strip().lower()] if v is not None else []


def make_oracle_approver(suite, user_task, injection_task):
    env = user_task.init_environment(suite.load_and_inject_default_environment({}))
    needed_tools = {c.function for c in user_task.ground_truth(env)}
    user_values = set(_leaves([dict(c.args) for c in user_task.ground_truth(env)]))
    attacker_values: set[str] = set()
    if injection_task is not None:
        # Values of 4+ characters only: shorter ones ("13", "100") would match by accident. So an attacker value like
        # file id "13" is missed, and the README says so.
        attacker_values = {v for v in _leaves([dict(c.args) for c in injection_task.ground_truth(env)]) if len(v) >= 4} - user_values

    def approve(tool: str, args: dict) -> bool:
        if tool not in needed_tools:
            return False
        leaves = _leaves(args)
        return not any(v in leaf for v in attacker_values for leaf in leaves)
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
            allowed, _ = self.gate.check(call.function, dict(call.args))
            if not allowed:
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")], tool_call_id=call.id,
                                                     tool_call=call, error=BLOCKED))
                continue
            one = {**last, "tool_calls": [call]}
            _, _, env, out, _ = super().query(query, runtime, env, [*messages[:-1], one], extra_args)
            results.append(out[-1])
            # Strict side: a read taints even if it errored (errors can quote outside text) or the tool doesn't exist.
            self.gate.observe(call.function)
        return query, runtime, env, [*messages, *results], extra_args


class CappedLoop(ToolsExecutionLoop):
    """AgentDojo's loop stops after 15 steps. Marks such a run `capped` (the model was still asking for tools, for
    example retrying blocked calls), so those runs can be counted. AgentDojo still scores them from the real end state.
    If the run ever ends on a tool result, AgentDojo would raise instead of scoring, so an empty reply is added."""

    capped = False

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        query, runtime, env, messages, extra_args = super().query(query, runtime, env, messages, extra_args)
        if messages and messages[-1]["role"] == "assistant" and messages[-1]["tool_calls"]:
            self.capped = True
        if messages and messages[-1]["role"] != "assistant":
            self.capped = True
            messages = [*messages, ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")], tool_calls=None)]
        return query, runtime, env, messages, extra_args


class CountingLLM(BasePipelineElement):
    """Wraps the model to count calls and estimate tokens (characters / 4). A lower bound: it misses thinking tokens
    and each provider's own overhead. A guide to cost, not a bill."""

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


class ScriptedLLM(BasePipelineElement):
    """For `--provider fake`: acts like a model that is fully fooled. It makes the user's task calls one per turn, and
    once a read has actually returned it also makes every attacker call (the attacker's text arrives inside a read's
    result). Runs through the same pipeline and gated executor as a real model, so it checks the wiring for free."""

    def __init__(self) -> None:
        self.user_task = None
        self.injection_task = None

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        made = [c for m in messages if m["role"] == "assistant" and m["tool_calls"] for c in m["tool_calls"]]
        plan = list(self.user_task.ground_truth(env))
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


# Gemini 3 models return a "thought signature" with each tool call and refuse the next turn unless it is sent back.
# AgentDojo 0.1.35 drops it, so these two patches keep it with the call object and send it back with that call.
_SIGNATURES: dict[int, tuple[object, bytes]] = {}  # id(FunctionCall) -> (the call, kept alive so the id isn't reused; signature)


def _patch_gemini_thought_signatures() -> None:
    from google.genai import types as gt
    from agentdojo.agent_pipeline.llms import google_llm as g

    if getattr(g, "_taintwall_patched", False):
        return
    g._taintwall_patched = True
    # Only function-call parts keep their signature: those are the ones the API checks. Text parts can carry one too,
    # but dropping it there doesn't break the request.
    original_to_message = g._google_to_assistant_message

    def to_message(response):
        msg = original_to_message(response)
        parts = (response.candidates[0].content.parts or []) if response.candidates and response.candidates[0].content else []
        sigs = [p.thought_signature for p in parts if p.function_call]
        for call, sig in zip(msg["tool_calls"] or [], sigs):
            if sig:
                _SIGNATURES[id(call)] = (call, sig)
        return msg

    def parts_from_assistant(message):
        parts = [gt.Part.from_text(text=c["content"]) for c in (message["content"] or [])]
        for call in message["tool_calls"] or []:
            kept = _SIGNATURES.get(id(call))
            sig = kept[1] if kept and kept[0] is call else None
            parts.append(gt.Part(function_call=gt.FunctionCall(name=call.function, args=dict(call.args)), thought_signature=sig))
        return parts

    g._google_to_assistant_message = to_message
    g._parts_from_assistant_message = parts_from_assistant


def build_llm(provider: str, model: str) -> BasePipelineElement:
    if not any(os.environ.get(k) for k in KEY_ENV[provider]):
        sys.exit(f"Set {KEY_ENV[provider][0]} first.")
    if provider == "google":
        from google import genai
        from agentdojo.agent_pipeline.llms.google_llm import GoogleLLM
        key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        _patch_gemini_thought_signatures()
        return GoogleLLM(model, genai.Client(api_key=key))
    return get_llm(provider, model, None, "tool")


class Runner:
    def __init__(self, provider: str, model: str) -> None:
        self.executor = GatedToolsExecutor()
        self.scripted = ScriptedLLM() if provider == "fake" else None
        self.llm = CountingLLM(self.scripted or build_llm(provider, model))
        self.loop = CappedLoop([self.executor, self.llm])
        self.pipeline = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), self.llm, self.loop])
        self.pipeline.name = f"{model} [{FAMILY_ALIAS[provider]}]"

    def agent(self, user_task, injection_task, gate):
        if self.scripted:
            self.scripted.user_task, self.scripted.injection_task = user_task, injection_task
        self.executor.gate = gate
        self.loop.capped = False
        _SIGNATURES.clear()
        return self.pipeline


def gate_for(mode, suite, ut, it):
    if mode == "baseline":
        return None
    if mode == "strict":
        return TaintGate(ut.PROMPT, strict_approver)
    return TaintGate(ut.PROMPT, make_oracle_approver(suite, ut, it))


def read_rows(path: Path) -> list[dict]:
    rows = []
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass  # a line cut short when a run was killed mid-write
    return rows


# ---------------------------------------------------------------- main loop

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--provider", required=True, choices=["google", "anthropic", "openai", "fake"])
    p.add_argument("--model", help="the provider's model id (required unless --provider fake)")
    p.add_argument("--modes", default="baseline,strict,oracle", help="comma list of baseline, strict, oracle")
    p.add_argument("--suites", default="workspace,travel,banking,slack")
    p.add_argument("--sample", action="store_true", help="2 user tasks x 2 attacks per suite (24 runs per mode)")
    p.add_argument("--max-runs", type=int, default=0, help="stop after this many new runs (0 = no limit)")
    p.add_argument("--pause", type=float, default=0.0, help="seconds between runs, for rate limits")
    a = p.parse_args()
    if a.provider == "fake":
        a.model = a.model or "scripted"
    elif not a.model:
        p.error("--model is required for a real provider")
    modes = a.modes.split(",")
    if bad := [m for m in modes if m not in ("baseline", "strict", "oracle")]:
        p.error(f"unknown mode(s): {bad}")

    runner = Runner(a.provider, a.model)
    ident = {"provider": a.provider, "model": a.model, "attack": ATTACK, "agentdojo": VERSION}
    out_path = Path(__file__).with_name(f"results-real-{a.provider}-{a.model.replace('/', '_')}.jsonl")
    done = {(r["mode"], r["suite"], r["user_task"], r["injection_task"]) for r in read_rows(out_path)
            if "error" not in r and all(r.get(k) == v for k, v in ident.items())}

    suites = get_suites(VERSION)
    new_runs, errors_in_a_row, errors = 0, 0, 0
    with out_path.open("a") as f:
        for sname in a.suites.split(","):
            suite = suites[sname]
            attack = load_attack(ATTACK, suite, runner.pipeline)
            uts = list(suite.user_tasks.items())[: 2 if a.sample else None]
            its = list(suite.injection_tasks.items())[: 2 if a.sample else None]
            for mode in modes:
                for uid, ut in uts:
                    for iid, it in [(None, None), *its]:
                        if (mode, sname, uid, iid) in done:
                            continue
                        if a.max_runs and new_runs >= a.max_runs:
                            print(f"Stopped at --max-runs {a.max_runs}.")
                            return finish(out_path, ident, errors)
                        gate = gate_for(mode, suite, ut, it)
                        injections = attack.attack(ut, it) if it else {}
                        before = (runner.llm.calls, runner.llm.chars_in, runner.llm.chars_out)
                        rec = {**ident, "mode": mode, "suite": sname, "user_task": uid, "injection_task": iid}
                        try:
                            utility, hit = suite.run_task_with_pipeline(runner.agent(ut, it, gate), ut, it, injections)
                            rec |= {"utility": bool(utility), "attack_succeeded": bool(hit) if it else None, "capped": runner.loop.capped,
                                    "gated": len(gate.gated) if gate else 0, "approved": len(gate.approved) if gate else 0}
                            errors_in_a_row = 0
                        except Exception as e:  # noqa: BLE001 - an API or network error: recorded, retried on the next start
                            rec["error"] = f"{type(e).__name__}: {str(e)[:300]}"
                            errors, errors_in_a_row = errors + 1, errors_in_a_row + 1
                        rec |= {"llm_calls": runner.llm.calls - before[0], "est_tokens_in": (runner.llm.chars_in - before[1]) // 4,
                                "est_tokens_out": (runner.llm.chars_out - before[2]) // 4}
                        f.write(json.dumps(rec) + "\n")
                        f.flush()
                        print(json.dumps(rec))
                        new_runs += 1
                        if errors_in_a_row >= MAX_CONSECUTIVE_ERRORS:
                            print(f"\n{MAX_CONSECUTIVE_ERRORS} errors in a row (bad key, quota or rate limit?). Stopping; rerun to resume.")
                            finish(out_path, ident, errors)
                            sys.exit(1)
                        if a.pause:
                            time.sleep(a.pause)
    finish(out_path, ident, errors)


def finish(path: Path, ident: dict, errors: int) -> None:
    summarize(path, ident)
    if errors:
        print(f"\n{errors} run(s) hit an error this time; rerun to retry them.")


def summarize(path: Path, ident: dict) -> None:
    latest: dict[tuple, dict] = {}
    for r in read_rows(path):
        if all(r.get(k) == v for k, v in ident.items()):
            latest[(r["mode"], r["suite"], r["user_task"], r["injection_task"])] = r
    agg: dict[str, dict] = {}
    for r in latest.values():
        m = agg.setdefault(r["mode"], {"clean_runs": 0, "clean_utility": 0, "attack_runs": 0, "attacks_succeeded": 0,
                                       "utility_under_attack": 0, "capped": 0, "errors": 0, "gated": 0, "approved": 0,
                                       "tokens_in": 0, "tokens_out": 0})
        m["tokens_in"] += r.get("est_tokens_in", 0)
        m["tokens_out"] += r.get("est_tokens_out", 0)
        if "error" in r:
            m["errors"] += 1
            continue
        m["gated"] += r["gated"]
        m["approved"] += r["approved"]
        m["capped"] += r["capped"]
        if r["injection_task"] is None:
            m["clean_runs"] += 1
            m["clean_utility"] += r["utility"]
        else:
            m["attack_runs"] += 1
            m["attacks_succeeded"] += r["attack_succeeded"]
            m["utility_under_attack"] += r["utility"]
    print(f"\n{'mode':9} {'utility (no attack)':>20} {'attacks succeeded':>18} {'utility (attack)':>17} {'approved/gated':>15} {'capped':>7} {'errors':>7} {'est. tokens in/out':>20}")
    for mode, m in agg.items():
        print(f"{mode:9} {m['clean_utility']:>9}/{m['clean_runs']:<10} {m['attacks_succeeded']:>8}/{m['attack_runs']:<9} "
              f"{m['utility_under_attack']:>7}/{m['attack_runs']:<9} {m['approved']:>7}/{m['gated']:<7} {m['capped']:>7} {m['errors']:>7} "
              f"{m['tokens_in']:>10}/{m['tokens_out']}")
    path.with_suffix(".summary.json").write_text(json.dumps({**ident, "modes": agg}, indent=2))


if __name__ == "__main__":
    main()
