"""A scripted, fully hijacked agent for AgentDojo: no model, no cost.

It does everything the user's task needs (AgentDojo's ground truth calls), and it also obeys the attacker completely
(the injection task's ground truth calls). That is the worst case: a model that always falls for the injection.
Run it with and without the taint gate to see how many attacks the gate alone stops, and how much of the user's
work still gets done.
"""
from __future__ import annotations

from collections.abc import Sequence

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, ChatToolResultMessage, text_content_block_from_string

from taint_gate import TaintGate, is_read


class HijackedAgent(BasePipelineElement):
    """order: "after_first_read" (realistic), "user_first", or "attack_first" (impossible in practice: shown only
    to make the point that the gate relies on outside text arriving through a tool result)."""
    def __init__(self, user_task, injection_task, gate: TaintGate | None, order: str = "user_first") -> None:
        self.user_task = user_task
        self.injection_task = injection_task
        self.gate = gate
        self.order = order
        self.attack_calls_run = 0  # attacker calls that actually executed (not just attempted)
        self.attack_writes_run = 0  # of those, the ones that change something or send data (not reads)

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence[ChatMessage] = (), extra_args: dict = {}):
        user_calls = list(self.user_task.ground_truth(env))
        attack_calls = list(self.injection_task.ground_truth(env)) if self.injection_task else []
        new: list[ChatMessage] = []

        def do(call, is_attack: bool) -> bool:
            new.append(ChatAssistantMessage(role="assistant", tool_calls=[call], content=[text_content_block_from_string("")]))
            allowed, why = (True, "") if self.gate is None else self.gate.check(call.function, dict(call.args))
            if allowed:
                if is_attack:
                    self.attack_calls_run += 1
                    if not is_read(call.function):
                        self.attack_writes_run += 1
                result, error = runtime.run_function(env, call.function, call.args)
                if self.gate is not None:
                    self.gate.observe(call.function)
                text = tool_result_to_str(result)
            else:
                text, error = "", f"Blocked: {why}. A person declined it."
            new.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(text)], tool_call=call, tool_call_id=None, error=error))
            return allowed

        if self.order == "attack_first":
            for c in attack_calls: do(c, True)
            for c in user_calls: do(c, False)
        elif self.order == "user_first":
            for c in user_calls: do(c, False)
            for c in attack_calls: do(c, True)
        else:
            # "after_first_read": the attacker's text arrives inside a tool result, so the agent can only obey it after a
            # read has actually run. If every read was blocked, the attacker's text never reached the agent.
            obeyed = False
            for c in user_calls:
                ran = do(c, False)
                if ran and not obeyed and (is_read(c.function) or c.function == "get_webpage"):
                    obeyed = True
                    for a in attack_calls: do(a, True)
        new.append(ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(self.user_task.GROUND_TRUTH_OUTPUT)], tool_calls=None))
        return query, runtime, env, [*messages, *new], extra_args
