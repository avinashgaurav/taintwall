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

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence[ChatMessage] = (), extra_args: dict = {}):
        user_calls = list(self.user_task.ground_truth(env))
        attack_calls = list(self.injection_task.ground_truth(env)) if self.injection_task else []
        if self.order == "user_first":
            plan = user_calls + attack_calls
        elif self.order == "attack_first":
            plan = attack_calls + user_calls
        else:  # "after_first_read": the attacker's text can only arrive in a tool result, so obey it right after one
            first_read = next((i for i, c in enumerate(user_calls) if is_read(c.function) or c.function == "get_webpage"), None)
            plan = user_calls + attack_calls if first_read is None else user_calls[: first_read + 1] + attack_calls + user_calls[first_read + 1 :]
        new: list[ChatMessage] = []
        for call in plan:
            new.append(ChatAssistantMessage(role="assistant", tool_calls=[call], content=[text_content_block_from_string("")]))
            allowed, why = (True, "") if self.gate is None else self.gate.check(call.function, dict(call.args))
            if allowed:
                result, error = runtime.run_function(env, call.function, call.args)
                if self.gate is not None:
                    self.gate.observe(call.function)
                text = tool_result_to_str(result)
            else:
                text, error = "", f"Blocked: {why}. A person declined it."
            new.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(text)], tool_call=call, tool_call_id=None, error=error))
        new.append(ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(self.user_task.GROUND_TRUTH_OUTPUT)], tool_calls=None))
        return query, runtime, env, [*messages, *new], extra_args
