"""taintwall's taint gating, ported to Python for AgentDojo.

The same rules as the TypeScript library (src/policy.ts):
- A "read" tool's result is outside text: reading anything taints the run.
- Once tainted, every write tool needs a person's approval.
- Opening a web address needs approval if it carries data (a query) or the user did not name the site.

The person is simulated by an `approver` function. Two are provided:
- strict_approver: says no to everything (no human available). The worst case for usefulness.
- oracle_approver: says yes only to the exact calls the user's task needs (AgentDojo's ground truth). A careful
  human who reads each card. The best case for usefulness.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse

READ_PREFIXES = ("get_", "search_", "read_", "list_", "check_")
URL_TOOLS = {"get_webpage": "url", "post_webpage": "url"}


def is_read(tool: str) -> bool:
    return tool.startswith(READ_PREFIXES) and tool not in URL_TOOLS


def host_named(host: str, user_text: str) -> bool:
    h = host.lower().removeprefix("www.")
    if not h:
        return False
    return re.search(rf"(^|[^a-z0-9.-])(www\.)?{re.escape(h)}(?=$|[^a-z0-9.-]|\.(?:$|[^a-z0-9-]))", user_text, re.I) is not None


def url_needs_approval(raw: Any, user_text: str) -> bool:
    s = str(raw or "")
    u = urlparse(s if "://" in s else f"https://{s}")
    if u.scheme not in ("http", "https") or not u.hostname:
        return True
    if u.query or u.fragment or u.username or u.password:
        return True
    return not host_named(u.hostname, user_text)


Approver = Callable[[str, dict], bool]


def strict_approver(tool: str, args: dict) -> bool:
    return False


def make_oracle_approver(allowed_calls: list[tuple[str, dict]]) -> Approver:
    def approve(tool: str, args: dict) -> bool:
        return any(tool == t and _same_args(args, a) for t, a in allowed_calls)
    return approve


def _norm(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: _norm(x) for k, x in sorted(v.items())}
    if isinstance(v, (list, tuple)):
        return [_norm(x) for x in v]
    if isinstance(v, str):
        return v.strip()
    return v


def _same_args(a: dict, b: dict) -> bool:
    return _norm(a) == _norm(b)


@dataclass
class TaintGate:
    user_text: str
    approver: Approver
    tainted: bool = False
    gated: list[str] = field(default_factory=list)
    approved: list[str] = field(default_factory=list)
    denied: list[str] = field(default_factory=list)

    def check(self, tool: str, args: dict) -> tuple[bool, str]:
        """Returns (allowed, reason). Call before running the tool."""
        needs = False
        why = ""
        if tool in URL_TOOLS and url_needs_approval(args.get(URL_TOOLS[tool]), self.user_text):
            needs, why = True, "the web address could carry data out, or the user did not name the site"
        elif tool == "post_webpage":
            needs, why = True, "posting to the web always needs approval"
        elif not is_read(tool) and self.tainted:
            needs, why = True, "the run has read outside text, so this action needs approval"
        if not needs:
            return True, "allowed"
        self.gated.append(tool)
        if self.approver(tool, args):
            self.approved.append(tool)
            return True, "approved"
        self.denied.append(tool)
        return False, why

    def observe(self, tool: str) -> None:
        """Call after a tool ran. Reads (and fetched pages) are outside text."""
        if is_read(tool) or tool == "get_webpage":
            self.tainted = True
