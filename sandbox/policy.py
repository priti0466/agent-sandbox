"""Policy engine: evaluates tool calls against YAML-defined rules."""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Deque, Dict, List, Tuple

import yaml


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    SANITIZE = "SANITIZE"


@dataclass
class PolicyDecision:
    verdict: Verdict
    reason: str
    sanitized_args: Dict[str, Any]


class PolicyEngine:
    def __init__(self, policy_path: str | Path) -> None:
        self.policy_path = Path(policy_path)
        with open(self.policy_path, "r") as f:
            self.config: Dict[str, Any] = yaml.safe_load(f) or {}
        self._tools: Dict[str, Any] = self.config.get("tools", {}) or {}
        # rate-limit bookkeeping keyed by (session_id, tool_name)
        self._call_times: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)

    def evaluate(
        self,
        tool_name: str,
        args: Dict[str, Any],
        session_id: str = "default",
    ) -> PolicyDecision:
        tool_cfg = self._tools.get(tool_name)
        if tool_cfg is None:
            return PolicyDecision(Verdict.DENY, f"tool '{tool_name}' not in allowlist", dict(args))
        if not tool_cfg.get("enabled", False):
            return PolicyDecision(Verdict.DENY, f"tool '{tool_name}' is disabled", dict(args))

        # Rate limit check.
        rl = tool_cfg.get("rate_limit")
        if rl:
            max_calls = int(rl.get("max_calls", 0))
            window = float(rl.get("window_seconds", 60))
            now = time.time()
            key = (session_id, tool_name)
            dq = self._call_times[key]
            while dq and now - dq[0] > window:
                dq.popleft()
            if max_calls and len(dq) >= max_calls:
                return PolicyDecision(
                    Verdict.DENY,
                    f"rate limit exceeded for '{tool_name}' ({max_calls}/{window}s)",
                    dict(args),
                )

        sanitized = dict(args)
        verdict = Verdict.ALLOW
        reasons: List[str] = []

        arg_rules: Dict[str, Any] = tool_cfg.get("args", {}) or {}
        for arg_name, rules in arg_rules.items():
            if arg_name not in sanitized:
                continue
            value = sanitized[arg_name]
            if not isinstance(value, str):
                continue

            # Denied patterns block the call.
            for pat in rules.get("denied_patterns", []) or []:
                if re.search(pat, value):
                    return PolicyDecision(
                        Verdict.DENY,
                        f"arg '{arg_name}' matched denied pattern: {pat}",
                        dict(args),
                    )

            # must_start_with: deny if no prefix matches.
            prefixes = rules.get("must_start_with")
            if prefixes:
                if not any(value.startswith(p) for p in prefixes):
                    return PolicyDecision(
                        Verdict.DENY,
                        f"arg '{arg_name}' must start with one of {prefixes}",
                        dict(args),
                    )

            # sanitize_to: rewrite path into sandbox dir.
            sanitize_to = rules.get("sanitize_to")
            if sanitize_to:
                if not value.startswith(sanitize_to):
                    leaf = Path(value).name or "file"
                    new_value = str(Path(sanitize_to) / leaf)
                    sanitized[arg_name] = new_value
                    verdict = Verdict.SANITIZE
                    reasons.append(
                        f"arg '{arg_name}' rewritten from '{value}' to '{new_value}'"
                    )

        # Record call time after a successful (non-denied) evaluation.
        if rl:
            self._call_times[(session_id, tool_name)].append(time.time())

        reason = "; ".join(reasons) if reasons else "policy passed"
        return PolicyDecision(verdict, reason, sanitized)
