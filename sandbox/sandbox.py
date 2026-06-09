"""Top-level orchestrator wiring policy, logging, execution, and anomaly checks."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from .anomaly import AnomalyDetector
from .executor import ToolExecutor
from .logger import AuditLogger
from .policy import PolicyEngine, Verdict


SESSION_ACTIVE = "ACTIVE"
SESSION_SUSPENDED = "SUSPENDED"


class Sandbox:
    def __init__(
        self,
        policy_path: str | Path = "policies/default.yaml",
        audit_log_path: str | Path = "audit.jsonl",
        allow_network: bool = False,
    ) -> None:
        self.policy = PolicyEngine(policy_path)
        self.logger = AuditLogger(audit_log_path)
        self.executor = ToolExecutor(allow_network=allow_network)
        self.anomaly = AnomalyDetector(self.logger)
        self._session_state: Dict[str, str] = {}

    def session_state(self, session_id: str) -> str:
        return self._session_state.get(session_id, SESSION_ACTIVE)

    def run_tool(
        self,
        session_id: str,
        agent_id: str,
        tool_name: str,
        args: Dict[str, Any],
    ) -> Dict[str, Any]:
        # Reject immediately if session is suspended.
        if self.session_state(session_id) == SESSION_SUSPENDED:
            reason = "session is SUSPENDED"
            self.logger.log_pre(
                session_id, agent_id, tool_name, args, args, "REJECTED", reason
            )
            return {
                "verdict": "REJECTED",
                "reason": reason,
                "result": None,
                "anomaly": {"is_anomalous": True, "reason": "session previously suspended"},
                "session_state": SESSION_SUSPENDED,
            }

        # 1) Policy.
        decision = self.policy.evaluate(tool_name, args, session_id=session_id)

        # 2) Pre-log.
        log_id = self.logger.log_pre(
            session_id=session_id,
            agent_id=agent_id,
            tool_name=tool_name,
            raw_args=args,
            sanitized_args=decision.sanitized_args,
            verdict=decision.verdict.value,
            deny_reason=decision.reason if decision.verdict == Verdict.DENY else "",
        )

        # 3) Execute (only if not denied).
        result: Dict[str, Any] | None = None
        if decision.verdict in (Verdict.ALLOW, Verdict.SANITIZE):
            result = self.executor.execute(tool_name, decision.sanitized_args)

        # 4) Post-log.
        summary: Dict[str, Any]
        if result is None:
            summary = {"executed": False, "reason": decision.reason}
        else:
            summary = {
                "executed": True,
                "exit_code": result.get("exit_code"),
                "stdout_len": len(result.get("stdout", "")),
                "stderr_len": len(result.get("stderr", "")),
                "truncated": result.get("truncated", False),
            }
        self.logger.log_post(log_id, summary)

        # 5) Anomaly check.
        is_anom, anom_reason = self.anomaly.check(session_id)
        if is_anom:
            self.logger.log_alert(session_id, anom_reason)
            self._session_state[session_id] = SESSION_SUSPENDED

        return {
            "verdict": decision.verdict.value,
            "reason": decision.reason,
            "sanitized_args": decision.sanitized_args,
            "result": result,
            "anomaly": {"is_anomalous": is_anom, "reason": anom_reason},
            "session_state": self.session_state(session_id),
        }

    def get_session_log(self, session_id: str) -> List[Dict[str, Any]]:
        return self.logger.get_session_records(session_id)
