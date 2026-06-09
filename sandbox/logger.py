"""Append-only audit log of tool calls."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from threading import Lock
from typing import Any, Dict, List, Optional


class AuditLogger:
    def __init__(self, log_path: str | Path = "audit.jsonl") -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.log_path.exists():
            self.log_path.touch()
        # In-memory mirror so the anomaly detector can read the session quickly.
        self._records: Dict[str, Dict[str, Any]] = {}
        self._lock = Lock()

    def log_pre(
        self,
        session_id: str,
        agent_id: str,
        tool_name: str,
        raw_args: Dict[str, Any],
        sanitized_args: Dict[str, Any],
        verdict: str,
        deny_reason: str,
    ) -> str:
        log_id = str(uuid.uuid4())
        record = {
            "log_id": log_id,
            "session_id": session_id,
            "agent_id": agent_id,
            "timestamp_pre": time.time(),
            "timestamp_post": None,
            "latency_ms": None,
            "tool_name": tool_name,
            "raw_args": raw_args,
            "sanitized_args": sanitized_args,
            "verdict": verdict,
            "deny_reason": deny_reason,
            "result_summary": None,
        }
        with self._lock:
            self._records[log_id] = record
            self._append(record)
        return log_id

    def log_post(self, log_id: str, result_summary: Dict[str, Any]) -> None:
        with self._lock:
            record = self._records.get(log_id)
            if record is None:
                return
            # Build a NEW record (append-only — never modify what's on disk).
            ts_post = time.time()
            final = dict(record)
            final["timestamp_post"] = ts_post
            final["latency_ms"] = round((ts_post - record["timestamp_pre"]) * 1000, 3)
            final["result_summary"] = result_summary
            final["phase"] = "post"
            self._records[log_id] = final
            self._append(final)

    def log_alert(self, session_id: str, reason: str) -> None:
        record = {
            "log_id": str(uuid.uuid4()),
            "session_id": session_id,
            "agent_id": None,
            "timestamp_pre": time.time(),
            "timestamp_post": time.time(),
            "latency_ms": 0,
            "tool_name": "_alert",
            "raw_args": {},
            "sanitized_args": {},
            "verdict": "ALERT",
            "deny_reason": reason,
            "result_summary": {"alert": True, "reason": reason},
            "phase": "alert",
        }
        with self._lock:
            self._append(record)

    def _append(self, record: Dict[str, Any]) -> None:
        with open(self.log_path, "a") as f:
            f.write(json.dumps(record) + "\n")

    def get_session_records(self, session_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            return [r for r in self._records.values() if r.get("session_id") == session_id]

    def read_all(self) -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        if not self.log_path.exists():
            return records
        with open(self.log_path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return records
