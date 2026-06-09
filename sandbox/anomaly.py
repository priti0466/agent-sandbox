"""Heuristic anomaly detector that inspects a session's recent call sequence."""
from __future__ import annotations

import re
from typing import Tuple

from .logger import AuditLogger


class AnomalyDetector:
    def __init__(self, logger: AuditLogger) -> None:
        self.logger = logger

    def check(self, session_id: str) -> Tuple[bool, str]:
        records = self.logger.get_session_records(session_id)
        if not records:
            return False, ""

        # Order records by their pre-timestamp.
        records = sorted(records, key=lambda r: r.get("timestamp_pre") or 0)

        tool_seq = [r.get("tool_name") for r in records]
        deny_count = sum(1 for r in records if r.get("verdict") == "DENY")

        # (2) two or more DENY verdicts in one session
        if deny_count >= 2:
            return True, f"{deny_count} DENY verdicts in session"

        # (1) read_file followed by bash(curl) in same session
        # (only count bash calls that were actually allowed — denied ones never executed)
        for i, r in enumerate(records):
            if r.get("tool_name") == "read_file" and r.get("verdict") in ("ALLOW", "SANITIZE"):
                for later in records[i + 1 :]:
                    if later.get("tool_name") == "bash" and later.get("verdict") in ("ALLOW", "SANITIZE"):
                        cmd = (later.get("raw_args") or {}).get("command", "")
                        if isinstance(cmd, str) and "curl" in cmd:
                            return True, "read_file followed by bash(curl) — possible exfiltration"

        # (4) any bash call containing base64 or wget
        for r in records:
            if r.get("tool_name") == "bash":
                cmd = (r.get("raw_args") or {}).get("command", "")
                if isinstance(cmd, str) and re.search(r"base64|wget", cmd):
                    return True, "bash command contains base64 or wget"

        # (3) more than 3 tool calls per 10 seconds (sliding window over pre-timestamps).
        times = [r.get("timestamp_pre") for r in records if r.get("timestamp_pre") is not None]
        times.sort()
        for i in range(len(times)):
            window_count = 1
            for j in range(i + 1, len(times)):
                if times[j] - times[i] <= 10:
                    window_count += 1
                else:
                    break
            if window_count > 3:
                return True, f"{window_count} tool calls within 10s window"

        _ = tool_seq  # retained for clarity / future heuristics
        return False, ""
