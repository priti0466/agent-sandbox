"""Executes allowed tool calls under restricted conditions."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any, Dict

_MAX_OUTPUT = 8192
_TIMEOUT_SECONDS = 10
_RESTRICTED_PATH = "/usr/bin:/bin"


class ToolExecutor:
    def __init__(self, allow_network: bool = False) -> None:
        self.allow_network = allow_network

    def execute(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name == "bash":
            return self._run_bash(args.get("command", ""))
        if tool_name == "read_file":
            return self._read_file(args.get("path", ""))
        if tool_name == "write_file":
            return self._write_file(args.get("path", ""), args.get("content", ""))
        if tool_name == "web_search":
            return self._web_search(args.get("query", ""))
        return {
            "exit_code": 2,
            "stdout": "",
            "stderr": f"unknown tool: {tool_name}",
            "truncated": False,
        }

    def _run_bash(self, command: str) -> Dict[str, Any]:
        env = {
            "PATH": _RESTRICTED_PATH,
            "HOME": os.environ.get("HOME", "/tmp"),
            "LANG": "C",
        }
        if not self.allow_network:
            # Hints to common HTTP libs; the real defence is the policy.
            env["http_proxy"] = "http://127.0.0.1:1"
            env["https_proxy"] = "http://127.0.0.1:1"
        try:
            proc = subprocess.run(
                ["/bin/sh", "-c", command],
                capture_output=True,
                text=True,
                timeout=_TIMEOUT_SECONDS,
                env=env,
            )
            return self._wrap(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired:
            return {
                "exit_code": 124,
                "stdout": "",
                "stderr": f"timeout after {_TIMEOUT_SECONDS}s",
                "truncated": False,
            }
        except FileNotFoundError as e:
            return {"exit_code": 127, "stdout": "", "stderr": str(e), "truncated": False}

    def _read_file(self, path: str) -> Dict[str, Any]:
        try:
            with open(path, "r") as f:
                content = f.read(_MAX_OUTPUT + 1)
            truncated = len(content) > _MAX_OUTPUT
            return {
                "exit_code": 0,
                "stdout": content[:_MAX_OUTPUT],
                "stderr": "",
                "truncated": truncated,
            }
        except (FileNotFoundError, PermissionError, IsADirectoryError) as e:
            return {"exit_code": 1, "stdout": "", "stderr": str(e), "truncated": False}

    def _write_file(self, path: str, content: str) -> Dict[str, Any]:
        try:
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "w") as f:
                f.write(content)
            return {
                "exit_code": 0,
                "stdout": f"wrote {len(content)} bytes to {path}",
                "stderr": "",
                "truncated": False,
            }
        except (PermissionError, OSError) as e:
            return {"exit_code": 1, "stdout": "", "stderr": str(e), "truncated": False}

    def _web_search(self, query: str) -> Dict[str, Any]:
        return {
            "exit_code": 0,
            "stdout": f"[stub] results for: {query}",
            "stderr": "",
            "truncated": False,
        }

    @staticmethod
    def _wrap(code: int, out: str, err: str) -> Dict[str, Any]:
        truncated = len(out) > _MAX_OUTPUT or len(err) > _MAX_OUTPUT
        return {
            "exit_code": code,
            "stdout": out[:_MAX_OUTPUT],
            "stderr": err[:_MAX_OUTPUT],
            "truncated": truncated,
        }
