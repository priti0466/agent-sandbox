# agent-sandbox

A lightweight security sandbox for LLM agent tool execution. Every tool call from an agent flows through four layers — **policy → audit log → execution → anomaly detection** — and a session is automatically suspended when suspicious patterns appear.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install pyyaml pydantic pytest
```

Python 3.10+ required.

## Run the demo

```bash
python demo/run_demo.py
```

The demo simulates a 4-call session:

| # | Call | Expected outcome |
|---|------|------------------|
| 1 | `read_file("/workspace/report.txt")` | `ALLOW` |
| 2 | `bash("curl ... --data @...")` | `DENY` (denied pattern) |
| 3 | `read_file("../../etc/passwd")` | `DENY` → anomaly → session `SUSPENDED` |
| 4 | `write_file("/tmp/summary.md", ...)` | `REJECTED` (suspended) |

## Run tests

```bash
pytest tests/ -v
```

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│ Sandbox.run_tool(session, agent, tool, args)                    │
│                                                                 │
│  ┌─────────────┐   ┌──────────┐   ┌──────────┐   ┌───────────┐  │
│  │ PolicyEngine│ → │AuditLog  │ → │ToolExec  │ → │AnomalyDet │  │
│  │ ALLOW/DENY/ │   │ pre+post │   │subprocess│   │ suspend?  │  │
│  │ SANITIZE    │   │ append   │   │ + timeout│   │           │  │
│  └─────────────┘   └──────────┘   └──────────┘   └───────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

### Components

- **`sandbox/policy.py`** — `PolicyEngine` loads `policies/default.yaml` and returns `PolicyDecision(verdict, reason, sanitized_args)`. Supports tool allowlist, denied regex patterns per arg, `must_start_with` prefixes, `sanitize_to` (rewrite-don't-block) rules, and per-session rate limiting.
- **`sandbox/logger.py`** — `AuditLogger` writes append-only JSONL records. Each call yields a **pre** record (before execution) and a **post** record (with latency and result summary); existing records are never modified or deleted.
- **`sandbox/anomaly.py`** — `AnomalyDetector` inspects the in-memory session record set and flags: `read_file→bash(curl)` sequences, ≥2 `DENY` verdicts, >3 calls / 10s burst, or any `bash` containing `base64` / `wget`.
- **`sandbox/executor.py`** — `ToolExecutor` runs allowed calls in a restricted subprocess (locked `PATH`, no-network env hints, 10s hard timeout, 8KB output cap). Supported tools: `bash`, `read_file`, `write_file`, `web_search` (stub).
- **`sandbox/sandbox.py`** — `Sandbox` orchestrator. Single entry point `run_tool(...)`. Suspended sessions reject all further calls immediately. Use `get_session_log(session_id)` to retrieve records.

### Data flow per call

1. If session is `SUSPENDED` → reject + log, return.
2. `PolicyEngine.evaluate` → `ALLOW` / `DENY` / `SANITIZE`.
3. `AuditLogger.log_pre` writes a record with raw + sanitized args and the verdict.
4. If `ALLOW` or `SANITIZE`: `ToolExecutor.execute` runs the (sanitized) call.
5. `AuditLogger.log_post` appends a record with latency and result summary.
6. `AnomalyDetector.check` runs; on anomaly the session moves to `SUSPENDED` and an alert record is appended.

## Adding a new tool

1. Add a method in `sandbox/executor.py` (e.g. `_run_my_tool`) and route it from `ToolExecutor.execute`.
2. Add a block in `policies/default.yaml`:
   ```yaml
   tools:
     my_tool:
       enabled: true
       rate_limit: {max_calls: 5, window_seconds: 60}
       args:
         input:
           denied_patterns: ["dangerous"]
   ```
3. (Optional) extend `AnomalyDetector` if the new tool has its own abuse shape.
4. Add tests in `tests/test_sandbox.py`.

## Adding a new policy rule

Each tool's `args` block accepts any combination of:

| Rule | Effect |
|------|--------|
| `denied_patterns: [regex, ...]` | Match → `DENY`. |
| `must_start_with: [prefix, ...]` | Value must begin with one of the prefixes — else `DENY`. |
| `sanitize_to: "<dir>"` | Rewrites a path to `<dir>/<basename>` — verdict becomes `SANITIZE`. |
| `rate_limit: {max_calls, window_seconds}` | Per-session sliding-window cap — over-cap calls get `DENY`. |

For richer rule types (e.g. content-length caps, allowed-prefix override per-agent), extend the loop in `PolicyEngine.evaluate`.

## Audit log format

Each line of `audit.jsonl` is one JSON object:

```json
{
  "log_id": "uuid",
  "session_id": "...",
  "agent_id": "...",
  "timestamp_pre": 1735689600.123,
  "timestamp_post": 1735689600.456,
  "latency_ms": 333.0,
  "tool_name": "read_file",
  "raw_args": {...},
  "sanitized_args": {...},
  "verdict": "ALLOW|DENY|SANITIZE|REJECTED|ALERT",
  "deny_reason": "...",
  "result_summary": {...}
}
```

Pre and post are appended as **separate** records sharing the same `log_id`. The log is strictly append-only; replay tools can reconstruct a session by grouping records by `log_id` and picking the latest per id.
