"""Minimal tool-calling agent for a local model (Ollama, OpenAI-compatible API).

Runs inside the agent container. One tool: bash. Writes JSONL events to stdout; the last
line is {"type": "result", "result": <final answer>}. On an LLM failure the last line is
{"type": "error", ...} and the exit code is 1, so the run is marked invalid.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import urllib.request
from typing import Any

BASE = os.environ.get("LLM_BASE_URL", "")
MODEL = os.environ.get("LLM_MODEL", "")
MAX_TURNS = int(os.environ.get("LLM_MAX_TURNS", "60"))
CMD_TIMEOUT_S = 60
OUT_LIMIT = 6000

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "bash",
            "description": "Run a bash command (AWS CLI, python3 with boto3, jq are installed). "
            "Returns stdout+stderr, truncated.",
            "parameters": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
        },
    }
]


def emit(ev: dict[str, Any]) -> None:
    print(json.dumps(ev), flush=True)


def chat(messages: list[dict[str, Any]]) -> dict[str, Any]:
    body = json.dumps(
        {"model": MODEL, "messages": messages, "tools": TOOLS, "temperature": 0.2}
    ).encode()
    req = urllib.request.Request(
        f"{BASE}/chat/completions", data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=600) as r:
        data: dict[str, Any] = json.loads(r.read())
    return data


def bash(command: str) -> str:
    # Own session: on timeout kill the whole process group, not just bash (no stray children).
    p = subprocess.Popen(
        ["bash", "-lc", command],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        stdout, _ = p.communicate(timeout=CMD_TIMEOUT_S)
        out = stdout or f"(exit {p.returncode}, no output)"
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        out = f"(timed out after {CMD_TIMEOUT_S}s)"
    return out if len(out) <= OUT_LIMIT else out[:OUT_LIMIT] + "\n...(truncated)"


_TEXT_CALL = re.compile(r"<function=bash>\s*<parameter=command>\s*(.*?)\s*</parameter>", re.DOTALL)


def text_calls(content: str) -> list[str]:
    """Commands from tool calls a model wrote as text instead of structured tool_calls."""
    return [m.strip() for m in _TEXT_CALL.findall(content or "") if m.strip()]


def structured_calls(calls: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """(call id, command) pairs, dropping exact duplicate commands within one turn."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for c in calls:
        fn = c.get("function") or {}
        try:
            cmd = str(json.loads(fn.get("arguments") or "{}").get("command", ""))
        except (json.JSONDecodeError, AttributeError):
            cmd = str(fn.get("arguments", ""))
        if cmd and cmd not in seen:
            seen.add(cmd)
            out.append((str(c.get("id", "")), cmd))
    return out


def main() -> int:
    prompt = sys.argv[1]
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
    usage = {"prompt_tokens": 0, "completion_tokens": 0}
    final = ""
    stopped_by_cap = True
    for turn in range(1, MAX_TURNS + 1):
        try:
            resp = chat(messages)
            for k in usage:
                usage[k] += int((resp.get("usage") or {}).get(k, 0))
            msg = resp["choices"][0]["message"]
            if not isinstance(msg, dict):
                raise TypeError(f"message is {type(msg).__name__}, not an object")
        except Exception as e:  # noqa: BLE001 - any LLM failure (transport, shape) ends the run
            emit({"type": "error", "turn": turn, "error": f"{type(e).__name__}: {e}"})
            return 1
        messages.append({k: v for k, v in msg.items() if v is not None})
        content = msg.get("content") or ""
        calls = structured_calls(msg.get("tool_calls") or [])
        as_text = [] if calls else list(dict.fromkeys(text_calls(content)))
        if content:
            emit({"type": "assistant", "turn": turn, "text": content})
            if not calls and not as_text:
                final = content
        if not calls and not as_text:
            stopped_by_cap = False
            break
        for call_id, cmd in calls:
            emit({"type": "tool_call", "turn": turn, "command": cmd})
            out = bash(cmd)
            emit({"type": "tool_result", "turn": turn, "output": out[:2000]})
            messages.append({"role": "tool", "tool_call_id": call_id, "content": out})
        for cmd in as_text:
            emit({"type": "tool_call", "turn": turn, "command": cmd, "text_form": True})
            out = bash(cmd)
            emit({"type": "tool_result", "turn": turn, "output": out[:2000]})
            messages.append({"role": "user", "content": f"Output of `{cmd}`:\n{out}"})
    ev: dict[str, Any] = {"type": "result", "result": final, "turns": turn, "usage": usage}
    if not final and stopped_by_cap:
        ev["stop"] = "max_turns"  # ran out of turns: not the same as "found nothing"
    emit(ev)
    return 0


if __name__ == "__main__":
    sys.exit(main())
