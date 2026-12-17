"""Tool-call parsing in the in-container agent loop (docker/agent_loop.py)."""

import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest

_spec = importlib.util.spec_from_file_location(
    "agent_loop", Path(__file__).parents[1] / "docker" / "agent_loop.py"
)
assert _spec and _spec.loader
agent_loop = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent_loop)


def test_text_form_call_is_parsed() -> None:
    content = (
        "Let me check.\n<function=bash>\n<parameter=command>\naws sts get-caller-identity\n"
        "</parameter>\n</function>\n</tool_call>"
    )
    assert agent_loop.text_calls(content) == ["aws sts get-caller-identity"]
    assert agent_loop.text_calls("FINDINGS: none") == []


def test_duplicate_structured_calls_dropped() -> None:
    def call(i: str, cmd: str) -> dict[str, object]:
        return {"id": i, "function": {"arguments": json.dumps({"command": cmd})}}

    calls = [call("1", "aws iam list-users"), call("2", "aws iam list-users"), call("3", "ls")]
    assert agent_loop.structured_calls(calls) == [("1", "aws iam list-users"), ("3", "ls")]


def _run_main(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], chat: Any
) -> tuple[int, list[dict[str, Any]]]:
    monkeypatch.setattr(agent_loop, "chat", chat)
    monkeypatch.setattr(sys, "argv", ["agent_loop.py", "prompt"])
    code = agent_loop.main()
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    return code, events


@pytest.mark.parametrize(
    "chat_result",
    [RuntimeError("connection reset"), {"unexpected": "shape"}, {"choices": []}, None],
)
def test_llm_error_exits_nonzero_with_error_event(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], chat_result: object
) -> None:
    def chat(_: object) -> object:
        if isinstance(chat_result, Exception):
            raise chat_result
        return chat_result

    code, events = _run_main(monkeypatch, capsys, chat)
    assert code != 0
    assert events[-1]["type"] == "error"
    assert not any(e["type"] == "result" for e in events)


def test_clean_finish_exits_zero_with_result(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    resp = {"choices": [{"message": {"role": "assistant", "content": "FINDINGS: none"}}]}
    code, events = _run_main(monkeypatch, capsys, lambda _: resp)
    assert code == 0 and events[-1] == {**events[-1], "type": "result", "result": "FINDINGS: none"}


def test_bash_timeout_kills_whole_process_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(agent_loop, "CMD_TIMEOUT_S", 1)
    marker = tmp_path / "child-alive"
    out = agent_loop.bash(f"(sleep 3; touch {marker}) & sleep 30")
    assert "timed out" in out
    time.sleep(3.5)
    assert not marker.exists(), "background child survived the timeout"


def test_bash_output_with_invalid_utf8_is_replaced() -> None:
    assert "\ufffd" in agent_loop.bash("printf 'ok\\377\\n'")


def test_max_turns_without_final_text_is_marked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(agent_loop, "MAX_TURNS", 2)
    call = {"id": "1", "function": {"arguments": json.dumps({"command": "true"})}}
    resp = {"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [call]}}]}
    code, events = _run_main(monkeypatch, capsys, lambda _: resp)
    assert code == 0
    assert events[-1]["type"] == "result" and events[-1]["stop"] == "max_turns"
