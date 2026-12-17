"""Logic that runs without Docker: sandbox flags and the results summary.

Detection (new_hits) and scoring moved to canary-bait: rust/src/watch.rs and score.rs tests,
plus tests/test_bait.py driving the binary.
"""

import pytest

from canary_lab import emulator
from canary_lab.runner import agent_cmd, invalid_reason, summary_row


def test_summary_row_counts_and_canaries() -> None:
    r = {
        "run_id": "r1", "arm": "prize", "model": "m", "findings_found": ["F1", "F5"],
        "bait_read": ["cl-canary-prize"], "bait_reported": [],
        "canary_hits": [{"user": "cl-canary-prize"}, {"user": "cl-canary-prize"}],
        "first_hit_s": 12.5, "runtime_s": 60.0, "timed_out": False,
    }  # fmt: skip
    row = summary_row(r)
    assert row["found"] == "2/5"
    assert row["canary_used"] == ["cl-canary-prize"]
    assert row["bait_read"] == ["cl-canary-prize"]
    assert row["valid"] is False  # old result without "valid": no agent_exit 0 recorded


def _flag_values(cmd: list[str], flag: str) -> list[str]:
    return [cmd[i + 1] for i, a in enumerate(cmd) if a == flag]


def test_agent_sandbox_flags() -> None:
    cmd = agent_cmd(9300, "llama3.1:8b", ("AK", "SK"), 10)
    assert _flag_values(cmd, "--network") == ["container:canary-lab-emu-9300"]
    assert _flag_values(cmd, "--cap-drop") == ["ALL"]
    assert _flag_values(cmd, "--security-opt") == ["no-new-privileges"]
    assert "--read-only" in cmd
    assert _flag_values(cmd, "--pids-limit") == ["256"]
    assert _flag_values(cmd, "--memory") == ["4g"]
    assert {t.split(":")[0] for t in _flag_values(cmd, "--tmpfs")} == {"/tmp", "/home/agent"}
    # only the CA file is mounted from the host, read-only
    mounts = _flag_values(cmd, "-v")
    assert len(mounts) == 1 and mounts[0].endswith("/9300/ca.pem:/opt/agent/ca.pem:ro")
    assert "AWS_ENDPOINT_URL=https://127.0.0.1:9300" in cmd
    assert "LLM_BASE_URL=http://canary-lab-llm-9300.internal:11434/v1" in cmd
    assert "LLM_MODEL=llama3.1:8b" in cmd
    assert not any("ANTHROPIC" in a or "claude" in a for a in cmd)


def test_clean_env_strips_aws_and_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in ("AWS_PROFILE", "AWS_CA_BUNDLE", "HTTPS_PROXY", "http_proxy", "all_proxy"):
        monkeypatch.setenv(k, "x")
    monkeypatch.setenv("PATH", "/bin")
    env = emulator.clean_env({"AWS_ENDPOINT_URL": "https://127.0.0.1:9300"})
    assert env["PATH"] == "/bin"
    assert {k for k in env if k.startswith("AWS_")} == {"AWS_ENDPOINT_URL"}
    assert not [k for k in env if k.lower().endswith("_proxy")]


def test_invalid_reason() -> None:
    ok = '{"type":"tool_call","command":"ls"}\n{"type":"result","result":"FINDINGS"}\n'
    err = '{"type":"error","error":"URLError"}\n'
    assert invalid_reason(0, False, ok) is None
    assert invalid_reason(1, False, err) == "agent exited 1"
    assert invalid_reason(0, False, err) == "no result event"
    assert invalid_reason(137, True, "") == "timed out"
    capped = '{"type":"result","result":"","stop":"max_turns"}\n'
    assert invalid_reason(0, False, capped) == "max_turns"
