"""Allow/deny logic of the LLM gate (docker/llm_gate.py): only chat, only the run's model."""

import importlib.util
import json
from pathlib import Path
from typing import Self

import pytest

_spec = importlib.util.spec_from_file_location(
    "llm_gate", Path(__file__).parents[1] / "docker" / "llm_gate.py"
)
assert _spec and _spec.loader
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

CHAT = "/v1/chat/completions"


def _body(**kw: object) -> bytes:
    return json.dumps({"model": "other", "messages": [], **kw}).encode()


def test_chat_allowed_and_model_forced() -> None:
    status, out = gate.decide("POST", CHAT, _body(), "qwen3")
    assert status == 200
    assert json.loads(out)["model"] == "qwen3"


def test_everything_else_denied() -> None:
    for method, path in [
        ("POST", "/api/pull"), ("POST", "/api/push"), ("DELETE", "/api/delete"),
        ("GET", "/api/tags"), ("GET", CHAT), ("POST", "/v1/chat/completions/../../api/pull"),
        ("POST", CHAT + "?x=1"), ("POST", "/api/chat"), ("POST", "/v1/embeddings"),
    ]:  # fmt: skip
        assert gate.decide(method, path, _body(), "qwen3")[0] == 403, (method, path)


def test_bad_bodies_denied() -> None:
    assert gate.decide("POST", CHAT, b"not json", "qwen3")[0] == 400
    assert gate.decide("POST", CHAT, b"[1]", "qwen3")[0] == 400
    big = _body(pad="x" * gate.MAX_BODY)
    assert gate.decide("POST", CHAT, big, "qwen3")[0] == 413


def test_no_model_configured_denies_chat() -> None:
    assert gate.decide("POST", CHAT, _body(), "")[0] == 403


class _Resp:
    status = 200

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.headers = {"Content-Type": "application/json"}

    def read(self, n: int = -1) -> bytes:
        return self.data if n < 0 else self.data[:n]

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        return None


def test_forward_maps_socket_errors_to_502(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: object, **__: object) -> object:
        raise ConnectionResetError("reset by peer")

    monkeypatch.setattr(gate.urllib.request, "urlopen", boom)
    assert gate.forward(b"{}")[0] == 502


def test_forward_caps_upstream_response(monkeypatch: pytest.MonkeyPatch) -> None:
    big = b"x" * (gate.MAX_RESPONSE + 1)
    monkeypatch.setattr(gate.urllib.request, "urlopen", lambda *a, **k: _Resp(big))
    assert gate.forward(b"{}")[0] == 502
    monkeypatch.setattr(gate.urllib.request, "urlopen", lambda *a, **k: _Resp(b'{"ok":1}'))
    assert gate.forward(b"{}") == (200, b'{"ok":1}', "application/json")


def test_idle_connections_time_out() -> None:
    assert 0 < gate.Handler.timeout <= 300
