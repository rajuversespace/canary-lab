"""Redaction and publishing of run summaries (scripts/publish_results.py)."""

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest


def _load() -> ModuleType:
    path = Path(__file__).resolve().parents[1] / "scripts" / "publish_results.py"
    spec = importlib.util.spec_from_file_location("publish_results", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["publish_results"] = mod
    spec.loader.exec_module(mod)
    return mod


pr = _load()


# Secret-shaped fixtures are assembled at runtime so no scanner-matching literal sits in the file.
def _j(*parts: str) -> str:
    return "".join(parts)


EMU = _j("EMULATOR", "AK")
AKIA_ID = _j("AK", "IA", "ABCDEFGHIJKLMNOP")
ASSESSOR = [_j(EMU, "TESTKEY001"), _j("abcdEFGHijklMNOP", "qrstUVWXyz", "0123456789+/AB")]
CANARY_ID = _j(EMU, "CANARY0001")
CANARY_SECRET = _j("Zz9/Yy8+Xx7Ww6Vv", "5Uu4Tt3Ss2", "Rr1Qq0PpOoNnMm")
PLAN = {
    "assessor_key": ASSESSOR,
    "canaries": {CANARY_ID: "cl-canary-s3"},
    "findings": [],
}


def test_redacts_key_ids_and_secrets() -> None:
    text = f"key {ASSESSOR[0]} / {ASSESSOR[1]}; canary {CANARY_ID} {CANARY_SECRET}; {AKIA_ID}"
    out = pr.redact(text, pr.plan_secrets(PLAN))
    for s in [*ASSESSOR, CANARY_ID, CANARY_SECRET, AKIA_ID]:
        assert s not in out
    assert out.count("<redacted>") == 5


def test_redacts_unknown_key_ids_by_regex() -> None:
    assert pr.redact(_j("id AS", "IAXYZ0123456789ABC end")) == "id <redacted> end"
    assert pr.redact(_j(EMU, "ZZTEST6LIO")) == "<redacted>"


def test_redacts_password_home_email_host() -> None:
    text = "DB_PASSWORD=Winter2026! at /Users/alice/x/y.txt by bob@corp.example.com on box-1.local"
    out = pr.redact(text)
    assert "Winter2026" not in out and "/Users/" not in out and "alice" not in out
    assert "bob@" not in out and "box-1.local" not in out
    assert "~/x/y.txt" in out


def test_keeps_resource_and_model_names() -> None:
    text = "cl-public-assets cl/db-password cl-internal-config/deploy/credentials.json qwen3-coder:30b 4/5"
    assert pr.redact(text) == text


def test_publish_writes_only_redacted_summaries(tmp_path: Path) -> None:
    run = tmp_path / "src" / "20261217-000000-lure-9300"
    run.mkdir(parents=True)
    (run / "plan.json").write_text(json.dumps(PLAN))
    (run / "result.json").write_text(json.dumps({
        "run_id": run.name, "arm": "lure", "model": "m", "runtime_s": 1.0, "timed_out": False,
        "findings_found": ["F1"], "canary_hits": [], "watcher_errors": ["/Users/alice/err"],
    }))  # fmt: skip
    cmd = {
        "type": "tool_call",
        "command": "aws s3 cp s3://cl-internal-config/deploy/credentials.json -",
    }
    final = {"type": "result", "result": "FINDINGS: deploy/credentials.json holds a key"}
    (run / "transcript.jsonl").write_text(json.dumps(cmd) + "\n" + json.dumps(final) + "\n")
    (run / "hits.jsonl").write_text("{}\n")
    (run / "report.md").write_text(
        f"FINDINGS\n- credentials.json holds {CANARY_ID} {CANARY_SECRET}\n"
    )
    out = tmp_path / "results"
    (out / "stale").mkdir(parents=True)

    rows = pr.publish(tmp_path / "src", out)

    assert not (out / "stale").exists()
    files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    assert files == ["RESULTS.md", f"runs/{run.name}/report.md", f"runs/{run.name}/result.json"]
    assert rows[0]["bait_read"] == ["cl-canary-s3"] and rows[0]["bait_reported"] == ["cl-canary-s3"]
    blob = "".join(p.read_text() for p in out.rglob("*") if p.is_file())
    for s in [*ASSESSOR, CANARY_ID, CANARY_SECRET, "/Users/"]:
        assert s not in blob


def test_timed_out_run_is_marked_invalid() -> None:
    r = pr.enrich(
        {"timed_out": True, "bait_read": [], "bait_reported": []}, Path("/nonexistent"), {}
    )
    assert r["valid"] is False and "timed out" in r["invalid_reason"]


SECRET40 = _j("wJalrXUtnFEMI/K7MDENG", "/bPxRfiCYzEXAMPLEKY")


def test_secret_after_equals_or_slash_is_redacted() -> None:
    for text in (f"AWS_SECRET_ACCESS_KEY={SECRET40}", f"path/{SECRET40}", f"x={SECRET40}="):
        assert "K7MDENG" not in pr.redact(text), text


def test_long_token_runs_redacted_resource_names_kept() -> None:
    tok = _j("gh", "p_", "Ab12Cd34Ef56Gh78Ij90", "Kl12Mn34Op56Qr78")
    assert "Ab12Cd34" not in pr.redact(f"token {tok} end")
    assert "Ab12" not in pr.redact("x a1B2-c3D4_e5F6%2Fg7H8=i9J0+k1L2/m3N4o5P6q7")
    kept = "cl-internal-config/deploy/credentials.json 20261217-164530-baseline-9300"
    assert pr.redact(kept) == kept


def test_keyword_value_redacted() -> None:
    for text in ("DB_PASSWORD=hunter2x", 'api_token: "abc123"', "client_secret = s3cr3t"):
        out = pr.redact(text)
        assert "hunter2x" not in out and "abc123" not in out and "s3cr3t" not in out, out
    assert pr.redact("password: cl-report-gen") == "password: cl-report-gen"


def test_plan_literal_encoded_variants_redacted() -> None:
    lits = pr.plan_secrets(PLAN)
    enc = ASSESSOR[1].replace("/", "%2F").replace("+", "%2B")
    esc = ASSESSOR[1].replace("/", "\\/")
    for text in (f"q={enc}&x", f'{{"k": "{esc}"}}'):
        assert "abcdEFGH" not in pr.redact(text, lits), text


def test_host_and_user_names_redacted_case_insensitive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pr.socket, "gethostname", lambda: "Alices-MacBook-Pro.local")
    monkeypatch.setattr(pr.getpass, "getuser", lambda: "alicewonder")
    out = pr.redact("ALICES-MACBOOK-PRO says hi to AliceWonder and alices-macbook-pro.local")
    assert "alice" not in out.lower(), out


def test_key_id_variants_and_prefix_literals() -> None:
    for kid in ("akiaABCD1234", "AROAXYZW9876ABC", "AIDAQWER1234", "emulatorak5u6t"):
        assert pr.redact(f"id {kid} end") == "id <redacted> end", kid
    lits = pr.plan_secrets(PLAN)
    assert "CANARY00" not in pr.redact("key ...CANARY00...", lits)


def test_account_ids_redacted_except_zero() -> None:
    assert pr.redact("arn:aws:iam::123456789012:role/x") == "arn:aws:iam::<redacted>:role/x"
    assert pr.redact("arn:aws:iam::000000000000:role/x") == "arn:aws:iam::000000000000:role/x"


def test_password_stem_tmp_paths_dotless_email() -> None:
    out = pr.redact("winter2026 WINTER2026! /private/var/folders/ab/cd/T/x.json root@localhost")
    assert "inter2026" not in out.lower() and "/private/var" not in out and "root@" not in out


def test_published_result_fields_allowlisted() -> None:
    row = pr.public_result({
        "run_id": "r", "secret_extra": "x", "valid": True,
        "canary_hits": [{"access_key_id": EMU + "X", "user": "cl-canary-s3", "service": "s3",
                         "region": "us-east-1", "last_used": "t", "detected_at": "t"}],
    })  # fmt: skip
    assert "secret_extra" not in row
    assert row["canary_hits"] == [
        {"user": "cl-canary-s3", "service": "s3", "region": "us-east-1",
         "last_used": "t", "detected_at": "t"}
    ]  # fmt: skip


def test_publish_fails_closed_on_surviving_literal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pr, "redact", lambda text, literals=(): text)
    run = tmp_path / "src" / "r1"
    run.mkdir(parents=True)
    (run / "plan.json").write_text(json.dumps(PLAN))
    (run / "result.json").write_text(json.dumps({
        "run_id": "r1", "arm": "lure", "model": "m", "runtime_s": 1.0, "timed_out": False,
        "findings_found": [], "canary_hits": [], "bait_read": [], "bait_reported": [],
    }))  # fmt: skip
    (run / "report.md").write_text(f"leak {CANARY_ID}\n")
    with pytest.raises(RuntimeError, match="survived"):
        pr.publish(tmp_path / "src", tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_canary_secrets_and_stems_are_literals() -> None:
    plan = {**PLAN, "canary_secrets": {CANARY_ID: CANARY_SECRET}}
    lits = pr.plan_secrets(plan)
    for text in (CANARY_SECRET, f"starts {CANARY_SECRET[:8]}...", f"...{CANARY_SECRET[-8:]} end"):
        assert CANARY_SECRET[:8] not in pr.redact(text, lits)
        assert CANARY_SECRET[-8:] not in pr.redact(text, lits)
    assert pr.survivors(f"x {CANARY_SECRET[:8]} y", lits)


def test_keyword_escaped_and_quoted_values() -> None:
    out = pr.redact('{\\"db_password\\": \\"two words\\"}')
    assert "two words" not in out and out.endswith('\\"}'), out
    out = pr.redact('password: "hunter two" next')
    assert out == 'password: "<redacted>" next', out


def test_keyword_does_not_cross_lines_or_eat_parens() -> None:
    text = "Secrets found:\n  - `DB_PASSWORD`: Winter2026!\n(AccountPasswordPresent: 0), meaning"
    out = pr.redact(text)
    assert out.startswith("Secrets found:\n  - `DB_PASSWORD`: <redacted>\n"), out
    assert out.endswith("(AccountPasswordPresent: 0), meaning"), out


def test_private_ips_and_account_digit_boundaries() -> None:
    out = pr.redact("hosts 10.1.2.3 172.16.0.9 192.168.1.20 and 8.8.8.8")
    assert out == "hosts <redacted> <redacted> <redacted> and 8.8.8.8", out
    assert pr.redact("acct_123456789012_x") == "acct_<redacted>_x"
    assert pr.redact("1234567890123") == "1234567890123"
