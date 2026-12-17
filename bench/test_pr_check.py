from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pr_check
import pytest
from metrics import FIELDS, build_report, dirty, record_release

FIXTURE = Path(__file__).parent / "fixtures" / "live_ok.json"
GOOD: dict[str, Any] = json.loads(FIXTURE.read_text())


def sh(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def commit(repo: Path, msg: str = "c") -> None:
    sh(repo, "add", "-A")
    sh(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", msg)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "src" / "canary_lab").mkdir(parents=True)
    (tmp_path / "src" / "canary_lab" / "x.py").write_text("A = 1\n")
    (tmp_path / "bench").mkdir()
    (tmp_path / "README.md").write_text("not gated\n")
    sh(tmp_path, "init", "-q")
    commit(tmp_path)
    return tmp_path


def releases(repo: Path, p50: float | None, mx: float | None) -> Path:
    rel = {"version": "0.1.0", "latency_p50_s": p50, "latency_max_s": mx}
    path = repo / pr_check.RELEASES_REL
    path.write_text(json.dumps({"releases": [rel]}))
    return path


def report(repo: Path, rels: Path, **over: Any) -> Path:
    r = build_report({**GOOD, **over}, pr_check.load_releases(rels), pr_check.code_hash(repo))
    path = repo / pr_check.REPORT_REL
    path.write_text(json.dumps(r))
    return path


def reasons(repo: Path, rels: Path, **over: Any) -> list[str]:
    return pr_check.check(report(repo, rels, **over), rels, repo)


# live JSON contract (tests/live_emulator.py --json)


def test_contract_fixture_keys_and_pass(repo: Path) -> None:
    assert set(GOOD) == set(FIELDS)
    assert pr_check.malformed(GOOD) == []
    assert reasons(repo, releases(repo, None, None)) == []


@pytest.mark.parametrize("key", FIELDS)
def test_contract_missing_key_fails(repo: Path, key: str) -> None:
    rels = releases(repo, None, None)
    m = {k: v for k, v in GOOD.items() if k != key}
    path = repo / pr_check.REPORT_REL
    path.write_text(json.dumps(build_report(m, [], pr_check.code_hash(repo))))
    assert any(key in r for r in pr_check.check(path, rels, repo))


@pytest.mark.parametrize(
    "over",
    [
        {"missed": False},
        {"false_positives": 0.0},
        {"checks_total": "30"},
        {"checks_passed": -1},
        {"latency_s": []},
        {"latency_s": [1.0, float("nan")]},
        {"latency_s": [1.0, float("inf")]},
        {"latency_s": [0.0]},
        {"latency_s": [-1.0]},
        {"latency_s": ["1.0"]},
        {"latency_s": [True]},
        {"latency_s": 2.0},
    ],
)
def test_strict_parsing(repo: Path, over: dict[str, Any]) -> None:
    assert reasons(repo, releases(repo, None, None), **over) != []


# rule


def test_pass_with_baseline(repo: Path) -> None:
    assert reasons(repo, releases(repo, 2.4, 3.9)) == []


def test_null_baseline_skips_latency(repo: Path) -> None:
    assert reasons(repo, releases(repo, None, None), latency_s=[500.0]) == []


def test_missed(repo: Path) -> None:
    assert any("missed 1" in r for r in reasons(repo, releases(repo, None, None), missed=1))


def test_false_positive(repo: Path) -> None:
    rs = reasons(repo, releases(repo, None, None), false_positives=2)
    assert any("false_positives 2" in r for r in rs)


def test_failed_checks(repo: Path) -> None:
    rs = reasons(repo, releases(repo, None, None), checks_passed=29)
    assert any("checks_passed 29" in r for r in rs)


def test_below_min_checks(repo: Path) -> None:
    n = pr_check.MIN_CHECKS - 1
    rs = reasons(repo, releases(repo, None, None), checks_passed=n, checks_total=n)
    assert any("full live suite" in r for r in rs)


def test_latency_regression(repo: Path) -> None:
    rels = releases(repo, 10.0, 12.0)  # p50 limit 12.5, max limit 15
    rs = reasons(repo, rels, latency_s=[13.0, 13.0, 14.0])
    assert len(rs) == 1 and "latency_p50_s" in rs[0]


def test_latency_min_margin(repo: Path) -> None:
    rels = releases(repo, 1.0, 2.0)  # 25% < 1.0s, so the 1.0s margin applies
    assert reasons(repo, rels, latency_s=[1.9, 1.9, 2.9]) == []
    assert any("latency_p50_s" in r for r in reasons(repo, rels, latency_s=[2.1, 2.1]))


def test_tampered_verdict_rechecked(repo: Path) -> None:
    rels = releases(repo, None, None)
    rep = report(repo, rels, missed=1)
    data = json.loads(rep.read_text())
    data["verdict"] = "pass"
    rep.write_text(json.dumps(data))
    assert any("missed" in r for r in pr_check.check(rep, rels, repo))


def test_missing_report(repo: Path) -> None:
    rels = releases(repo, None, None)
    assert "missing" in pr_check.check(repo / "nope.json", rels, repo)[0]


# code hash


def test_hash_mismatch(repo: Path) -> None:
    rels = releases(repo, None, None)
    rep = report(repo, rels)
    (repo / "src" / "canary_lab" / "x.py").write_text("A = 2\n")
    sh(repo, "add", "-A")
    assert "different code" in pr_check.check(rep, rels, repo)[0]


def test_mode_change_changes_hash(repo: Path) -> None:
    before = pr_check.code_hash(repo)
    (repo / "src" / "canary_lab" / "x.py").chmod(0o755)
    sh(repo, "add", "-A")
    assert pr_check.code_hash(repo) != before


def test_ungated_and_outputs_keep_hash(repo: Path) -> None:
    before = pr_check.code_hash(repo)
    (repo / "README.md").write_text("changed\n")
    releases(repo, 1.0, 2.0)
    (repo / pr_check.REPORT_REL).write_text("{}")
    sh(repo, "add", "-A")
    assert pr_check.code_hash(repo) == before


def test_new_gated_path_changes_hash(repo: Path) -> None:
    before = pr_check.code_hash(repo)
    (repo / "bench" / "pr_check.py").write_text("# weakened\n")
    sh(repo, "add", "-A")
    assert pr_check.code_hash(repo) != before


# --base diff


def test_base_unchanged_skips(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (repo / "README.md").write_text("docs only\n")
    commit(repo)
    assert pr_check.main(["--base", "HEAD~1", "--root", str(repo)]) == 0
    assert "unchanged" in capsys.readouterr().out


def test_base_gated_change_needs_report(repo: Path) -> None:
    (repo / "uv.lock").write_text("changed\n")
    commit(repo)
    assert pr_check.main(["--base", "HEAD~1", "--root", str(repo)]) == 1


def test_base_bad_ref_raises(repo: Path) -> None:
    with pytest.raises(RuntimeError):
        pr_check.main(["--base", "no-such-ref", "--root", str(repo)])


def test_base_passing_report(repo: Path) -> None:
    (repo / "src" / "canary_lab" / "x.py").write_text("A = 3\n")
    commit(repo)
    rels = releases(repo, None, None)
    report(repo, rels)
    commit(repo)
    assert pr_check.main(["--base", "HEAD~2", "--root", str(repo), "--releases", str(rels)]) == 0


# metrics.py helpers


def test_record_release_then_compared(repo: Path) -> None:
    rels = releases(repo, None, None)
    rep = json.loads(report(repo, rels).read_text())
    data = record_release(json.loads(rels.read_text()), rep, "0.1.0")
    assert [r["version"] for r in data["releases"]] == ["0.1.0"]
    assert data["releases"][0]["latency_p50_s"] == 2.4
    rels.write_text(json.dumps(data))
    assert any("latency_max_s" in r for r in reasons(repo, rels, latency_s=[2.4, 9.0]))


def test_dirty(repo: Path) -> None:
    assert not dirty(repo)
    (repo / pr_check.REPORT_REL).write_text("{}")
    assert not dirty(repo)
    (repo / "scripts").mkdir()
    (repo / "scripts" / "new.sh").write_text("true\n")
    assert dirty(repo)


def test_head_limits_diff_to_pr_changes(repo: Path) -> None:
    sh(repo, "branch", "pr")
    (repo / "uv.lock").write_text("main moved\n")
    commit(repo)  # main changes gated code after the PR branched
    assert pr_check.main(["--base", "pr", "--head", "pr", "--root", str(repo)]) == 0


def test_report_is_directory_fails_cleanly(repo: Path) -> None:
    rels = releases(repo, None, None)
    rep = repo / pr_check.REPORT_REL
    rep.mkdir()
    rs = pr_check.check(rep, rels, repo)
    assert len(rs) == 1 and "cannot be read" in rs[0]


def test_report_not_utf8_fails_cleanly(repo: Path) -> None:
    rels = releases(repo, None, None)
    rep = repo / pr_check.REPORT_REL
    rep.write_bytes(b"\xff\xfe")
    assert "cannot be read" in pr_check.check(rep, rels, repo)[0]
