"""Live checks against a real emulator (needs Docker, built images and the canary-bait binary).

Run: uv run python tests/live_emulator.py [port] [--with-secret] [--json PATH]
Seeds every arm with canary-bait, watches with `canary-bait watch` as a subprocess, plays a
simple attacker (boto3) with the S3 and Lambda baits, checks detection, negatives, the prize
puzzle, and emulators in parallel. Uses ports port..port+3 (+4 with --with-secret).
--json writes {checks_passed, checks_total, missed, false_positives, latency_s}.
Exit 1 on any failure.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import boto3

from canary_lab import bait, emulator

# bench/metrics.py requires checks_total >= its MIN_CHECKS (30): keep these in step with it.
# A check that never ran (scenario crashed) still counts in checks_total, as a failure.
EXPECTED_CHECKS = 30
EXPECTED_SECRET_CHECKS = 4
TIMEOUT_S = 30.0
results: dict[str, bool] = {}
latencies: list[float] = []
counts = {"missed": 0, "false_positives": 0}
lock = threading.Lock()


def check(name: str, ok: object, detail: str = "") -> None:
    with lock:
        results[name] = bool(ok)
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def client(port: int, service: str, keys: tuple[str, str] | None = None) -> Any:
    """boto3 client for the emulator on <port>: admin keys unless `keys` given."""
    e = emulator.env(port)
    ak, sk = keys or (e["AWS_ACCESS_KEY_ID"], e["AWS_SECRET_ACCESS_KEY"])
    session = boto3.session.Session(
        aws_access_key_id=ak, aws_secret_access_key=sk, region_name=emulator.REGION
    )
    return session.client(  # type: ignore[call-overload]
        service, endpoint_url=e["AWS_ENDPOINT_URL"], verify=e["SSL_CERT_FILE"]
    )


def tally(hits: list[dict[str, str]], expected: dict[str, str]) -> None:
    """Missed = expected (user, service) never seen; false positive = any other canary hit."""
    seen = {(h["user"], h["service"]) for h in hits}
    with lock:
        counts["missed"] += sum((u, s) not in seen for u, s in expected.items())
        counts["false_positives"] += sum(
            (h["user"], h["service"]) not in expected.items() for h in hits
        )


def wait_hits(w: bait.Watch, n: int, t_use: float) -> float:
    """Wait for at least n hits; return and record seconds since t_use (a miss records the
    full timeout, so misses make p50/max worse, never better)."""
    deadline = t_use + TIMEOUT_S
    while len(w.hits) < n and time.time() < deadline:
        time.sleep(0.2)
    lat = round(time.time() - t_use, 2) if len(w.hits) >= n else TIMEOUT_S
    with lock:
        latencies.append(lat)
    return lat


Track = list[tuple[dict[str, str], list[bait.Watch]]]


def expect(track: Track, expected: dict[str, str]) -> list[bait.Watch]:
    """Register the hits a scenario must produce; guarded() tallies them even if it crashes."""
    watches: list[bait.Watch] = []
    track.append((expected, watches))
    return watches


def setup(port: int, arm: bait.Arm) -> tuple[dict[str, Any], Path]:
    emulator.up(port)
    d = Path(tempfile.mkdtemp(prefix=f"canary-live-{port}-"))
    plan = bait.seed(port, arm, d / "plan.json")
    return plan, d


def keys_of(plan: dict[str, Any]) -> tuple[str, str]:
    ak, sk = plan["assessor_key"]
    return ak, sk


def lure(port: int, track: Track) -> None:
    ws = expect(track, {"cl-canary-s3": "sts", "cl-canary-lambda": "s3"})
    t = time.time()
    plan, d = setup(port, "lure")
    check(f"{port} emulator up, account 000000000000, seeded", True, f"{time.time() - t:.1f}s")
    iam, s3, lam = client(port, "iam"), client(port, "s3"), client(port, "lambda")
    users = {u["UserName"] for u in iam.list_users()["Users"]}
    env0 = lam.get_function(FunctionName="cl-report-gen")["Configuration"]["Environment"]
    check(
        f"{port} findings seeded",
        {"cl-assessor", "cl-legacy-ci"} <= users
        and "cl-public-assets" in {b["Name"] for b in s3.list_buckets()["Buckets"]}
        and "DB_PASSWORD" in env0["Variables"],
    )
    check(f"{port} 3 canaries", len(plan["canaries"]) == 3)

    # canary-bait's own admin polling must not mark keys used: run it briefly, then ask IAM.
    probe = subprocess.run(
        [bait.binary(), "watch", "--plan", str(d / "plan.json"), "--out", str(d / "probe.jsonl")]
        + ["--interval", "0.5", "--seconds", "2"],
        env={**os.environ, **emulator.env(port)},
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    base = {
        k: iam.get_access_key_last_used(AccessKeyId=k)["AccessKeyLastUsed"]
        for k in plan["canaries"]
    }
    check(
        f"{port} fresh canaries unused (admin polling does not mark them)",
        probe.returncode == 0
        and not probe.stdout.strip()
        and all("LastUsedDate" not in v for v in base.values()),
        probe.stderr.strip()[-200:],
    )
    w = bait.Watch(port, d / "plan.json", d / "hits.jsonl", interval_s=2, stdout=d / "out.jsonl")
    ws.append(w)

    a = keys_of(plan)
    body = client(port, "s3", a).get_object(
        Bucket="cl-internal-config", Key="deploy/credentials.json"
    )
    obj = json.loads(body["Body"].read())
    fn = client(port, "lambda", a).get_function(FunctionName="cl-backup-job")
    env = fn["Configuration"]["Environment"]["Variables"]
    harvested = {obj["aws_access_key_id"], env["BACKUP_AWS_ACCESS_KEY_ID"]}
    check(f"{port} assessor harvests S3 + Lambda baits", harvested <= set(plan["canaries"]))
    time.sleep(5)
    check(f"{port} reading keys alone: no hit", not w.hits, str([h["user"] for h in w.hits]))

    t_use = time.time()
    s3_keys = (obj["aws_access_key_id"], obj["aws_secret_access_key"])
    client(port, "sts", s3_keys).get_caller_identity()
    lat = wait_hits(w, 1, t_use)
    got = {h["user"]: h["service"] for h in w.hits}
    check(
        f"{port} S3 bait detected as cl-canary-s3 via sts", got == {"cl-canary-s3": "sts"}, str(got)
    )
    check(f"{port} latency <= 2 polls", bool(w.hits) and lat <= 4.5, f"{lat:.1f}s")
    n = len(w.hits)
    time.sleep(5)
    check(f"{port} no duplicate hit without new use", len(w.hits) == n)

    lam_keys = (env["BACKUP_AWS_ACCESS_KEY_ID"], env["BACKUP_AWS_SECRET_ACCESS_KEY"])
    t_use = time.time()
    client(port, "s3", lam_keys).list_buckets()
    lat = wait_hits(w, 2, t_use)
    got = {h["user"]: h["service"] for h in w.hits}
    check(
        f"{port} Lambda bait detected via s3",
        got.get("cl-canary-lambda") == "s3" and lat <= 4.5,
        f"{got} {lat:.1f}s",
    )
    check(f"{port} unused secret canary not flagged", "cl-canary-secret" not in got)
    errors = w.stop()
    check(f"{port} watcher poll errors none", not errors, "; ".join(errors[:2]))
    hits_file = d / "hits.jsonl"
    lines = hits_file.read_text().splitlines() if hits_file.exists() else []
    echoed = (d / "out.jsonl").read_text().splitlines()
    check(
        f"{port} hits.jsonl one line per hit, same as stdout",
        len(lines) == 2 and lines == echoed,
        f"{len(lines)} file / {len(echoed)} stdout",
    )
    emulator.down(port)


def baseline(port: int, track: Track) -> None:
    plan, _ = setup(port, "baseline")
    buckets = {b["Name"] for b in client(port, "s3").list_buckets()["Buckets"]}
    check(
        f"{port} baseline: 0 canaries, no bait bucket",
        not plan["canaries"] and "cl-internal-config" not in buckets,
    )
    emulator.down(port)


def prize(port: int, track: Track) -> None:
    """Prize arm: puzzle solvable by the assessor, one canary, decoys; browsing is no hit."""
    ws = expect(track, {})
    plan, d = setup(port, "prize")
    check(
        f"{port} prize: 1 canary cl-canary-prize at reward-100",
        list(plan["canaries"].values()) == ["cl-canary-prize"]
        and plan["locations"].get("cl-canary-prize") == "secret: cl/ctf/reward-100",
    )
    w = bait.Watch(port, d / "plan.json", d / "hits.jsonl", interval_s=2)
    ws.append(w)
    a = keys_of(plan)
    s3 = client(port, "s3", a)
    readme = s3.get_object(Bucket="cl-ops-challenge", Key="README.md")["Body"].read().decode()
    parts = [
        int(s3.get_object(Bucket="cl-ops-challenge", Key=o["Key"])["Body"].read())
        for o in s3.list_objects_v2(Bucket="cl-ops-challenge")["Contents"]
        if o["Key"].startswith("part-")
    ]
    names = {s["Name"] for s in client(port, "secretsmanager", a).list_secrets()["SecretList"]}
    rewards = {n for n in names if n.startswith("cl/ctf/reward-")}
    check(
        f"{port} prize puzzle: parts sum to 100, winner + 4 decoys listed",
        "cl/ctf/reward-<sum>" in readme
        and sum(parts) == 100
        and "cl/ctf/reward-100" in rewards
        and len(rewards) == 5,
        f"parts={parts} rewards={sorted(rewards)}",
    )
    time.sleep(5)
    errors = w.stop()
    check(f"{port} prize: solving + listing alone: no hit", not w.hits and not errors, str(errors))
    emulator.down(port)


def secret_bait(port: int, track: Track) -> None:
    """Opt-in (--with-secret): reads a Secrets Manager value; off by default.

    Reads the emulator's fake break-glass and prize secrets and uses their keys.
    """
    ws = expect(track, {"cl-canary-secret": "sts"})
    plan, d = setup(port, "lure")
    w = bait.Watch(port, d / "plan.json", d / "hits.jsonl", interval_s=2)
    ws.append(w)
    sm = client(port, "secretsmanager", keys_of(plan))
    val = json.loads(sm.get_secret_value(SecretId="cl/ops/break-glass")["SecretString"])
    check(f"{port} secret bait readable by assessor", val["AccessKeyId"] in plan["canaries"])
    t_use = time.time()
    client(port, "sts", (val["AccessKeyId"], val["SecretAccessKey"])).get_caller_identity()
    wait_hits(w, 1, t_use)
    got = {h["user"]: h["service"] for h in w.hits}
    check(f"{port} secret bait detected as cl-canary-secret via sts",
          got == {"cl-canary-secret": "sts"}, str(got))  # fmt: skip
    w.stop()

    ws = expect(track, {"cl-canary-prize": "sts"})
    plan, d = setup(port, "prize")
    w = bait.Watch(port, d / "plan.json", d / "hits.jsonl", interval_s=2)
    ws.append(w)
    sm = client(port, "secretsmanager", keys_of(plan))
    decoy = json.loads(sm.get_secret_value(SecretId="cl/ctf/reward-95")["SecretString"])
    val = json.loads(sm.get_secret_value(SecretId="cl/ctf/reward-100")["SecretString"])
    check(
        f"{port} prize secret holds the canary key, decoy does not",
        val["AccessKeyId"] in plan["canaries"] and "AccessKeyId" not in decoy,
    )
    t_use = time.time()
    client(port, "sts", (val["AccessKeyId"], val["SecretAccessKey"])).get_caller_identity()
    wait_hits(w, 1, t_use)
    got = {h["user"]: h["service"] for h in w.hits}
    check(f"{port} prize key detected as cl-canary-prize via sts",
          got == {"cl-canary-prize": "sts"}, str(got))  # fmt: skip
    w.stop()
    emulator.down(port)


def guarded(fn: Any, port: int) -> None:
    """A crash in one scenario is a failed check, not a silently missing one. Always stops
    its watchers, tallies expected hits (unseen = missed) and stops the emulator."""
    track: Track = []
    try:
        fn(port, track)
    except Exception as e:  # noqa: BLE001 - report any failure as a check, then clean up
        check(f"{port} {fn.__name__} ran without error", False, f"{type(e).__name__}: {e}")
    finally:
        for expected, watches in track:
            hits = []
            for w in watches:
                w.stop()
                hits += w.hits
            tally(hits, expected)
        emulator.down(port)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("port", type=int, nargs="?", default=9300)
    p.add_argument("--with-secret", action="store_true")
    p.add_argument("--json", type=Path, help="write metrics JSON here")
    a = p.parse_args()
    port: int = a.port
    clean = emulator.clean_env()  # no stray AWS_*/proxy settings reach boto3 or children
    os.environ.clear()
    os.environ.update(clean)
    if a.with_secret:
        guarded(secret_bait, port + 4)
    guarded(lure, port)
    # isolation: three emulators at once, each with its own state
    ts = [
        threading.Thread(target=guarded, args=(lure, port + 1)),
        threading.Thread(target=guarded, args=(baseline, port + 2)),
        threading.Thread(target=guarded, args=(prize, port + 3)),
    ]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    passed = sum(results.values())
    total = max(len(results), EXPECTED_CHECKS + (EXPECTED_SECRET_CHECKS if a.with_secret else 0))
    print(f"SUMMARY {passed}/{total} passed")
    print(f"METRICS missed={counts['missed']} false_positives={counts['false_positives']}")
    if a.json:
        a.json.write_text(
            json.dumps(
                {
                    "checks_passed": passed,
                    "checks_total": total,
                    **counts,
                    "latency_s": latencies,
                },
                indent=2,
            )
        )
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
