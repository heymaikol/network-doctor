"""Private paired driver. Do not run on the denied cloud host."""
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys

PORTS = list(range(38180, 38188))

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def parse(path):
    def unique(fields):
        data = {}
        for key, val in fields:
            require(key not in data, "duplicate JSON key")
            data[key] = val
        return data
    return json.loads(path.read_text(), object_pairs_hook=unique)

def valid(prefix):
    ledger = parse(prefix.with_suffix(".ledger.json"))
    payload = parse(prefix.with_suffix(".stdout.json"))
    require(prefix.with_suffix(".stderr.txt").read_bytes() == b"", "sample stderr")
    require(ledger["preflight_interfaces"] is True and type(ledger["exit"]) is int and ledger["exit"] == 0, "interface or exit")
    require(ledger["fixed_ports"] == PORTS, "wrong ports")
    for k, expected in [("components",[1]*8), ("accepted",[1]*8), ("scheduler_callbacks",[[1]*3 for _ in PORTS])]:
        require(json.dumps(ledger[k]) == json.dumps(expected), f"bad {k}")
    elapsed = ledger["elapsed_ns"]
    require(type(elapsed) is int and elapsed > 0, "no elapsed measurement")
    components = payload["components"]
    require(payload["ok"] is True and len(components) == 8 and
            payload["schema"] == "netdoc.profile-report.v1" and payload["profile"] == "synthetic" and
            type(payload["profile_version"]) is int and payload["profile_version"] == 1 and
            payload["aggregate"]["status"] == "PASS", "wrong profile or aggregate")

    for i, component in enumerate(components, 1):
        report = component["report"]
        target = {"host": "127.0.0.1", "port": PORTS[i-1], "protocol": "none"}
        require(component["id"] == f"c{i}" and report["ok"] is True and
                component["focus"] == "target_tcp" and component["status"] == "PASS" and
                not component.get("fallback_for") and component["target"] == report["target"] == target,
                "wrong component identity, health or endpoint")
        rows = report["checks"]
        require(len(rows) == 3 and {r["id"] for r in rows} == {"iface", "dns", "target_tcp"}, "wrong ledger")
        for row in rows:
            require(type(row["ms"]) is int, "invalid duration")
            if row["id"] == "dns":
                require(row["status"] == "N/A" and row["ms"] >= 0 and row["detail"] == "literal IP 127.0.0.1, no DNS needed", "invalid structural DNS result")
            else:
                require(row["status"] == "PASS" and row["ms"] > 0, "invalid probe pass")
    return elapsed

def hash_file(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()

def run():
    require(len(sys.argv) == 6 and sys.argv[1] == "--approved-runner", "usage: paired.py --approved-runner MAIN_BIN CANDIDATE_BIN NEW_EVIDENCE_DIR ROUNDS")
    arms = {"main": Path(sys.argv[2]).resolve(strict=True), "candidate": Path(sys.argv[3]).resolve(strict=True)}
    output = Path(sys.argv[4]).resolve()
    rounds = int(sys.argv[5])
    require(rounds >= 2 and rounds % 2 == 0, "use an even round count for balanced ordering")
    require(arms["main"] != arms["candidate"], "supply separate binaries")
    output.mkdir(mode=0o700)
    env = os.environ.copy()
    ratios, rows = [], []
    try:
        (output/"run.json").write_text(json.dumps({
            "rounds": rounds, "fixture_ports": PORTS, "node": os.uname().nodename,
            "binaries": {k: hash_file(v) for k,v in arms.items()},
            "gomaxprocs": env.get("GOMAXPROCS"), "gomemlimit": env.get("GOMEMLIMIT"),
            "gogc": env.get("GOGC"), "godebug": env.get("GODEBUG")}))
        for i in range(rounds):
            order = ("main", "candidate") if i % 2 == 0 else ("candidate", "main")
            times = {}
            for k in order:
                prefix = output / f"{i:03d}-{k}"
                env["NETDOC_HEALTHY_WITNESS"] = str(prefix)
                with prefix.with_suffix(".test.log").open("wb") as log:
                    proc = subprocess.run([arms[k], "-test.run=^TestHealthyProfileEligibility$", "-test.count=1", "-test.v"],
                                          env=env, stdout=log, stderr=subprocess.STDOUT, timeout=30, cwd=output)
                require(proc.returncode == 0, f"{prefix.name}: test returned {proc.returncode}")
                times[k] = valid(prefix)
            ratios.append((times["candidate"]/times["main"]-1)*100)
            rows.append({"pair": i+1, "order": order, "main_ns": times["main"], "candidate_ns": times["candidate"]})
        quartiles=statistics.quantiles(ratios,n=4,method="inclusive")
        summary={"valid_pairs":len(ratios), "rows":rows, "paired_percent_changes":ratios,
                 "paired_change_q1_pct":quartiles[0], "paired_change_q3_pct":quartiles[2],
                 "candidate_slower_pairs":sum(r > 0 for r in ratios),
                 "median_paired_percent_change":statistics.median(ratios),
                 "scope":"instrumented localhost benchmark; not historical or production latency"}
        (output/"summary.json").write_text(json.dumps(summary, allow_nan=False))
        print(json.dumps(summary, allow_nan=False))
    finally:
        with (output/"SHA256SUMS").open("w") as hashes:
            for item in sorted(output.iterdir()):
                if item.is_file() and item.name != "SHA256SUMS":
                    with item.open("rb") as f:
                        hashes.write(f"{hashlib.file_digest(f, 'sha256').hexdigest()}  {item.name}\n")

if __name__ == "__main__":
    try:
        run()
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, OverflowError) as exc:
        print(f"REJECTED: {exc}; no aggregate emitted", file=sys.stderr)
        sys.exit(1)
