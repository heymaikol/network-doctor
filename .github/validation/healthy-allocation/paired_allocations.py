"""Requires separate approval for one healthy runner; never use a denied fixture."""
import hashlib
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from allocation_validity import parse, require, valid

METRICS = ("allocated_bytes", "malloc_calls")
VALID_PAIRS = 12

def run_sample(binary, prefix):
    env = os.environ.copy()
    env["NETDOC_HEALTHY_WITNESS"] = str(prefix)
    with prefix.with_suffix(".test.log").open("xb") as log:
        result = subprocess.run(
            (str(binary), "-test.run=^TestHealthyProfileEligibility$", "-test.count=1", "-test.v"),
            cwd=prefix.parent, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=30,
        )
    require(result.returncode == 0, f"{prefix.name} exited {result.returncode}")
    return valid(prefix)

def compare(a, b):
    require(a["report"] == b["report"], "A/B behavior differs outside per-check ms")
    return {m: {"main": a[m], "candidate": b[m]} for m in METRICS}

def main():
    require(len(sys.argv) == 5 and sys.argv[1] == "--approved-runner",
            "usage after hosted approval: paired_allocations.py --approved-runner MAIN CANDIDATE NEW_EVIDENCE")
    arms = {k: Path(v).resolve(strict=True) for k,v in zip(("main","candidate"), sys.argv[2:4])}
    require(arms["main"] != arms["candidate"], "expected two separate binaries")
    out = Path(sys.argv[4]).resolve()
    out.mkdir(mode=0o700)
    def sha(p):
        with p.open("rb") as f:
            return hashlib.file_digest(f,"sha256").hexdigest()
    try:
        meta = {"rounds": VALID_PAIRS, "binaries": {k: sha(p) for k,p in arms.items()},
                "runtime_env": {k: os.environ.get(k) for k in ("GOMAXPROCS","GOGC","GODEBUG","GOMEMLIMIT")}}
        require(meta["binaries"]["main"] != meta["binaries"]["candidate"], "binaries have identical bytes")
        (out/"run.json").write_text(json.dumps(meta, allow_nan=False))
        compare(*(run_sample(arms[k], out/f"warmup-{k}") for k in ("main","candidate")))
        pairs=[]
        for i in range(VALID_PAIRS):
            order=("main","candidate") if i%2==0 else ("candidate","main")
            data={k:run_sample(arms[k],out/f"pair-{i+1:02d}-{k}") for k in order}
            pairs.append({"pair":i+1,"order":order,**compare(data["main"],data["candidate"])})
        summary = {"valid_pairs":len(pairs), "pairs":pairs, "scope":"one instrumented healthy localhost profile per test process"}
        for m in METRICS:
            summary[m] = {"median_main":median(p[m]["main"] for p in pairs),
                          "median_candidate":median(p[m]["candidate"] for p in pairs),
                          "median_paired_delta":median(p[m]["candidate"]-p[m]["main"] for p in pairs)}
        (out/"summary.json").write_text(json.dumps(summary,allow_nan=False))
    finally:
        (out/"SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(out.iterdir()) if p.is_file() and p.name!="SHA256SUMS"))

if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, OverflowError) as exc:
        print(f"REJECTED: {exc}; no aggregate emitted", file=sys.stderr)
        sys.exit(1)
