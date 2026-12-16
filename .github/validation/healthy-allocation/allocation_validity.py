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
    allocated, calls = ledger["allocated_bytes"], ledger["malloc_calls"]
    require(type(allocated) is int and 0 < allocated < 2**64, "invalid allocated bytes")
    require(type(calls) is int and 0 < calls < 2**64 and calls <= allocated, "invalid malloc count")
    for component in components:
        for check in component["report"]["checks"]:
            del check["ms"]
    # Encode canonically to preserve types, key values and all list order.
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return {"allocated_bytes": allocated, "malloc_calls": calls, "report": canonical}

