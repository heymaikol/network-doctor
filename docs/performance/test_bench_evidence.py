"""Deterministic, rootless checks for bench_evidence.py. No wall-clock assertions.

Run from the repository root:
  python3 -B -I -m unittest discover -s docs/performance -p 'test_bench_evidence.py'
"""

import contextlib
import hashlib
import io
import socket
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest import mock

import bench_evidence as be

ARMS = ["BenchmarkRealWatchPasses/stable/incremental", "BenchmarkRealWatchPasses/events/fresh"]
PASSES = 721  # scheduled passes per Watch hour; b.N is 720
SHA = "c" * 40
BINARY_SHA = "b" * 64

# Layout copied from `go test -bench` on Go 1.27.4: tab-separated fields and a
# -16 GOMAXPROCS suffix on the name.
GO_OUT = (
    "goos: linux\ngoarch: amd64\npkg: fixture\ncpu: Fixture CPU\n"
    "{arm}-16\t\t{iters}\t\t{ns} ns/op\t\t{alloc} alloc-bytes/hour\t\t1 allocs/op\n"
    "PASS\nok  \tfixture\t0.01s\n"
)

# Same column layout as `strace -f -c`: % time, seconds, usecs/call, calls,
# optional errors, name. The total row has a value in usecs/call here.
STRACE_OUT = """% time     seconds  usecs/call     calls    errors syscall
------ ----------- ----------- --------- --------- ------------------
 60.00    0.000600          10        60           futex
 40.00    0.000400           4       100        2 read
------ ----------- ----------- --------- --------- ------------------
100.00    0.001000          10       160         2 total
"""


def pass_line(arm, b_n, passes, ns=None):
    sched, name = arm.partition("/")[2].split("/")
    values = ns if ns is not None else [1_000_000 + 1000 * i for i in range(passes)]
    return "NETDOC_WATCH_PASS_NS sched={} arm={} b_n={} passes={} ns={}\n".format(
        sched, name, b_n, passes, ",".join(str(v) for v in values))


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def sha(path):
    return be.sha256_file(path)


def collect_pinned(plan, out, **kwargs):
    """collect, authorized by the digest of the plan file as it is when the call is made. The fixture is hashed here, so
    no test passes a constant digest that would turn a parse error into a mismatch."""
    with open(plan, "rb") as f:
        return be.collect(plan, out, plan_sha256=hashlib.sha256(f.read()).hexdigest(), **kwargs)


def make_dir(root, arms=ARMS, reps=3, instrumented=False, name="latency", passtiming=False):
    """Write a valid collected directory by hand, the way collect would."""
    out = os.path.join(root, name)
    os.makedirs(os.path.join(out, "raw"))
    records = []
    for rep in range(1, reps + 1):
        shift = (rep - 1) % len(arms)
        for pos, arm in enumerate(arms[shift:] + arms[:shift], 1):
            stem = f"{arm.replace('/', '__')}-r{rep:03d}"
            raw_rel = os.path.join("raw", stem + ".txt")
            write(os.path.join(out, raw_rel), GO_OUT.format(arm=arm, iters=720, ns=100 + rep, alloc=1000 * rep))
            stderr_rel = os.path.join("raw", stem + ".stderr")
            write(os.path.join(out, stderr_rel), pass_line(arm, 720, PASSES) if passtiming else "")
            rec = {
                "arm": arm, "rep": rep, "pos": pos, "exit": 0, "wall_s": 1.0,
                "stderr": stderr_rel, "stderr_sha256": sha(os.path.join(out, stderr_rel)),
                "maxrss_kib": 2048 * rep, "user_s": 0.5, "sys_s": 0.25,
                "procs_running_before": 1, "loadavg_1m_before": 0.1,
                "raw": raw_rel, "raw_sha256": sha(os.path.join(out, raw_rel)),
                "binary_sha256": BINARY_SHA,
            }
            if instrumented:
                trace_rel = os.path.join("raw", stem + ".strace")
                write(os.path.join(out, trace_rel), STRACE_OUT)
                rec["trace"] = trace_rel
                rec["trace_sha256"] = sha(os.path.join(out, trace_rel))
            records.append(rec)
    manifest = {
        "tool": be.TOOL, "workload": "fixture", "instrumented": instrumented,
        "passtiming": passtiming, "reps": reps,
        "complete": True, "plan_sha256": "p" * 64, "binary": "/nonexistent/diag.test",
        "binary_sha256": BINARY_SHA, "build": {"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64"},
        "env": {
            "git_sha": SHA, "git_dirty": False, "go_version": "go version go1.27.4 linux/amd64",
            "go_env": {"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOFLAGS": ""},
            "kernel": "7.3.4-test", "cpu_model": "Fixture CPU", "os": "Fixture OS",
        },
        "arms": [dict({"name": a, "argv": ["/nonexistent/diag.test"]},
                      **({"passes": PASSES} if passtiming else {})) for a in arms],
        "order": "arm order rotates by one per repetition",
        "created_utc": "2026-01-01T00:00:00+00:00", "finished_utc": "2026-01-01T00:01:00+00:00",
    }
    save(out, manifest, records)
    return out


def save(out, manifest, records):
    write(os.path.join(out, "manifest.json"), json.dumps(manifest, indent=2, sort_keys=True))
    write(os.path.join(out, "runs.jsonl"), "".join(json.dumps(r, sort_keys=True) + "\n" for r in records))


def load(out):
    with open(os.path.join(out, "manifest.json")) as f:
        manifest = json.load(f)
    with open(os.path.join(out, "runs.jsonl")) as f:
        records = [json.loads(line) for line in f]
    return manifest, records


def find(records, arm, rep):
    return next(r for r in records if r["arm"] == arm and r["rep"] == rep)


def set_stderr(out, rec, text):
    write(os.path.join(out, rec["stderr"]), text)
    rec["stderr_sha256"] = sha(os.path.join(out, rec["stderr"]))


def set_raw(out, rec, text):
    """Replace a run's raw output and keep its recorded hash consistent."""
    write(os.path.join(out, rec["raw"]), text)
    rec["raw_sha256"] = sha(os.path.join(out, rec["raw"]))


class ParseGoOutput(unittest.TestCase):
    def test_real_layout(self):
        parsed = be.parse_go_output(GO_OUT.format(arm="BenchmarkRealWatchPasses/stable/incremental", iters=720, ns=2.5, alloc=7))
        self.assertEqual(parsed["name"], "BenchmarkRealWatchPasses/stable/incremental-16")
        self.assertEqual(parsed["base"], "BenchmarkRealWatchPasses/stable/incremental")
        self.assertEqual(parsed["procs"], 16)
        self.assertEqual(parsed["iters"], 720)
        self.assertEqual(parsed["metrics"], {"ns/op": 2.5, "alloc-bytes/hour": 7.0, "allocs/op": 1.0})
        self.assertEqual(parsed["header"], {"goos": "linux", "goarch": "amd64", "cpu": "Fixture CPU"})

    def test_no_suffix_when_gomaxprocs_is_one(self):
        text = "BenchmarkX/stable/fresh\t5\t9.0 ns/op\nPASS\n"
        parsed = be.parse_go_output(text)
        self.assertIsNone(parsed["procs"])
        self.assertEqual(parsed["base"], "BenchmarkX/stable/fresh")

    def test_rejects_malformed_output(self):
        ok = "BenchmarkX-4\t5\t9.0 ns/op\n"
        cases = {
            "no result line": "PASS\nok  \tfixture\t0.01s\n",
            "two result lines": ok + ok,
            "odd field count": "BenchmarkX-4\t5\t9.0 ns/op\t7.0\n",
            "non-numeric value": "BenchmarkX-4\t5\tfast ns/op\n",
            "negative value": "BenchmarkX-4\t5\t-1.0 ns/op\n",
            "nan value": "BenchmarkX-4\t5\tnan ns/op\n",
            "infinite value": "BenchmarkX-4\t5\tinf ns/op\n",
            "impossible unit": "BenchmarkX-4\t5\t9.0 ns/op/op/\n",
            "duplicate unit": "BenchmarkX-4\t5\t9.0 ns/op\t8.0 ns/op\n",
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaises(be.EvidenceError):
                be.parse_go_output(text)


class Statistics(unittest.TestCase):
    def test_hand_values(self):
        # For 1..10 the inclusive p95 is 9 + 0.55 = 9.55, and the sample CV is
        # sqrt(110/12) / 5.5 = 55.05%.
        s = be.describe(list(range(1, 11)))
        self.assertEqual(s["n"], 10)
        self.assertEqual(s["p50"], 5.5)
        self.assertAlmostEqual(s["p95"], 9.55)
        self.assertEqual((s["min"], s["max"]), (1, 10))
        self.assertAlmostEqual(s["cv"], 55.0482, places=3)

    def test_two_values_and_zero_mean(self):
        s = be.describe([4.0, 6.0])
        self.assertEqual(s["p50"], 5.0)
        self.assertIsNotNone(s["cv"])
        self.assertIsNone(be.describe([0.0, 0.0])["cv"])


class StraceSummary(unittest.TestCase):
    def test_real_layout(self):
        counts, total = be.strace_summary_rows(STRACE_OUT)
        self.assertEqual(counts, {"futex": 60, "read": 100})
        self.assertEqual(total, 160)

    def test_blank_errors_column(self):
        text = (
            "% time seconds usecs/call calls errors syscall\n"
            " 50.00 0.1 1 3 getpid\n"
            " 50.00 0.1 1 4 read\n"
            "100.00 0.2 2 7 total\n"
        )
        self.assertEqual(be.strace_summary_rows(text), ({"getpid": 3, "read": 4}, 7))

    def test_rejects_missing_or_inconsistent_total(self):
        with self.assertRaises(be.EvidenceError):
            be.strace_summary_rows(" 100.00 0.1 1 3 getpid\n")
        with self.assertRaises(be.EvidenceError):
            be.strace_summary_rows(" 100.00 0.1 1 3 getpid\n100.00 0.1 1 9 total\n")


class PlanValidation(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.binary = os.path.join(self.dir.name, "diag.test")
        write(self.binary, "#!/bin/sh\n")
        os.chmod(self.binary, 0o755)

    def plan(self, **changes):
        plan = {"workload": "fixture", "arms": [
            {"name": "BenchmarkRealWatchPasses/stable/incremental", "argv": [self.binary, "-test.run", "^$"]},
            {"name": "BenchmarkRealWatchPasses/events/fresh", "argv": [self.binary, "-test.run", "^$"]},
        ]}
        plan.update(changes)
        path = os.path.join(self.dir.name, "plan.json")
        write(path, json.dumps(plan))
        return path

    def test_accepts_one_binary(self):
        plan, binary = be.load_plan(self.plan())
        self.assertEqual(binary, os.path.realpath(self.binary))
        self.assertEqual([a["name"] for a in plan["arms"]], ARMS)

    def test_accepts_top_level_and_key_value_full_names(self):
        plan, _ = be.load_plan(self.plan(arms=[
            {"name": "BenchmarkRenderChecks", "argv": [self.binary]},
            {"name": "BenchmarkProfilePassComponents/components=1/shared=false", "argv": [self.binary]},
        ]))
        self.assertEqual([a["name"] for a in plan["arms"]],
                         ["BenchmarkRenderChecks", "BenchmarkProfilePassComponents/components=1/shared=false"])

    def test_declared_binary_is_the_single_executable_argument_of_a_wrapper(self):
        wrapper = [sys.executable, "-I", "-c", "pass"]
        plan, binary = be.load_plan(self.plan(arms=[
            {"name": "BenchmarkW/a", "argv": wrapper + [self.binary, "-test.run", "^$"], "binary": self.binary},
        ]))
        self.assertEqual(binary, os.path.realpath(self.binary))
        self.assertEqual(plan["arms"][0]["binary"], binary)
        self.assertEqual(plan["arms"][0]["argv"][0], sys.executable)  # the wrapper is kept as invoked

    def test_rejects_declared_binary_that_is_not_the_invoked_executable(self):
        cases = {
            "absent from argv": [sys.executable, "-I", "-c", "pass"],
            "present twice": [self.binary, self.binary],
        }
        for label, argv in cases.items():
            with self.subTest(label), self.assertRaisesRegex(be.EvidenceError, "exactly once"):
                be.load_plan(self.plan(arms=[{"name": "BenchmarkW/a", "argv": argv, "binary": self.binary}]))
        plain = os.path.join(self.dir.name, "plain.txt")
        write(plain, "not executable")
        with self.assertRaisesRegex(be.EvidenceError, "not an executable"):
            be.load_plan(self.plan(arms=[{"name": "BenchmarkW/a", "argv": [plain], "binary": plain}]))

    def test_rejects_bare_and_suffix_arm_names(self):
        for name in ("size=1", "components=1/size=target-tcp", "stable/incremental", "renderchecks"):
            with self.subTest(name), self.assertRaises(be.EvidenceError):
                be.load_plan(self.plan(arms=[{"name": name, "argv": [self.binary]}]))

    def test_rejects_bad_plans(self):
        go_path = os.path.join(self.dir.name, "go")
        write(go_path, "#!/bin/sh\n")
        os.chmod(go_path, 0o755)
        bad = {
            "go as argv0": self.plan(arms=[{"name": "a", "argv": ["go", "test"]}]),
            "go binary by path": self.plan(arms=[{"name": "a", "argv": [go_path]}]),
            "non-executable argv0": self.plan(arms=[{"name": "a", "argv": [self.dir.name]}]),
            "duplicate name": self.plan(arms=[
                {"name": "a", "argv": [self.binary]}, {"name": "a", "argv": [self.binary]}]),
            "dotdot name": self.plan(arms=[{"name": "../x", "argv": [self.binary]}]),
            "empty workload": self.plan(workload="  "),
            "no arms": self.plan(arms=[]),
            "two binaries": self.plan(arms=[
                {"name": "a", "argv": [self.binary]}, {"name": "b", "argv": [sys.executable]}]),
        }
        for label, path in bad.items():
            with self.subTest(label), self.assertRaises(be.EvidenceError):
                be.load_plan(path)

    def test_out_location_refuses_system_temp(self):
        for path in ("/tmp/bench", "/var/tmp/bench", "/dev/shm/x"):
            with self.subTest(path), self.assertRaises(be.EvidenceError):
                be.check_out_location(path)
        be.check_out_location(os.path.join(self.dir.name, "ok"))


class ReportFixtures(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)

    def test_happy_path_renders_tables(self):
        out = make_dir(self.root.name)
        text = be.report(out)
        # ns/op over reps 1..3 is 101, 102, 103: p50 102, inclusive p95 102.9, CV 1.0%.
        self.assertIn("| BenchmarkRealWatchPasses/stable/incremental | 720 | ns/op | 3 | 102 | 102.9 | 101 | 103 | 1.0 |", text)
        self.assertIn("Completeness: 6 of 6 expected runs", text)
        self.assertIn(f"`{os.path.basename(out)}`", text)
        self.assertNotIn(self.root.name, text)
        self.assertIn("peak RSS, MiB", text)
        self.assertNotIn("## Syscalls", text)

    def test_syscalls_section_only_with_instrumented_dir(self):
        lat = make_dir(self.root.name)
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        text = be.report(lat, sy)
        self.assertIn("## Syscalls", text)
        self.assertIn("| BenchmarkRealWatchPasses/stable/incremental | all syscalls | 3 | 160 |", text)
        self.assertIn("Syscalls per pass: not measured", text)
        self.assertIn("BenchmarkRealWatchPasses/stable/incremental allocs/op", text)

    def test_strace_must_not_change_constant_counts(self):
        lat = make_dir(self.root.name)
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        manifest, records = load(sy)
        rec = find(records, "BenchmarkRealWatchPasses/stable/incremental", 1)
        set_raw(sy, rec, GO_OUT.format(arm="BenchmarkRealWatchPasses/stable/incremental", iters=720, ns=1, alloc=1)
                .replace("1 allocs/op", "2 allocs/op"))
        save(sy, manifest, records)
        with self.assertRaisesRegex(be.EvidenceError, "strace changed BenchmarkRealWatchPasses/stable/incremental allocs/op"):
            be.report(lat, sy)

    def test_latency_dir_refuses_instrumented_and_reverse(self):
        lat = make_dir(self.root.name)
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        with self.assertRaises(be.EvidenceError):
            be.report(sy)
        with self.assertRaises(be.EvidenceError):
            be.report(lat, lat)

    def test_mixed_pair_refused(self):
        lat = make_dir(self.root.name)
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        manifest, records = load(sy)
        manifest["env"]["git_sha"] = "d" * 40
        save(sy, manifest, records)
        with self.assertRaisesRegex(be.EvidenceError, "git_sha"):
            be.report(lat, sy)

    def test_workload_label_mismatch_refused(self):
        lat = make_dir(self.root.name)
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        manifest, records = load(sy)
        manifest["workload"] = "other"
        save(sy, manifest, records)
        with self.assertRaisesRegex(be.EvidenceError, "workload"):
            be.report(lat, sy)

    def assertRefused(self, out, pattern=None, instrumented=False):
        with self.assertRaises(be.EvidenceError) as ctx:
            be.load_dir(out, instrumented=instrumented)
        if pattern:
            self.assertRegex(str(ctx.exception), pattern)

    def test_fail_closed_on_bad_manifest(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        manifest["complete"] = False
        save(out, manifest, records)
        self.assertRefused(out, "did not finish")

        manifest["complete"] = True
        manifest["env"]["git_dirty"] = True
        save(out, manifest, records)
        self.assertRefused(out, "dirty")

    def test_fail_closed_on_reps_and_mixed_vcs(self):
        out = make_dir(self.root.name, reps=1)
        self.assertRefused(out, "reps must be")

        out = make_dir(self.root.name, name="vcs")
        manifest, records = load(out)
        manifest["build"]["vcs.revision"] = "d" * 40
        save(out, manifest, records)
        self.assertRefused(out, "built from")

    def test_fail_closed_on_missing_duplicate_and_unknown_runs(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        save(out, manifest, records[:-1])
        self.assertRefused(out, "missing")

        out = make_dir(self.root.name, name="dup")
        manifest, records = load(out)
        save(out, manifest, records + [dict(records[0])])
        self.assertRefused(out, "duplicate")

        out = make_dir(self.root.name, name="unk")
        manifest, records = load(out)
        records[0]["arm"] = "BenchmarkRealWatchPasses/events/other"
        save(out, manifest, records)
        self.assertRefused(out, "unexpected")

    def test_fail_closed_on_failed_run(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        records[0]["exit"] = 2
        save(out, manifest, records)
        self.assertRefused(out, "exited 2")

    def test_fail_closed_on_altered_raw_output(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        write(os.path.join(out, records[0]["raw"]), GO_OUT.format(arm="BenchmarkRealWatchPasses/stable/incremental", iters=720, ns=1, alloc=1))
        self.assertRefused(out, "raw output changed")

    def test_arm_must_match_the_whole_sub_benchmark_path(self):
        # Arm "incremental" must not accept a result from BenchmarkRealWatchPasses/stable/incremental: a bare suffix match did.
        out = make_dir(self.root.name, arms=["incremental", "fresh"])
        manifest, records = load(out)
        set_raw(out, find(records, "incremental", 1), GO_OUT.format(arm="BenchmarkRealWatchPasses/stable/incremental", iters=720, ns=1, alloc=1))
        save(out, manifest, records)
        self.assertRefused(out, "does not match this arm")

    def test_clean_20x_paired_with_instrumented_5x_fails_closed(self):
        # Same units, different b.N: the instrumented run measured a different workload.
        lat = make_dir(self.root.name)
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        manifest, records = load(lat)
        for rec in records:
            set_raw(lat, rec, GO_OUT.format(arm=rec["arm"], iters=20, ns=1, alloc=1))
        save(lat, manifest, records)
        manifest, records = load(sy)
        for rec in records:
            set_raw(sy, rec, GO_OUT.format(arm=rec["arm"], iters=5, ns=1, alloc=1))
        save(sy, manifest, records)
        with self.assertRaisesRegex(be.EvidenceError, "iterations"):
            be.report(lat, sy)

    def test_pair_with_different_metric_units_is_refused_cleanly(self):
        # The clean run has allocs/op; the instrumented run lacks it. That must be a refusal, not a KeyError.
        lat = make_dir(self.root.name)
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        manifest, records = load(sy)
        for rec in records:
            if rec["arm"] == "BenchmarkRealWatchPasses/stable/incremental":
                text = GO_OUT.format(arm="BenchmarkRealWatchPasses/stable/incremental", iters=720, ns=1, alloc=1).replace("\t\t1 allocs/op", "")
                set_raw(sy, rec, text)
        save(sy, manifest, records)
        with self.assertRaisesRegex(be.EvidenceError, "metric_units"):
            be.report(lat, sy)

    def test_result_names_must_equal_the_arm_exactly(self):
        out = make_dir(self.root.name, arms=["BenchmarkRenderChecks", "BenchmarkProfilePassComponents/components=1/size=target-tcp"])
        manifest, records = load(out)
        for rec in records:
            if rec["arm"] == "BenchmarkRenderChecks":  # GOMAXPROCS=1: no -N suffix on the name
                set_raw(out, rec, GO_OUT.format(arm="BenchmarkRenderChecks", iters=720, ns=1, alloc=1).replace("-16", ""))
        save(out, manifest, records)
        self.assertEqual(be.load_dir(out, instrumented=False)["arms"],
                         ["BenchmarkRenderChecks", "BenchmarkProfilePassComponents/components=1/size=target-tcp"])

        # Two functions share the sub-name size=1: each arm accepts only its own function's result.
        out = make_dir(self.root.name, name="shared", arms=["BenchmarkA/size=1", "BenchmarkB/size=1"])
        manifest, records = load(out)
        set_raw(out, find(records, "BenchmarkA/size=1", 1), GO_OUT.format(arm="BenchmarkB/size=1", iters=720, ns=1, alloc=1))
        save(out, manifest, records)
        self.assertRefused(out, "does not match this arm")

        # A bare sub-path is not a name: arm BenchmarkA/size=1 must not accept a result printed as size=1.
        out = make_dir(self.root.name, name="bare", arms=["BenchmarkA/size=1"])
        manifest, records = load(out)
        set_raw(out, find(records, "BenchmarkA/size=1", 1), GO_OUT.format(arm="size=1", iters=720, ns=1, alloc=1))
        save(out, manifest, records)
        # Go always prints the full name, so the bare text is no result line at all: refused either way.
        self.assertRefused(out, "does not match this arm|expected one benchmark result line")

    def test_fail_closed_on_wrong_benchmark_name_and_empty_output(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        set_raw(out, records[0], GO_OUT.format(arm="BenchmarkRealWatchPasses/events/fresh", iters=720, ns=1, alloc=1))
        save(out, manifest, records)
        self.assertRefused(out, "does not match this arm")

        out = make_dir(self.root.name, name="empty")
        manifest, records = load(out)
        set_raw(out, records[0], "testing: warning: no tests to run\nPASS\n")
        save(out, manifest, records)
        self.assertRefused(out, "expected one benchmark result line")

    def test_fail_closed_on_iteration_unit_or_binary_drift(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        rec = find(records, "BenchmarkRealWatchPasses/stable/incremental", 2)
        set_raw(out, rec, GO_OUT.format(arm="BenchmarkRealWatchPasses/stable/incremental", iters=721, ns=1, alloc=1))
        save(out, manifest, records)
        self.assertRefused(out, "iteration count differs")

        out = make_dir(self.root.name, name="units")
        manifest, records = load(out)
        rec = find(records, "BenchmarkRealWatchPasses/stable/incremental", 2)
        set_raw(out, rec, "goos: linux\ngoarch: amd64\ncpu: Fixture CPU\n"
                "BenchmarkRealWatchPasses/stable/incremental-16\t\t720\t\t1 ns/op\t\t3 extra/hour\n")
        save(out, manifest, records)
        self.assertRefused(out, "metric units differ")

        out = make_dir(self.root.name, name="bin")
        manifest, records = load(out)
        records[1]["binary_sha256"] = "e" * 64
        save(out, manifest, records)
        self.assertRefused(out, "binary differs")

    def test_fail_closed_on_mixed_cpu_header(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        other = GO_OUT.format(arm="BenchmarkRealWatchPasses/events/fresh", iters=720, ns=1, alloc=1).replace("Fixture CPU", "Other CPU")
        set_raw(out, records[1], other)
        save(out, manifest, records)
        self.assertRefused(out, "cpu differs")

    def test_stderr_stays_out_of_the_parsed_output(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        set_stderr(out, records[0], "log: a stray line\nBenchmarkRealWatchPasses/x 1 2 ns/op\n")
        save(out, manifest, records)
        be.load_dir(out, instrumented=False)

    def test_fail_closed_on_strace_error_and_bad_trace(self):
        out = make_dir(self.root.name, instrumented=True, name="se")
        manifest, records = load(out)
        set_stderr(out, records[0], "strace: attach: ptrace(PTRACE_SEIZE): Operation not permitted\n")
        save(out, manifest, records)
        self.assertRefused(out, "strace reported an error", instrumented=True)

        out = make_dir(self.root.name, instrumented=True, name="tr")
        manifest, records = load(out)
        write(os.path.join(out, records[0]["trace"]), "")
        records[0]["trace_sha256"] = sha(os.path.join(out, records[0]["trace"]))
        save(out, manifest, records)
        self.assertRefused(out, "no total row", instrumented=True)


class CollectEndToEnd(unittest.TestCase):
    """Run collect for real against a fake Python child, in a throwaway git repo."""

    CHILD = (
        "import sys\n"
        "name = sys.argv[1]\n"
        "print('goos: linux\\ngoarch: amd64\\npkg: fake\\ncpu: Fake CPU')\n"
        "print(f'{name}-4\\t\\t5\\t\\t{len(name) * 1.5} ns/op\\t\\t7.0 alloc-bytes/hour')\n"
        "print('PASS')\n"
    )

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.repo = os.path.join(self.root.name, "repo")
        os.makedirs(self.repo)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        self.env = env
        self.git("init", "-q")
        self.git("commit", "-q", "--allow-empty", "-m", "init")
        self.child = os.path.join(self.root.name, "child.py")
        write(self.child, self.CHILD)
        self.child_pt = os.path.join(self.root.name, "child_pt.py")
        write(self.child_pt, self.CHILD_PT)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(be.PASS_TIMES_ENV, None)

    def plan_passtiming(self, child=None):
        argv = [sys.executable, "-I", child or self.child_pt]
        path = os.path.join(self.root.name, "plan_pt.json")
        write(path, json.dumps({"workload": "fake", "arms": [
            {"name": "BenchmarkRealWatchPasses/stable/incremental", "argv": argv + ["BenchmarkRealWatchPasses/stable/incremental"], "passes": 6},
            {"name": "BenchmarkRealWatchPasses/events/fresh", "argv": argv + ["BenchmarkRealWatchPasses/events/fresh"], "passes": 6},
        ]}))
        return path

    CHILD_PT = (
        "import os, sys\n"
        "name = sys.argv[1]\n"
        "print('goos: linux\\ngoarch: amd64\\npkg: fake\\ncpu: Fake CPU')\n"
        "print(f'{name}-4\\t\\t5\\t\\t7.0 ns/op')\n"
        "print('PASS')\n"
        "if os.environ.get('NETDOC_WATCH_PASS_TIMES') == '1':\n"
        "    sched, arm = name.partition('/')[2].split('/')\n"
        "    print(f'NETDOC_WATCH_PASS_NS sched={sched} arm={arm} b_n=5 passes=6 "
        "ns=1000,2000,3000,4000,5000,6000', file=sys.stderr)\n"
    )

    # Go writes the benchmark name to stdout before the body runs. The child reproduces that,
    # writes the timing line mid-result (to stderr, or to stdout to test the refusal), then finishes.
    CHILD_SPLIT = r"""
import os, sys
name, stream = sys.argv[1], sys.argv[2]
out = sys.stdout
out.write('goos: linux\ngoarch: amd64\npkg: fake\ncpu: Fake CPU\n')
out.write(f'{name}-4\t\t')
out.flush()
if os.environ.get('NETDOC_WATCH_PASS_TIMES') == '1':
    sched, arm = name.partition('/')[2].split('/')
    line = f'NETDOC_WATCH_PASS_NS sched={sched} arm={arm} b_n=5 passes=6 ns=1000,2000,3000,4000,5000,6000'
    print(line, file=sys.stderr if stream == 'stderr' else sys.stdout, flush=True)
out.write('\t5\t\t7.0 ns/op\n')
out.write('PASS\n')
"""

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo, *args], check=True, capture_output=True,
                              text=True, env=self.env).stdout

    def plan(self):
        argv = [sys.executable, "-I", self.child]
        path = os.path.join(self.root.name, "plan.json")
        write(path, json.dumps({"workload": "fake", "arms": [
            {"name": "BenchmarkRealWatchPasses/stable/incremental", "argv": argv + ["BenchmarkRealWatchPasses/stable/incremental"]},
            {"name": "BenchmarkRealWatchPasses/events/fresh", "argv": argv + ["BenchmarkRealWatchPasses/events/fresh"]},
        ]}))
        return path

    def test_collect_then_report_round_trip(self):
        out = os.path.join(self.root.name, "evidence")
        collect_pinned(self.plan(), out, reps=2, repo=self.repo)
        manifest, records = load(out)
        self.assertTrue(manifest["complete"])
        self.assertEqual(manifest["env"]["git_sha"], self.git("rev-parse", "HEAD").strip())
        self.assertFalse(manifest["env"]["git_dirty"])
        self.assertEqual(len(records), 4)
        # Rotation: rep 1 starts with the first arm, rep 2 with the second.
        order = {(r["rep"], r["pos"]): r["arm"] for r in records}
        self.assertEqual(order[(1, 1)], "BenchmarkRealWatchPasses/stable/incremental")
        self.assertEqual(order[(2, 1)], "BenchmarkRealWatchPasses/events/fresh")
        for r in records:
            self.assertEqual(r["exit"], 0)
            self.assertGreater(r["maxrss_kib"], 0)
            self.assertEqual(sha(os.path.join(out, r["raw"])), r["raw_sha256"])
        text = be.report(out)
        self.assertIn("Completeness: 4 of 4 expected runs", text)

    def test_refuses_dirty_tree_and_existing_out(self):
        write(os.path.join(self.repo, "untracked.txt"), "x")
        out = os.path.join(self.root.name, "dirty")
        with self.assertRaisesRegex(be.EvidenceError, "dirty"):
            collect_pinned(self.plan(), out, reps=2, repo=self.repo)
        os.remove(os.path.join(self.repo, "untracked.txt"))
        os.makedirs(out)
        with self.assertRaisesRegex(be.EvidenceError, "already exists"):
            collect_pinned(self.plan(), out, reps=2, repo=self.repo)

    def test_rejects_zero_and_huge_reps(self):
        for reps in (0, 1, be.MAX_REPS + 1):
            with self.subTest(reps=reps), self.assertRaises(be.EvidenceError):
                collect_pinned(self.plan(), os.path.join(self.root.name, f"r{reps}"), reps=reps, repo=self.repo)

    def plan_split(self, stream):
        child = os.path.join(self.root.name, f"child_split_{stream}.py")
        write(child, self.CHILD_SPLIT)
        argv = [sys.executable, "-I", child]
        path = os.path.join(self.root.name, f"plan_split_{stream}.json")
        write(path, json.dumps({"workload": "fake", "arms": [
            {"name": "BenchmarkRealWatchPasses/stable/incremental", "argv": argv + ["BenchmarkRealWatchPasses/stable/incremental", stream], "passes": 6},
            {"name": "BenchmarkRealWatchPasses/events/fresh", "argv": argv + ["BenchmarkRealWatchPasses/events/fresh", stream], "passes": 6},
        ]}))
        return path

    def test_result_and_timing_streams_stay_separate(self):
        out = os.path.join(self.root.name, "split")
        collect_pinned(self.plan_split("stderr"), out, reps=2, repo=self.repo, passtiming=True)
        _, records = load(out)
        for rec in records:
            raw_path, err_path = os.path.join(out, rec["raw"]), os.path.join(out, rec["stderr"])
            with open(raw_path) as f:
                self.assertNotIn("NETDOC_WATCH_PASS_NS", f.read())
            with open(err_path) as f:
                self.assertIn("NETDOC_WATCH_PASS_NS", f.read())
            self.assertEqual(sha(raw_path), rec["raw_sha256"])
            self.assertEqual(sha(err_path), rec["stderr_sha256"])
        rows = be.load_dir(out, instrumented=True, passtiming=True)["rows"]
        self.assertEqual(len(rows["BenchmarkRealWatchPasses/stable/incremental"]), 2)
        self.assertEqual(len(rows["BenchmarkRealWatchPasses/stable/incremental"][0]["pass_ns"]), 6)

    def test_timing_written_to_stdout_is_refused(self):
        out = os.path.join(self.root.name, "wrong")
        collect_pinned(self.plan_split("stdout"), out, reps=2, repo=self.repo, passtiming=True)
        with self.assertRaises(be.EvidenceError):
            be.load_dir(out, instrumented=True, passtiming=True)

    def test_arm_names_that_differ_only_in_slash_or_underscores_do_not_collide(self):
        # "x/y" and "x__y" are both valid arm names. Their raw file stems must stay distinct.
        argv = [sys.executable, "-I", self.child]
        plan = os.path.join(self.root.name, "plan_collide.json")
        write(plan, json.dumps({"workload": "fake", "arms": [
            {"name": "BenchmarkCollide/x/y", "argv": argv + ["BenchmarkCollide/x/y"]},
            {"name": "BenchmarkCollide/x__y", "argv": argv + ["BenchmarkCollide/x__y"]},
        ]}))
        out = os.path.join(self.root.name, "collide")
        collect_pinned(plan, out, reps=2, repo=self.repo)
        rows = be.load_dir(out, instrumented=False)["rows"]
        self.assertEqual(len(rows["BenchmarkCollide/x/y"]), 2)
        self.assertEqual(len(rows["BenchmarkCollide/x__y"]), 2)
        self.assertNotEqual(rows["BenchmarkCollide/x/y"][0]["raw"], rows["BenchmarkCollide/x__y"][0]["raw"])

    def test_wrapped_arm_hashes_and_binds_the_declared_binary(self):
        # Real exec through a wrapper: the wrapper replaces itself with the declared binary.
        launcher = os.path.join(self.root.name, "measured")
        write(launcher, f"#!{sys.executable} -I\n" + self.CHILD)
        os.chmod(launcher, 0o755)
        wrap = "import os, sys; os.execv(sys.argv[1], sys.argv[1:])"
        plan = os.path.join(self.root.name, "plan_wrapped.json")
        write(plan, json.dumps({"workload": "fake", "arms": [
            {"name": "BenchmarkFake/stable/incremental", "binary": launcher,
             "argv": [sys.executable, "-I", "-c", wrap, launcher, "BenchmarkFake/stable/incremental"]},
            {"name": "BenchmarkFake/events/fresh", "binary": launcher,
             "argv": [sys.executable, "-I", "-c", wrap, launcher, "BenchmarkFake/events/fresh"]},
        ]}))
        out = os.path.join(self.root.name, "wrapped")
        collect_pinned(plan, out, reps=2, repo=self.repo)
        manifest, records = load(out)
        self.assertEqual(manifest["binary"], os.path.realpath(launcher))
        self.assertEqual(manifest["binary_sha256"], sha(launcher))
        self.assertTrue(all(r["binary_sha256"] == sha(launcher) for r in records))
        self.assertEqual(manifest["arms"][0]["argv"][0], sys.executable)
        rows = be.load_dir(out, instrumented=False)["rows"]
        self.assertEqual(len(rows["BenchmarkFake/stable/incremental"]), 2)

    def test_cli_rejects_tmp_before_collecting(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = be.main(["collect", self.plan(), "--out", "/tmp/bench-evidence-not-created", "--reps", "2"])
        self.assertEqual(code, 1)
        self.assertIn("under /tmp", err.getvalue())
        self.assertFalse(os.path.exists("/tmp/bench-evidence-not-created"))

    def test_round_trip_reports_both_kinds(self):
        lat_out = os.path.join(self.root.name, "lat")
        pt_out = os.path.join(self.root.name, "pt")
        collect_pinned(self.plan_passtiming(), lat_out, reps=2, repo=self.repo)
        collect_pinned(self.plan_passtiming(), pt_out, reps=2, repo=self.repo, passtiming=True)
        manifest, _ = load(pt_out)
        self.assertTrue(manifest["passtiming"])
        self.assertTrue(manifest["instrumented"])
        self.assertIn("within-run p50, ms/pass", be.report(lat_out, pass_dir=pt_out))

    def test_ordinary_collect_refuses_when_env_is_set(self):
        os.environ[be.PASS_TIMES_ENV] = "1"
        with self.assertRaisesRegex(be.EvidenceError, "is set"):
            collect_pinned(self.plan_passtiming(), os.path.join(self.root.name, "x"), reps=2, repo=self.repo)

    def test_profile_dir_env_refuses_every_collector_mode(self):
        for value in ("profiles", ""):  # set but empty still counts as set
            with self.subTest(value=value), mock.patch.dict(os.environ, {be.PROFILE_DIR_ENV: value}):
                for label, kwargs in (("clean", {}), ("passtiming", {"passtiming": True}), ("strace", {"strace": True})):
                    out = os.path.join(self.root.name, f"profiled-{label}-{value or 'empty'}")
                    plan = self.plan_passtiming() if label == "passtiming" else self.plan()
                    with self.assertRaisesRegex(be.EvidenceError, "NETDOC_HOUR_PROFILE_DIR is set"):
                        collect_pinned(plan, out, reps=2, repo=self.repo, **kwargs)
                    self.assertFalse(os.path.exists(out))

    def test_passtiming_refuses_strace_and_missing_passes(self):
        with self.assertRaisesRegex(be.EvidenceError, "separate runs"):
            collect_pinned(self.plan_passtiming(), os.path.join(self.root.name, "a"), reps=2,
                       repo=self.repo, strace=True, passtiming=True)
        with self.assertRaisesRegex(be.EvidenceError, "passtiming needs"):
            collect_pinned(self.plan(), os.path.join(self.root.name, "b"), reps=2, repo=self.repo, passtiming=True)

    def test_passtiming_without_a_line_is_refused_on_load(self):
        out = os.path.join(self.root.name, "silent")
        collect_pinned(self.plan_passtiming(child=self.child), out, reps=2, repo=self.repo, passtiming=True)
        with self.assertRaisesRegex(be.EvidenceError, "found 0"):
            be.load_dir(out, instrumented=True, passtiming=True)


class PassTimingProtocol(unittest.TestCase):
    """The per-process passtiming line: calibration, count, identity and field rules."""

    def line_text(self, **fields):
        base = {"sched": "stable", "arm": "incremental", "b_n": "5", "passes": "3", "ns": "1000,2000,3000"}
        base.update(fields)
        return "NETDOC_WATCH_PASS_NS " + " ".join(f"{k}={v}" for k, v in base.items()) + "\n"

    def parse(self, text, iters=5, expected=3):
        return be.parse_passtiming(text, iters, "BenchmarkRealWatchPasses/stable/incremental", expected, "fixture")

    def test_pass_stats_hand_values(self):
        # 1..10 ms: median 5.5, inclusive p95 9 + 0.55.
        p50, p95 = be.pass_stats([v * 1_000_000 for v in range(1, 11)])
        self.assertAlmostEqual(p50, 5.5)
        self.assertAlmostEqual(p95, 9.55)

    def test_accepts_one_line(self):
        self.assertEqual(self.parse(self.line_text()), [1000, 2000, 3000])

    def test_count_comes_from_the_plan_not_b_n_plus_one(self):
        text = self.line_text(b_n="720", passes="720", ns=",".join(["1000"] * 720))
        self.assertEqual(len(self.parse(text, iters=720, expected=720)), 720)

    def test_calibration_line_is_excluded_from_the_sample(self):
        calibration = self.line_text(b_n="1", passes="2", ns="9000,9000")
        self.assertEqual(self.parse(calibration + self.line_text()), [1000, 2000, 3000])
        self.assertEqual(self.parse(self.line_text() + calibration), [1000, 2000, 3000])

    def test_two_measured_lines_are_refused(self):
        with self.assertRaisesRegex(be.EvidenceError, "found 2"):
            self.parse(self.line_text() + self.line_text(ns="4000,5000,6000"))

    def test_no_measured_line_is_refused(self):
        with self.assertRaisesRegex(be.EvidenceError, "found 0"):
            self.parse("PASS\n")
        with self.assertRaisesRegex(be.EvidenceError, "found 0"):
            self.parse(self.line_text(b_n="1", passes="2", ns="9000,9000"))

    def test_malformed_calibration_line_is_still_refused(self):
        with self.assertRaises(be.EvidenceError):
            self.parse(self.line_text(b_n="1", passes="2", ns="9000,nan") + self.line_text())

    def test_rejects_malformed_fields(self):
        cases = {
            "float ns": self.line_text(ns="1000,2.5,3000"),
            "negative ns": self.line_text(ns="1000,-2,3000"),
            "nan ns": self.line_text(ns="1000,nan,3000"),
            "zero ns": self.line_text(ns="1000,0,3000"),
            "empty entry": self.line_text(ns="1000,,3000"),
            "count differs from ns list": self.line_text(ns="1000,2000"),
            "passes differs from plan": self.line_text(passes="4", ns="1000,2000,3000,4000"),
            "b_n differs from result": self.line_text(b_n="6"),
            "arm differs": self.line_text(sched="events"),
            "missing field": "NETDOC_WATCH_PASS_NS sched=stable arm=incremental b_n=5 passes=3\n",
            "unknown field": self.line_text().replace(" ns=", " extra=1 ns="),
            "repeated field": self.line_text().replace(" ns=", " b_n=5 ns="),
            "float count": self.line_text(passes="3.0"),
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaises(be.EvidenceError):
                self.parse(text)


class PassTimingDirectories(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)

    def test_reports_within_and_between_run_statistics(self):
        lat = make_dir(self.root.name)
        pt = make_dir(self.root.name, instrumented=True, passtiming=True, name="pass")
        text = be.report(lat, pass_dir=pt)
        self.assertIn("## Per-pass timing", text)
        # ns = 1e6 + 1000*i over 721 passes: median 1.36 ms, inclusive p95 1.684 ms, no spread across reps.
        self.assertIn("| BenchmarkRealWatchPasses/stable/incremental | within-run p50, ms/pass | 3 | 1.36 | 1.36 | 1.36 | 0 | 0.0 |", text)
        self.assertIn("| BenchmarkRealWatchPasses/stable/incremental | within-run p95, ms/pass | 3 | 1.684 |", text)
        self.assertIn("Passes per run: BenchmarkRealWatchPasses/stable/incremental 721, BenchmarkRealWatchPasses/events/fresh 721.", text)
        self.assertIn("Constant counts matched with latency runs", text)

    def test_between_run_spread_is_flagged_not_failed(self):
        lat = make_dir(self.root.name)
        pt = make_dir(self.root.name, instrumented=True, passtiming=True, name="pass")
        manifest, records = load(pt)
        slow = [3 * (1_000_000 + 1000 * i) for i in range(PASSES)]
        set_stderr(pt, find(records, "BenchmarkRealWatchPasses/stable/incremental", 2), pass_line("BenchmarkRealWatchPasses/stable/incremental", 720, PASSES, ns=slow))
        save(pt, manifest, records)
        text = be.report(lat, pass_dir=pt)
        self.assertIn("| BenchmarkRealWatchPasses/stable/incremental | within-run p50, ms/pass | 3 | 1.36 | 1.36 | 4.08 | 2.72 | ", text)
        self.assertIn("(investigate)", text)

    def test_kinds_stay_separate(self):
        pt = make_dir(self.root.name, instrumented=True, passtiming=True, name="pass")
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        with self.assertRaisesRegex(be.EvidenceError, "expected a latency"):
            be.load_dir(pt, instrumented=False)
        with self.assertRaisesRegex(be.EvidenceError, "expected a strace"):
            be.load_dir(pt, instrumented=True)
        with self.assertRaisesRegex(be.EvidenceError, "expected a passtiming"):
            be.load_dir(sy, instrumented=True, passtiming=True)

    def test_arm_identity_is_checked_per_run(self):
        pt = make_dir(self.root.name, instrumented=True, passtiming=True, name="pass")
        manifest, records = load(pt)
        set_stderr(pt, find(records, "BenchmarkRealWatchPasses/stable/incremental", 1), pass_line("BenchmarkRealWatchPasses/events/incremental", 720, PASSES))
        save(pt, manifest, records)
        with self.assertRaisesRegex(be.EvidenceError, "passtiming line is for events/incremental"):
            be.load_dir(pt, instrumented=True, passtiming=True)

    def test_missing_arm_is_refused(self):
        pt = make_dir(self.root.name, instrumented=True, passtiming=True, name="pass")
        manifest, records = load(pt)
        save(pt, manifest, [r for r in records if r["arm"] != "BenchmarkRealWatchPasses/events/fresh"])
        with self.assertRaisesRegex(be.EvidenceError, "runs missing"):
            be.load_dir(pt, instrumented=True, passtiming=True)


class EvidenceContainment(unittest.TestCase):
    """Recorded paths and fixed-name files are untrusted. Each case changes one recorded path, or the type of one file,
    in a valid collection and requires a refusal. Scratch fixtures only; no benchmark runs."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.outside = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.root.cleanup()
        self.outside.cleanup()

    def outside_file(self, name="outside.txt", ns=999999):
        path = os.path.join(self.outside.name, name)
        write(path, GO_OUT.format(arm=ARMS[0], iters=720, ns=ns, alloc=1))
        return path

    def collection(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        return out, manifest, records

    def refuse(self, out, manifest, records, pattern):
        save(out, manifest, records)
        with self.assertRaisesRegex(be.EvidenceError, pattern):
            be.load_dir(out, instrumented=False)

    def run_loader_in_subprocess(self, out):
        code = ("import sys; sys.path.insert(0, %r); import bench_evidence as be; "
                "be.load_dir(%r, instrumented=False)" % (os.path.dirname(be.__file__), out))
        # A blocked open would hang here until the timeout, and the test would fail instead of hanging the suite.
        return subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=30)

    def test_absolute_raw_path_is_refused(self):
        out, manifest, records = self.collection()
        target = self.outside_file()
        rec = find(records, ARMS[0], 1)
        rec["raw"], rec["raw_sha256"] = target, sha(target)
        self.refuse(out, manifest, records, "must be a relative path")

    def test_parent_traversal_is_refused(self):
        out, manifest, records = self.collection()
        target = self.outside_file()
        rec = find(records, ARMS[0], 1)
        rec["raw"] = os.path.relpath(target, out)
        rec["raw_sha256"] = sha(target)
        self.refuse(out, manifest, records, "empty, '.' or '..' component")

    def test_symlink_escaping_the_root_is_refused(self):
        out, manifest, records = self.collection()
        target = self.outside_file()
        os.symlink(target, os.path.join(out, "raw", "link.txt"))
        rec = find(records, ARMS[0], 1)
        rec["raw"], rec["raw_sha256"] = "raw/link.txt", sha(target)
        self.refuse(out, manifest, records, "cannot open recorded path")

    def test_symlink_inside_the_root_is_refused_too(self):
        out, manifest, records = self.collection()
        rec = find(records, ARMS[0], 1)
        os.symlink(os.path.join(out, rec["raw"]), os.path.join(out, "raw", "alias.txt"))
        rec["raw"] = "raw/alias.txt"
        self.refuse(out, manifest, records, "cannot open recorded path")

    def test_symlinked_parent_directory_is_refused(self):
        out, manifest, records = self.collection()
        elsewhere = os.path.join(self.outside.name, "elsewhere")
        os.mkdir(elsewhere)
        write(os.path.join(elsewhere, "raw.txt"), GO_OUT.format(arm=ARMS[0], iters=720, ns=1, alloc=1))
        os.symlink(elsewhere, os.path.join(out, "linked"))
        rec = find(records, ARMS[0], 1)
        rec["raw"] = "linked/raw.txt"
        rec["raw_sha256"] = sha(os.path.join(elsewhere, "raw.txt"))
        self.refuse(out, manifest, records, "cannot open recorded path")

    def test_directory_named_by_a_record_is_refused(self):
        out, manifest, records = self.collection()
        rec = find(records, ARMS[0], 1)
        rec["raw"] = "raw"
        self.refuse(out, manifest, records, "is not a regular file")

    def test_socket_is_refused(self):
        # AF_UNIX paths are limited to 108 bytes and the scratch TMPDIR is longer, so the socket is bound by a short
        # relative name from inside raw/. The collection stays under the test's own directory.
        out = make_dir(self.root.name)
        manifest, records = load(out)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        cwd = os.getcwd()
        os.chdir(os.path.join(out, "raw"))
        try:
            listener.bind("sock")
        finally:
            os.chdir(cwd)
        rec = find(records, ARMS[0], 1)
        rec["raw"] = "raw/sock"
        self.refuse(out, manifest, records, "cannot open recorded path")

    def test_fifo_is_refused_without_hanging(self):
        out, manifest, records = self.collection()
        os.mkfifo(os.path.join(out, "raw", "blocker.fifo"))
        rec = find(records, ARMS[0], 1)
        rec["raw"] = "raw/blocker.fifo"
        save(out, manifest, records)
        done = self.run_loader_in_subprocess(out)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("is not a regular file", done.stderr)

    def test_manifest_symlink_is_refused(self):
        out, _manifest, _records = self.collection()
        copy = self.outside_file("manifest-copy.json")
        with open(os.path.join(out, "manifest.json"), encoding="utf-8") as f:
            write(copy, f.read())
        os.remove(os.path.join(out, "manifest.json"))
        os.symlink(copy, os.path.join(out, "manifest.json"))
        with self.assertRaisesRegex(be.EvidenceError, "cannot open recorded path 'manifest.json'"):
            be.load_dir(out, instrumented=False)

    def test_manifest_directory_is_refused(self):
        out, _manifest, _records = self.collection()
        os.remove(os.path.join(out, "manifest.json"))
        os.mkdir(os.path.join(out, "manifest.json"))
        with self.assertRaisesRegex(be.EvidenceError, "is not a regular file"):
            be.load_dir(out, instrumented=False)

    def test_runs_jsonl_fifo_is_refused_without_hanging(self):
        out, _manifest, _records = self.collection()
        os.remove(os.path.join(out, "runs.jsonl"))
        os.mkfifo(os.path.join(out, "runs.jsonl"))
        done = self.run_loader_in_subprocess(out)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("is not a regular file", done.stderr)

    def test_safe_relative_path_in_a_subdirectory_is_read_and_checked(self):
        out, manifest, records = self.collection()
        rec = find(records, ARMS[0], 1)
        os.mkdir(os.path.join(out, "raw", "sub"))
        moved = os.path.join("raw", "sub", "moved.txt")
        os.replace(os.path.join(out, rec["raw"]), os.path.join(out, moved))
        rec["raw"] = moved
        save(out, manifest, records)
        rows = be.load_dir(out, instrumented=False)["rows"]
        self.assertEqual(rows[ARMS[0]][0]["parsed"]["metrics"]["ns/op"], 101.0)

    def test_symlinked_root_chosen_by_the_operator_is_allowed(self):
        out, _manifest, _records = self.collection()
        link = os.path.join(self.outside.name, "root-link")
        os.symlink(out, link)
        self.assertEqual(len(be.load_dir(link, instrumented=False)["rows"]), 2)

    def test_a_parent_swapped_after_it_is_opened_does_not_redirect_the_read(self):
        out, _manifest, records = self.collection()
        rec = find(records, ARMS[0], 1)
        expected = be.read_evidence(out, rec["raw"])
        elsewhere = os.path.join(self.outside.name, "swap")
        os.mkdir(elsewhere)
        write(os.path.join(elsewhere, os.path.basename(rec["raw"])), "OTHER CONTENT")
        real_open = os.open
        swapped = []

        def swapping_open(path, flags, mode=0o777, *, dir_fd=None):
            fd = real_open(path, flags, mode) if dir_fd is None else real_open(path, flags, mode, dir_fd=dir_fd)
            if dir_fd is not None and path == "raw" and not swapped:
                swapped.append(True)  # the walk now holds a descriptor for raw/; replace the name behind it
                os.rename(os.path.join(out, "raw"), os.path.join(out, "raw-moved"))
                os.symlink(elsewhere, os.path.join(out, "raw"))
            return fd

        with mock.patch.object(be.os, "open", side_effect=swapping_open):
            got = be.read_evidence(out, rec["raw"])
        self.assertTrue(swapped)
        self.assertEqual(got, expected)
        self.assertNotIn(b"OTHER CONTENT", got)

    def test_unsupported_platform_refuses_instead_of_falling_back(self):
        out, _manifest, _records = self.collection()
        with mock.patch.object(be, "EVIDENCE_OPEN_SUPPORTED", False):
            with self.assertRaisesRegex(be.EvidenceError, "cannot open evidence without following links"):
                be.load_dir(out, instrumented=False)


FAKE_STRACE = """#!PYEXE
import json, os, sys
argv = sys.argv[1:]
with open(os.environ["FAKE_STRACE_LOG"], "a") as f:
    f.write(json.dumps({"argv0": sys.argv[0], "argv": argv}) + "\\n")
move_from = os.environ.get("FAKE_MOVE_FROM")
if move_from and os.path.exists(move_from):  # a test may move the output directory while strace runs
    os.rename(move_from, os.environ["FAKE_MOVE_TO"])
if argv == ["-V"]:
    print("strace -- version FAKE")
    sys.exit(0)
out = argv[argv.index("-o") + 1]
if out[:1] in ("|", "!"):
    sys.exit(0)  # real strace would run this name as a command; the fake records the call and writes nothing
with open(out, "w") as f:
    f.write("% time     seconds  usecs/call     calls    errors syscall\\n------ ----------- ----------- --------- --------- ------\\n100.00    0.000001           1         1           read\\n------ ----------- ----------- --------- --------- ------\\n100.00    0.000001           1         1           total\\n")
sys.exit(0)
"""

REAL_STRACE = shutil.which("strace")


def make_fake_strace(directory):
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "strace")
    write(path, FAKE_STRACE.replace("PYEXE", sys.executable))
    os.chmod(path, 0o755)
    return path


def make_git_repo(root):
    repo = os.path.join(root, "repo")
    os.makedirs(repo)
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    subprocess.run(["git", "-C", repo, "init", "-q"], check=True, env=env)
    subprocess.run(["git", "-C", repo, "commit", "-q", "--allow-empty", "-m", "init"], check=True, env=env)
    return repo


class StraceInvocation(unittest.TestCase):
    """How collect and run_once start strace. A fake strace records each call, so the argument vector is checked
    exactly. Real strace runs only on /bin/true, to show that no shell executes an output name."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.log = os.path.join(self.root.name, "calls.jsonl")
        patcher = mock.patch.dict(os.environ, {"FAKE_STRACE_LOG": self.log})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.fake = make_fake_strace(os.path.join(self.root.name, "fakebin"))
        self.arm = {"name": "BenchmarkRealWatchPasses/stable/incremental", "argv": ["/bin/true"]}

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    def last_call(self):
        calls = self.calls()
        self.assertTrue(calls, "the strace executable given to run_once was not run")
        return calls[-1]

    def run_tolerant(self, *args):
        """run_once, except that a trace the collector cannot find returns None instead of raising, so the test can
        report the defect it is checking for. Any other error still propagates."""
        try:
            return be.run_once(*args)
        except FileNotFoundError:
            return None

    def in_root(self):
        previous = os.getcwd()
        os.chdir(self.root.name)
        self.addCleanup(os.chdir, previous)

    def test_relative_output_with_shell_characters_gets_an_absolute_trace_path(self):
        self.in_root()
        out = "dir with |pipe !bang #hash $dollar"
        os.makedirs(os.path.join(out, "raw"))
        rec = be.run_once(self.arm, 1, 1, out, "/bin/true", self.fake, None)
        self.assertEqual(rec["exit"], 0)
        trace_arg = self.last_call()["argv"][self.last_call()["argv"].index("-o") + 1]
        self.assertTrue(os.path.isabs(trace_arg))
        # strace is given the trace descriptor, /proc/self/fd/N, not a name (see run_once); the file is checked below.
        self.assertRegex(trace_arg, r"^/proc/self/fd/[0-9]+$")
        self.assertTrue(os.path.exists(os.path.join(out, rec["trace"])))

    def test_output_names_that_strace_would_pipe_are_never_passed_as_is(self):
        self.in_root()
        for out in ("|piped", "!banged"):
            with self.subTest(out=out):
                os.makedirs(os.path.join(out, "raw"), exist_ok=True)
                self.run_tolerant(self.arm, 1, 1, out, "/bin/true", self.fake, None)
                trace_arg = self.last_call()["argv"][self.last_call()["argv"].index("-o") + 1]
                self.assertTrue(os.path.isabs(trace_arg))
                self.assertNotIn(trace_arg[:1], ("|", "!"))

    def test_separator_precedes_the_measured_program_and_its_wrapper(self):
        self.in_root()
        os.makedirs(os.path.join("out", "raw"))
        wrapper = {"name": "BenchmarkRealWatchPasses/events/fresh",
                   "argv": ["/usr/bin/env", "-i", "-c", "--help", "/bin/true"]}
        be.run_once(wrapper, 1, 1, "out", "/bin/true", self.fake, None)
        argv = self.last_call()["argv"]
        self.assertEqual(argv[0:4], ["-f", "-c", "-o", argv[3]])
        self.assertEqual(argv[4], "--")
        self.assertEqual(argv[5:], wrapper["argv"])
        self.assertEqual(argv.count("--"), 1)

    def test_the_resolved_strace_is_the_one_executed(self):
        self.in_root()
        os.makedirs(os.path.join("out", "raw"))
        be.run_once(self.arm, 1, 1, "out", "/bin/true", self.fake, None)
        self.assertEqual(self.last_call()["argv0"], self.fake)

    def test_relative_path_entry_is_resolved_to_an_absolute_strace(self):
        self.in_root()
        make_fake_strace("relbin")
        with mock.patch.dict(os.environ, {"PATH": "relbin"}):
            exe = be.resolve_strace()
        self.assertTrue(os.path.isabs(exe))
        self.assertTrue(exe.endswith(os.path.join("relbin", "strace")))
        os.makedirs(os.path.join("out", "raw"))
        rec = be.run_once(self.arm, 1, 1, "out", "/bin/true", exe, None)
        self.assertEqual(rec["exit"], 0)
        self.assertEqual(self.last_call()["argv0"], exe)

    def test_no_shell_is_started_for_strace(self):
        self.in_root()
        os.makedirs(os.path.join("|shell", "raw"))
        real_popen = subprocess.Popen
        seen = []

        def spy(argv, *args, **kwargs):
            seen.append((list(argv), kwargs.get("shell", False)))
            return real_popen(argv, *args, **kwargs)
        with mock.patch.object(be.subprocess, "Popen", side_effect=spy):
            self.run_tolerant(self.arm, 1, 1, "|shell", "/bin/true", self.fake, None)
        self.assertEqual(seen[0][0][0], self.fake)
        self.assertFalse(seen[0][1])
        self.assertNotIn("/bin/sh", seen[0][0])

    def test_collect_runs_the_resolved_strace_for_the_probe_and_every_run(self):
        repo = make_git_repo(self.root.name)
        child = os.path.join(self.root.name, "child.py")
        write(child, CollectEndToEnd.CHILD)
        plan = os.path.join(self.root.name, "plan.json")
        argv = [sys.executable, "-I", child]
        write(plan, json.dumps({"workload": "fake", "arms": [
            {"name": "BenchmarkRealWatchPasses/stable/incremental",
             "argv": argv + ["BenchmarkRealWatchPasses/stable/incremental"]}]}))
        out = os.path.join(self.root.name, "evidence")
        with mock.patch.dict(os.environ, {"PATH": os.path.dirname(self.fake) + os.pathsep + os.environ["PATH"]}):
            os.environ.pop(be.PASS_TIMES_ENV, None)
            collect_pinned(plan, out, reps=2, repo=repo, strace=True)
        manifest, _records = load(out)
        self.assertEqual(manifest["env"]["strace_version"], "strace -- version FAKE")
        self.assertEqual({c["argv0"] for c in self.calls()}, {self.fake})

    def test_missing_strace_is_a_clean_refusal_before_anything_is_created(self):
        empty = os.path.join(self.root.name, "empty-path")  # PATH with no strace in it: the lookup finds nothing
        os.mkdir(empty)
        with mock.patch.dict(os.environ, {"PATH": empty}):
            with self.assertRaisesRegex(be.EvidenceError, "--strace needs strace on PATH"):
                be.resolve_strace()
            plan = os.path.join(self.root.name, "plan.json")
            write(plan, json.dumps({"workload": "fake", "arms": [
                {"name": "BenchmarkRealWatchPasses/stable/incremental", "argv": [sys.executable, "-I", "-c", "pass"]}]}))
            out = os.path.join(self.root.name, "never-created")
            with self.assertRaisesRegex(be.EvidenceError, "--strace needs strace on PATH"):
                collect_pinned(plan, out, reps=2, repo=self.root.name, strace=True)
            self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(REAL_STRACE, "strace is not installed")
    def test_real_strace_does_not_run_a_shell_for_a_pipe_or_bang_output_name(self):
        self.in_root()
        exe = os.path.abspath(REAL_STRACE)
        for out, marker in (("|touch PWNED #", "PWNED"), ("!touch PWNED2 #", "PWNED2")):
            with self.subTest(out=out):
                os.makedirs(os.path.join(out, "raw"))
                rec = self.run_tolerant(self.arm, 1, 1, out, "/bin/true", exe, None)
                self.assertFalse(os.path.exists(marker), "a shell ran the output name")
                self.assertIsNotNone(rec, "the trace was not written where the collector expects it")
                self.assertEqual(rec["exit"], 0)
                self.assertTrue(os.path.exists(os.path.join(out, rec["trace"])))

    @unittest.skipUnless(REAL_STRACE, "strace is not installed")
    def test_real_strace_writes_a_summary_for_an_ordinary_relative_output(self):
        self.in_root()
        os.makedirs(os.path.join("plain-out", "raw"))
        rec = be.run_once(self.arm, 1, 1, "plain-out", "/bin/true", os.path.abspath(REAL_STRACE), None)
        self.assertEqual(rec["exit"], 0)
        with open(os.path.join("plain-out", rec["trace"]), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(sha(os.path.join("plain-out", rec["trace"])), rec["trace_sha256"])
        calls, total = be.strace_summary_rows(text)
        self.assertGreater(total, 0)


@unittest.skipUnless(os.path.isdir("/proc/self/fd"), "counts descriptors through /proc")
class DescriptorLifetime(unittest.TestCase):
    """Every refusal and every success returns to the same number of open descriptors."""

    def test_read_evidence_leaves_no_descriptor_open_on_any_path(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        out = make_dir(root.name)
        manifest, records = load(out)
        good = find(records, ARMS[0], 1)["raw"]
        os.symlink(os.path.join(out, good), os.path.join(out, "raw", "link.txt"))
        os.mkdir(os.path.join(out, "raw", "dir"))
        os.mkfifo(os.path.join(out, "raw", "fifo"))
        refused = ["/etc/hostname", "../x", "raw/link.txt", "raw/dir", "raw/fifo", "raw/missing.txt", "", "raw/./x"]
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(5):
            for rel in refused:
                with self.subTest(rel=rel), self.assertRaises(be.EvidenceError):
                    be.read_evidence(out, rel)
            self.assertTrue(be.read_evidence(out, good))  # the success path returns its descriptors too
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_load_dir_refusals_leave_no_descriptor_open(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        out = make_dir(root.name)
        os.remove(os.path.join(out, "manifest.json"))
        os.symlink(os.path.join(out, "runs.jsonl"), os.path.join(out, "manifest.json"))
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(5):
            with self.assertRaises(be.EvidenceError):
                be.load_dir(out, instrumented=False)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


ARM_NAME = "BenchmarkRealWatchPasses/stable/incremental"


class OutputLocation(unittest.TestCase):
    """collect() refuses shared locations itself, creates the evidence directory and its files through a held descriptor,
    and stops if the directory is replaced during the run. Scratch fixtures only; no benchmark runs."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.repo = make_git_repo(self.root.name)
        self.child = os.path.join(self.root.name, "child.py")
        write(self.child, CollectEndToEnd.CHILD)
        self.plan = os.path.join(self.root.name, "plan.json")
        write(self.plan, json.dumps({"workload": "fake", "arms": [
            {"name": ARM_NAME, "argv": [sys.executable, "-I", self.child, ARM_NAME]}]}))
        self.shared = os.path.join(self.root.name, "shared")
        os.mkdir(self.shared)
        os.chmod(self.shared, 0o1777)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(be.PASS_TIMES_ENV, None)
        os.environ.pop(be.PROFILE_DIR_ENV, None)

    def collect(self, out):
        return collect_pinned(self.plan, out, reps=2, repo=self.repo)

    def test_collect_itself_refuses_a_world_writable_location(self):
        out = os.path.join(self.shared, "ev")
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            self.collect(out)
        self.assertFalse(os.path.exists(out))

    def test_an_alias_to_a_shared_directory_is_refused(self):
        alias = os.path.join(self.root.name, "alias")
        os.symlink(self.shared, alias)
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            self.collect(os.path.join(alias, "ev"))
        self.assertFalse(os.path.exists(os.path.join(self.shared, "ev")))

    def test_the_system_temporary_directories_are_refused_by_collect(self):
        for base in ("/tmp", "/var/tmp"):
            path = os.path.join(base, f"netdoc-ev-refused-{os.getpid()}-{uuid.uuid4().hex}")
            self.addCleanup(shutil.rmtree, path, True)  # only a collector that wrongly accepts leaves anything behind
            with self.subTest(path=path), self.assertRaisesRegex(be.EvidenceError, "other users can write"):
                self.collect(path)
            self.assertFalse(os.path.exists(path))

    def test_a_parent_replaced_after_the_check_does_not_receive_the_output(self):
        parent = os.path.join(self.root.name, "parent")
        os.mkdir(parent)
        out = os.path.join(parent, "ev")
        real_walk = be.trusted_walk
        walks, swapped = [], []

        def swap_after_the_creation_walk(path, label, allow_missing):
            result = real_walk(path, label, allow_missing)
            if path == out:  # collect's check is the first walk of this location; creation's is the second
                walks.append(path)
                if len(walks) == 2 and not swapped:
                    swapped.append(True)
                    os.rename(parent, parent + ".moved")
                    os.symlink(self.shared, parent)
            return result
        with mock.patch.object(be, "trusted_walk", side_effect=swap_after_the_creation_walk):
            with self.assertRaises(be.EvidenceError):
                self.collect(out)
        self.assertTrue(swapped)
        self.assertFalse(os.path.exists(os.path.join(self.shared, "ev")))
        self.assertFalse(os.path.exists(os.path.join(parent + ".moved", "ev")))

    def test_a_directory_replaced_during_the_run_stops_the_collection(self):
        out = os.path.join(self.root.name, "ev")
        real_run = be.run_once
        replaced = []

        def replace_after_the_first_run(*args, **kwargs):
            result = real_run(*args, **kwargs)
            if not replaced:
                replaced.append(True)
                os.rename(out, out + ".moved")
                os.mkdir(out)
            return result
        with mock.patch.object(be, "run_once", side_effect=replace_after_the_first_run):
            with self.assertRaisesRegex(be.EvidenceError, "replaced during the collection"):
                self.collect(out)

    def test_collect_releases_its_descriptors_on_success_and_on_every_refusal(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("counts descriptors through /proc")
        shared_alias = os.path.join(self.root.name, "alias-to-shared")
        os.symlink(self.shared, shared_alias)
        real_run = be.run_once
        replaced = []

        def replace_after_the_first_run(*args, **kwargs):
            result = real_run(*args, **kwargs)
            if not replaced:
                replaced.append(True)
                os.rename(run_out, run_out + ".moved")
                os.mkdir(run_out)
            return result
        before = len(os.listdir("/proc/self/fd"))
        self.collect(os.path.join(self.root.name, "ok"))
        with self.assertRaises(be.EvidenceError):
            be.collect(self.plan, os.path.join(self.root.name, "pinned"), reps=2, repo=self.repo, plan_sha256="0" * 64)
        with self.assertRaises(be.EvidenceError):
            self.collect(os.path.join(shared_alias, "ev"))
        run_out = os.path.join(self.root.name, "replaced")
        with mock.patch.object(be, "run_once", side_effect=replace_after_the_first_run):
            with self.assertRaises(be.EvidenceError):
                self.collect(run_out)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_evidence_is_private_and_created_new(self):
        out = os.path.join(self.root.name, "ev")
        self.collect(out)
        self.assertEqual(stat_mode(out), 0o700)
        self.assertEqual(stat_mode(os.path.join(out, "raw")), 0o700)
        for name in ("manifest.json", "runs.jsonl"):
            self.assertEqual(stat_mode(os.path.join(out, name)), 0o600, name)
        for name in os.listdir(os.path.join(out, "raw")):
            self.assertEqual(stat_mode(os.path.join(out, "raw", name)), 0o600, name)

    def test_a_planted_symlink_at_a_raw_output_is_refused_and_its_target_kept(self):
        out = os.path.join(self.root.name, "ev")
        victim = os.path.join(self.root.name, "victim.txt")
        write(victim, "KEEP")
        real_procs = be.procs_running
        planted = []

        def plant():
            if not planted:  # once, before the first run's evidence file is created
                planted.append(True)
                stem = f"{be.quote(ARM_NAME, safe='')}-r001"
                os.symlink(victim, os.path.join(out, "raw", stem + ".txt"))
            return real_procs()
        with mock.patch.object(be, "procs_running", side_effect=plant):
            with self.assertRaisesRegex(be.EvidenceError, "already exists"):
                self.collect(out)
        with open(victim, encoding="utf-8") as f:
            self.assertEqual(f.read(), "KEEP")

    def test_a_symlink_substituted_for_the_manifest_is_refused_and_its_target_kept(self):
        out = os.path.join(self.root.name, "ev")
        victim = os.path.join(self.root.name, "victim-manifest.json")
        write(victim, "KEEP")
        real_run = be.run_once
        swapped = []

        def substitute_after_the_first_run(*args, **kwargs):
            result = real_run(*args, **kwargs)
            if not swapped:
                swapped.append(True)
                os.remove(os.path.join(out, "manifest.json"))
                os.symlink(victim, os.path.join(out, "manifest.json"))
            return result
        with mock.patch.object(be, "run_once", side_effect=substitute_after_the_first_run):
            with self.assertRaisesRegex(be.EvidenceError, "cannot write manifest.json"):
                self.collect(out)
        with open(victim, encoding="utf-8") as f:
            self.assertEqual(f.read(), "KEEP")


def stat_mode(path):
    return os.stat(path, follow_symlinks=False).st_mode & 0o777


class EvidenceRootAnchoring(unittest.TestCase):
    """load_dir holds the evidence root's descriptor for the whole load, so replacing the path cannot redirect reads.
    Scratch fixtures only."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)

    def test_a_held_root_keeps_reading_the_directory_it_opened(self):
        out = make_dir(self.root.name, name="ev")
        manifest, records = load(out)
        rec = find(records, ARMS[0], 1)
        original = be.read_evidence(out, rec["raw"])
        root_fd = be.open_evidence_root(out)
        try:
            os.rename(out, out + ".moved")
            os.mkdir(out)  # an empty directory now sits at the path
            self.assertEqual(be.read_evidence(root_fd, rec["raw"]), original)
            with self.assertRaises(be.EvidenceError):
                be.read_evidence(out, rec["raw"])
        finally:
            os.close(root_fd)

    def test_a_root_replaced_between_reads_does_not_redirect_a_load(self):
        out = make_dir(self.root.name, name="ev")
        expected = be.load_dir(out, instrumented=False)["rows"]
        # A complete, valid replacement whose first repetition reads 999 ns/op instead of 101.
        other = make_dir(self.root.name, name="other")
        manifest, records = load(other)
        for rec in records:
            if rec["arm"] == ARMS[0]:
                set_raw(other, rec, GO_OUT.format(arm=ARMS[0], iters=720, ns=999, alloc=1))
        save(other, manifest, records)
        real_read = be.read_evidence
        swapped = []

        def swap_after_the_first_read(root, rel):
            data = real_read(root, rel)
            if not swapped:
                swapped.append(True)
                os.rename(out, out + ".moved")
                os.rename(other, out)  # the operator's path now names the replacement
            return data
        with mock.patch.object(be, "read_evidence", side_effect=swap_after_the_first_read):
            rows = be.load_dir(out, instrumented=False)["rows"]
        self.assertTrue(swapped)
        self.assertEqual(rows, expected)
        self.assertEqual(rows[ARMS[0]][0]["parsed"]["metrics"]["ns/op"], 101.0)

    def test_the_root_descriptor_is_closed_after_loads_and_refusals(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("counts descriptors through /proc")
        out = make_dir(self.root.name, name="ev")
        bad = make_dir(self.root.name, name="bad")
        os.remove(os.path.join(bad, "manifest.json"))
        os.symlink(os.path.join(bad, "runs.jsonl"), os.path.join(bad, "manifest.json"))
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(3):
            be.load_dir(out, instrumented=False)
            with self.assertRaises(be.EvidenceError):
                be.load_dir(bad, instrumented=False)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_a_root_that_is_not_a_directory_is_refused(self):
        plain = os.path.join(self.root.name, "not-a-directory")
        write(plain, "x")
        with self.assertRaisesRegex(be.EvidenceError, "cannot open the evidence directory"):
            be.load_dir(plain, instrumented=False)


class EvidenceRootTrust(unittest.TestCase):
    """The evidence root is opened only where its location passes the checks an output location passes. Group-writable
    and world-writable ancestors are live fixtures: directories this test owns. Another owner needs privileges this test
    does not have, so those cases are mocked, and the test says so."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)

    def as_owned_by_another(self, target):
        """MOCKED: the directory at target is this user's, but its descriptor reports owner 4242."""
        real_fstat = os.fstat

        def foreign(fd):
            st = real_fstat(fd)
            if os.readlink(f"/proc/self/fd/{fd}") == target:
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 4242, st.st_gid, st.st_size,
                                       int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
            return st
        return mock.patch.object(be.os, "fstat", side_effect=foreign)

    def test_a_root_under_a_group_writable_ancestor_is_refused(self):
        group = os.path.join(self.root.name, "group")
        os.mkdir(group)
        out = make_dir(group, name="ev")
        os.chmod(group, 0o770)
        with self.assertRaisesRegex(be.EvidenceError, "group members can write"):
            be.load_dir(out, instrumented=False)

    def test_a_root_under_a_world_writable_ancestor_is_refused(self):
        shared = os.path.join(self.root.name, "shared")
        os.mkdir(shared)
        out = make_dir(shared, name="ev")
        os.chmod(shared, 0o777)
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            be.load_dir(out, instrumented=False)

    def test_a_root_reached_through_a_link_into_a_shared_directory_is_refused(self):
        shared = os.path.join(self.root.name, "shared")
        os.mkdir(shared)
        out = make_dir(shared, name="ev")
        os.chmod(shared, 0o1777)
        link = os.path.join(self.root.name, "current")
        os.symlink(out, link)
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            be.load_dir(link, instrumented=False)

    def test_a_root_owned_by_another_user_is_refused_mocked(self):
        out = make_dir(self.root.name, name="ev")
        with self.as_owned_by_another(os.path.realpath(out)):
            with self.assertRaisesRegex(be.EvidenceError, "owned by user 4242"):
                be.load_dir(out, instrumented=False)

    def test_a_root_under_an_ancestor_owned_by_another_user_is_refused_mocked(self):
        owned = os.path.join(self.root.name, "owned")
        os.mkdir(owned)
        out = make_dir(owned, name="ev")
        with self.as_owned_by_another(os.path.realpath(owned)):
            with self.assertRaisesRegex(be.EvidenceError, "owned by user 4242"):
                be.load_dir(out, instrumented=False)

    def test_a_root_replaced_by_a_link_after_it_is_resolved_is_refused(self):
        # The walk classifies each entry with stat, then opens it without following links. Replacing the entry with a
        # link between those two steps must refuse the run, not redirect it. The swap happens inside the walk, after
        # the stat that classified the entry as a directory.
        out = make_dir(self.root.name, name="ev")
        planted = make_dir(self.root.name, name="planted")
        real_stat = os.stat
        swapped = []

        def swap_after_the_entry_is_classified(path, *args, **kwargs):
            result = real_stat(path, *args, **kwargs)
            if path == "ev" and "dir_fd" in kwargs and not swapped:
                swapped.append(True)
                os.rename(out, out + ".moved")
                os.symlink(planted, out)
            return result
        with mock.patch.object(be.os, "stat", side_effect=swap_after_the_entry_is_classified):
            with self.assertRaisesRegex(be.EvidenceError, "not a plain directory"):
                be.load_dir(out, instrumented=False)
        self.assertTrue(swapped)

    def test_a_read_only_collection_in_a_trusted_directory_loads(self):
        out = make_dir(self.root.name, name="ro")
        os.chmod(out, 0o555)
        self.addCleanup(os.chmod, out, 0o755)
        rows = be.load_dir(out, instrumented=False)["rows"]
        self.assertEqual(len(rows[ARMS[0]]), 3)

    def test_a_link_into_a_trusted_directory_loads(self):
        trusted = os.path.join(self.root.name, "trusted")
        os.mkdir(trusted)
        out = make_dir(trusted, name="ev")
        link = os.path.join(self.root.name, "current")
        os.symlink(out, link)
        self.assertEqual(be.load_dir(link, instrumented=False)["rows"],
                         be.load_dir(out, instrumented=False)["rows"])

    def test_a_missing_root_is_refused(self):
        with self.assertRaisesRegex(be.EvidenceError, "does not exist"):
            be.load_dir(os.path.join(self.root.name, "missing"), instrumented=False)

    def test_the_root_descriptors_are_closed_on_success_and_every_refusal(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("counts descriptors through /proc")
        good = make_dir(self.root.name, name="good")
        group = os.path.join(self.root.name, "group")
        os.mkdir(group)
        make_dir(group, name="ev")
        os.chmod(group, 0o770)
        plain = os.path.join(self.root.name, "plain")
        write(plain, "x")
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(2):
            be.load_dir(good, instrumented=False)
            for bad in (os.path.join(group, "ev"), plain, os.path.join(self.root.name, "missing")):
                with self.assertRaises(be.EvidenceError):
                    be.load_dir(bad, instrumented=False)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


class PlanHandling(unittest.TestCase):
    """A plan is read as a regular file, and a pinned plan is collected only if its bytes are the ones pinned. Scratch
    fixtures only; the pinned collection runs a harmless Python child, never a Network Doctor workload."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.repo = make_git_repo(self.root.name)
        self.child = os.path.join(self.root.name, "child.py")
        write(self.child, CollectEndToEnd.CHILD)
        self.plan = os.path.join(self.root.name, "plan.json")
        write(self.plan, json.dumps({"workload": "fake", "arms": [
            {"name": ARM_NAME, "argv": [sys.executable, "-I", self.child, ARM_NAME]}]}))
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(be.PASS_TIMES_ENV, None)
        os.environ.pop(be.PROFILE_DIR_ENV, None)

    def test_a_fifo_plan_is_refused_without_hanging(self):
        fifo = os.path.join(self.root.name, "plan.fifo")
        os.mkfifo(fifo)
        code = ("import sys; sys.path.insert(0, %r); import bench_evidence as be; be.load_plan(%r)"
                % (os.path.dirname(be.__file__), fifo))  # the entry point collect uses
        done = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("is not a regular file", done.stderr)

    def test_a_directory_plan_is_refused(self):
        directory = os.path.join(self.root.name, "plan-dir")
        os.mkdir(directory)
        with self.assertRaisesRegex(be.EvidenceError, "is not a regular file"):
            be.load_plan(directory)

    def test_a_pin_that_differs_from_the_plan_refuses_before_anything_is_created(self):
        out = os.path.join(self.root.name, "ev")
        with self.assertRaisesRegex(be.EvidenceError, "authorized"):
            be.collect(self.plan, out, reps=2, repo=self.repo, plan_sha256="0" * 64)
        self.assertFalse(os.path.exists(out))

    def test_a_malformed_pin_is_refused(self):
        with self.assertRaisesRegex(be.EvidenceError, "64 hexadecimal digits"):
            be.collect(self.plan, os.path.join(self.root.name, "ev"), reps=2, repo=self.repo, plan_sha256="not-a-hash")

    def test_a_pinned_plan_is_collected_and_its_bytes_are_recorded(self):
        out = os.path.join(self.root.name, "ev")
        with open(self.plan, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        be.collect(self.plan, out, reps=2, repo=self.repo, plan_sha256=digest.upper())
        manifest, records = load(out)
        self.assertTrue(manifest["complete"])
        self.assertEqual(manifest["plan_sha256"], digest)
        self.assertEqual(len(records), 2)

    def test_the_command_line_refuses_a_plan_whose_bytes_differ_from_the_pin(self):
        out = os.path.join(self.root.name, "ev")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = be.main(["collect", self.plan, "--out", out, "--reps", "2", "--plan-sha256", "1" * 64])
        self.assertEqual(code, 1)
        self.assertIn("authorized", err.getvalue())
        self.assertFalse(os.path.exists(out))


    MARK_CHILD = (
        "import sys\n"
        "open(sys.argv[1], 'w').write(sys.argv[2])\n"
        "print('goos: linux\\ngoarch: amd64\\npkg: fake\\ncpu: Fake CPU')\n"
        "print(sys.argv[3] + '-4\\t\\t5\\t\\t1.0 ns/op\\t\\t7.0 alloc-bytes/hour')\n"
        "print('PASS')\n"
    )

    def plan_text(self, marker, value):
        """A plan whose one arm writes value to marker, then reports a valid result. Harmless: it writes one file."""
        child = os.path.join(self.root.name, "mark.py")
        write(child, self.MARK_CHILD)
        return json.dumps({"workload": "fake", "arms": [
            {"name": ARM_NAME, "argv": [sys.executable, "-I", child, marker, value, ARM_NAME]}]})

    def test_a_plan_without_a_pin_is_refused_before_anything_runs(self):
        marker = os.path.join(self.root.name, "ran.txt")
        plan = os.path.join(self.root.name, "plan-marks.json")
        write(plan, self.plan_text(marker, "REVIEWED"))
        out = os.path.join(self.root.name, "ev")
        with self.assertRaisesRegex(be.EvidenceError, "needs --plan-sha256"):
            be.collect(plan, out, reps=2, repo=self.repo, plan_sha256=None)
        self.assertFalse(os.path.exists(marker))
        self.assertFalse(os.path.exists(out))

    def test_the_command_line_refuses_a_plan_without_a_pin_before_anything_runs(self):
        marker = os.path.join(self.root.name, "ran.txt")
        plan = os.path.join(self.root.name, "plan-marks.json")
        write(plan, self.plan_text(marker, "REVIEWED"))
        out = os.path.join(self.root.name, "ev")
        cwd = os.getcwd()
        os.chdir(self.repo)  # the command line records the repository it runs in
        self.addCleanup(os.chdir, cwd)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = be.main(["collect", plan, "--out", out, "--reps", "2"])
        self.assertEqual(code, 1)
        self.assertIn("needs --plan-sha256", err.getvalue())
        self.assertFalse(os.path.exists(marker))
        self.assertFalse(os.path.exists(out))

    def test_a_plan_replaced_after_review_is_refused_and_its_substitute_never_runs(self):
        marker = os.path.join(self.root.name, "ran.txt")
        plan = os.path.join(self.root.name, "plan-marks.json")
        write(plan, self.plan_text(marker, "REVIEWED"))
        with open(plan, "rb") as f:
            reviewed = hashlib.sha256(f.read()).hexdigest()
        write(plan, self.plan_text(marker, "SUBSTITUTED"))  # the file changed after the operator reviewed it
        out = os.path.join(self.root.name, "ev")
        with self.assertRaisesRegex(be.EvidenceError, "authorized"):
            be.collect(plan, out, reps=2, repo=self.repo, plan_sha256=reviewed)
        self.assertFalse(os.path.exists(marker))
        self.assertFalse(os.path.exists(out))

    def test_bytes_substituted_after_they_are_read_do_not_change_what_runs(self):
        marker = os.path.join(self.root.name, "ran.txt")
        plan = os.path.join(self.root.name, "plan-marks.json")
        reviewed_text = self.plan_text(marker, "REVIEWED")
        write(plan, reviewed_text)
        reviewed = hashlib.sha256(reviewed_text.encode("utf-8")).hexdigest()
        substitute_text = self.plan_text(marker, "SUBSTITUTED")
        real_read = be.read_plan

        def swap_after_read(path):
            data = real_read(path)
            write(plan, substitute_text)  # swapped once the reviewed bytes have been read
            return data
        out = os.path.join(self.root.name, "ev")
        with mock.patch.object(be, "read_plan", side_effect=swap_after_read):
            be.collect(plan, out, reps=2, repo=self.repo, plan_sha256=reviewed)
        with open(marker, encoding="utf-8") as f:
            self.assertEqual(f.read(), "REVIEWED")
        manifest, _ = load(out)
        self.assertEqual(manifest["plan_sha256"], reviewed)

    def test_a_wrong_pin_is_reported_before_the_plan_is_parsed(self):
        garbage = os.path.join(self.root.name, "garbage.json")
        write(garbage, "not json")
        with self.assertRaisesRegex(be.EvidenceError, "authorized"):
            be.collect(garbage, os.path.join(self.root.name, "ev"), reps=2, repo=self.repo, plan_sha256="0" * 64)
        with self.assertRaisesRegex(be.EvidenceError, "is not JSON"):
            be.load_plan(garbage, expected_sha256=hashlib.sha256(b"not json").hexdigest())


class CanonicalOutput(unittest.TestCase):
    """The location checked, the location created and the paths handed to strace are one directory, even for an output
    name that goes through a symlink and back up. Scratch fixtures only, with a fake strace."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.repo = make_git_repo(self.root.name)
        self.child = os.path.join(self.root.name, "child.py")
        write(self.child, CollectEndToEnd.CHILD)
        self.plan = os.path.join(self.root.name, "plan.json")
        write(self.plan, json.dumps({"workload": "fake", "arms": [
            {"name": ARM_NAME, "argv": [sys.executable, "-I", self.child, ARM_NAME]}]}))
        self.log = os.path.join(self.root.name, "calls.jsonl")
        fakebin = os.path.join(self.root.name, "fakebin")
        make_fake_strace(fakebin)
        patcher = mock.patch.dict(os.environ, {"FAKE_STRACE_LOG": self.log,
                                               "PATH": fakebin + os.pathsep + os.environ["PATH"]})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(be.PASS_TIMES_ENV, None)
        os.environ.pop(be.PROFILE_DIR_ENV, None)
        deep = os.path.join(self.root.name, "deep", "x")
        os.makedirs(deep)
        os.symlink(deep, os.path.join(self.root.name, "alias"))
        previous = os.getcwd()
        os.chdir(self.root.name)
        self.addCleanup(os.chdir, previous)

    def test_the_checked_location_is_the_created_location(self):
        canonical, fd = be.create_output_directory("alias/../evidence")
        os.close(fd)
        self.assertEqual(canonical, os.path.realpath("alias/../evidence"))
        self.assertTrue(os.path.isdir(canonical))
        self.assertFalse(os.path.exists(os.path.join(self.root.name, "evidence")))

    def test_an_output_name_through_a_symlink_is_one_location_for_every_file(self):
        collect_pinned(self.plan, "alias/../evidence", reps=2, repo=self.repo, strace=True)
        canonical = os.path.join(self.root.name, "deep", "evidence")
        self.assertFalse(os.path.exists(os.path.join(self.root.name, "evidence")))
        manifest, records = load(canonical)
        self.assertEqual(len(records), 2)
        with open(self.log, encoding="utf-8") as f:
            calls = [json.loads(line) for line in f]
        trace_paths = [c["argv"][c["argv"].index("-o") + 1] for c in calls if c["argv"] != ["-V"]]
        self.assertTrue(trace_paths)
        for path in trace_paths:  # the trace is a descriptor, so its location is checked through the records below
            self.assertRegex(path, r"^/proc/self/fd/[0-9]+$")
        for rec in records:
            self.assertTrue(os.path.exists(os.path.join(canonical, rec["trace"])))


class DescriptorCapabilities(unittest.TestCase):
    """Every entry point refuses, before any filesystem operation, a platform that lacks a descriptor operation, and
    names the operation. Mocked: the capability set is replaced, since no platform lacking these operations is available
    here. The last test uses the real platform and checks that nothing is created when the collector refuses."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.out = make_dir(self.root.name, name="ev")
        self.plan = os.path.join(self.root.name, "plan.json")
        write(self.plan, json.dumps({"workload": "fake", "arms": [
            {"name": ARM_NAME, "argv": [sys.executable, "-I", "-c", "pass"]}]}))
        self.everything = {"O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK", "dir_fd"}

    def test_each_missing_operation_is_named_by_every_entry_point(self):
        for name in sorted(self.everything):
            with self.subTest(missing=name), mock.patch.object(
                    be, "descriptor_capabilities", create=True, return_value=self.everything - {name}):
                with self.assertRaisesRegex(be.EvidenceError, name):
                    be.load_dir(self.out, instrumented=False)
                with self.assertRaisesRegex(be.EvidenceError, name):
                    be.read_plan(self.plan)
                fresh = os.path.join(self.root.name, f"fresh-{name}")
                with self.assertRaisesRegex(be.EvidenceError, name):
                    collect_pinned(self.plan, fresh, reps=2, repo=self.root.name)
                self.assertFalse(os.path.exists(fresh))

    def test_the_platform_flag_refuses_before_any_operation(self):
        fresh = os.path.join(self.root.name, "fresh-flag")
        with mock.patch.object(be, "EVIDENCE_OPEN_SUPPORTED", False):
            with self.assertRaisesRegex(be.EvidenceError, "cannot open evidence without following links"):
                be.load_dir(self.out, instrumented=False)
            with self.assertRaisesRegex(be.EvidenceError, "cannot open evidence without following links"):
                collect_pinned(self.plan, fresh, reps=2, repo=self.root.name)
        self.assertFalse(os.path.exists(fresh))

    def test_the_real_platform_provides_every_operation_and_nothing_is_missing(self):
        self.assertEqual(be.descriptor_capabilities(), self.everything)
        self.assertTrue(be.EVIDENCE_OPEN_SUPPORTED)


class OwnershipAndCreation(unittest.TestCase):
    """The output location is validated through held descriptors from / down, before anything is created, and the
    created directories are private. Group-writable ancestors are live fixtures (directories this test owns). A foreign
    owner needs privileges this test does not have, so that case is mocked, and the test says so."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.repo = make_git_repo(self.root.name)
        self.child = os.path.join(self.root.name, "child.py")
        write(self.child, CollectEndToEnd.CHILD)
        self.plan = os.path.join(self.root.name, "plan.json")
        write(self.plan, json.dumps({"workload": "fake", "arms": [
            {"name": ARM_NAME, "argv": [sys.executable, "-I", self.child, ARM_NAME]}]}))
        self.shared = os.path.join(self.root.name, "shared")
        os.mkdir(self.shared)
        os.chmod(self.shared, 0o1777)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(be.PASS_TIMES_ENV, None)
        os.environ.pop(be.PROFILE_DIR_ENV, None)

    def collect(self, out):
        return collect_pinned(self.plan, out, reps=2, repo=self.repo)

    def test_a_group_writable_ancestor_is_refused_live(self):
        group = os.path.join(self.root.name, "group")
        os.mkdir(group)
        os.chmod(group, 0o770)  # a directory this test owns; no privilege is needed
        with self.assertRaisesRegex(be.EvidenceError, "group members can write"):
            self.collect(os.path.join(group, "ev"))
        self.assertFalse(os.path.exists(os.path.join(group, "ev")))

    def test_a_foreign_owned_ancestor_is_refused_mocked(self):
        # MOCKED: the directory is owned by this user; the descriptor's metadata is replaced to report another owner.
        # A live foreign owner needs root, which this test does not use.
        owned = os.path.join(self.root.name, "owned")
        os.mkdir(owned)
        target = os.path.realpath(owned)
        real_fstat = os.fstat

        def foreign(fd):
            st = real_fstat(fd)
            if os.readlink(f"/proc/self/fd/{fd}") == target:
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 4242, st.st_gid, st.st_size,
                                       int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
            return st
        with mock.patch.object(be.os, "fstat", side_effect=foreign):
            with self.assertRaisesRegex(be.EvidenceError, "owned by user 4242"):
                self.collect(os.path.join(owned, "ev"))
        self.assertFalse(os.path.exists(os.path.join(owned, "ev")))

    def test_a_rejected_parent_with_missing_descendants_leaves_nothing_behind(self):
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            self.collect(os.path.join(self.shared, "a", "b", "ev"))
        self.assertFalse(os.path.exists(os.path.join(self.shared, "a")))

    def test_a_parent_substituted_before_creation_is_refused_and_nothing_is_created(self):
        parent = os.path.join(self.root.name, "parent")
        os.mkdir(parent)
        out = os.path.join(parent, "new", "ev")
        real_walk = be.trusted_walk
        walks, swapped = [], []

        def swap_after_the_creation_walk(path, label, allow_missing):
            result = real_walk(path, label, allow_missing)
            if path == out:  # collect's check is the first walk of this location; creation's is the second
                walks.append(path)
                if len(walks) == 2 and not swapped:
                    swapped.append(True)
                    os.rename(parent, parent + ".moved")
                    os.symlink(self.shared, parent)
            return result
        with mock.patch.object(be, "trusted_walk", side_effect=swap_after_the_creation_walk):
            with self.assertRaises(be.EvidenceError):
                self.collect(out)
        self.assertTrue(swapped)
        self.assertFalse(os.path.exists(os.path.join(self.shared, "new")))
        self.assertFalse(os.path.exists(os.path.join(parent + ".moved", "new")))

    def test_a_parent_moved_after_its_descriptor_is_acquired_is_refused(self):
        parent = os.path.join(self.root.name, "parent")
        os.mkdir(parent)
        out = os.path.join(parent, "ev")
        real_walk = be.trusted_walk
        walks, moved = [], []

        def move_after_the_creation_walk(path, label, allow_missing):
            result = real_walk(path, label, allow_missing)
            if path == out:  # collect's check is the first walk of this location; creation's is the second
                walks.append(path)
                if len(walks) == 2 and not moved:
                    moved.append(True)
                    os.rename(parent, parent + ".moved")  # the held descriptor now names the moved directory
            return result
        with mock.patch.object(be, "trusted_walk", side_effect=move_after_the_creation_walk):
            with self.assertRaisesRegex(be.EvidenceError, "moved during creation"):
                self.collect(out)
        self.assertTrue(moved)
        self.assertFalse(os.path.exists(os.path.join(parent + ".moved", "ev")))
        self.assertFalse(os.path.exists(os.path.join(parent, "ev")))

    def test_the_final_directory_is_reported_at_its_canonical_location(self):
        deep = os.path.join(self.root.name, "deep", "x")
        os.makedirs(deep)
        os.symlink(deep, os.path.join(self.root.name, "alias"))
        previous = os.getcwd()
        os.chdir(self.root.name)
        self.addCleanup(os.chdir, previous)
        canonical, fd = be.create_output_directory("alias/../new/ev")
        os.close(fd)
        self.assertEqual(canonical, os.path.realpath("alias/../new/ev"))
        self.assertTrue(os.path.isdir(canonical))

    def test_intermediate_directories_created_for_an_output_are_private(self):
        out = os.path.join(self.root.name, "n1", "n2", "ev")
        self.collect(out)
        for path in (os.path.join(self.root.name, "n1"), os.path.join(self.root.name, "n1", "n2"), out):
            self.assertEqual(stat_mode(path), 0o700, path)


class TrustedPaths(unittest.TestCase):
    """Every directory on an operator's path is validated before a link in it is followed, so a link in a shared or
    group-writable directory cannot choose where evidence is read from or written to. The directories are this test's
    own, and their modes are set here. Scratch fixtures only; no benchmark runs."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)

    def directory(self, name, mode=None):
        path = os.path.join(self.root.name, name)
        os.mkdir(path)
        if mode is not None:
            os.chmod(path, mode)
        return path

    def test_an_evidence_root_reached_through_a_link_in_a_group_writable_directory_is_refused(self):
        out = make_dir(self.directory("target"), name="ev")
        holder = self.directory("holder", 0o770)  # the link lives where group members can write it
        os.symlink(out, os.path.join(holder, "current"))
        with self.assertRaisesRegex(be.EvidenceError, "group members can write"):
            be.load_dir(os.path.join(holder, "current"), instrumented=False)

    def test_an_evidence_root_reached_through_a_link_in_a_world_writable_directory_is_refused(self):
        out = make_dir(self.directory("target"), name="ev")
        holder = self.directory("holder", 0o777)
        os.symlink(out, os.path.join(holder, "current"))
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            be.load_dir(os.path.join(holder, "current"), instrumented=False)

    def test_an_output_through_a_link_in_a_shared_directory_is_refused(self):
        target = self.directory("target")
        shared = self.directory("shared", 0o1777)
        os.symlink(target, os.path.join(shared, "alias"))
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            be.create_output_directory(os.path.join(shared, "alias", "new"))
        self.assertFalse(os.path.exists(os.path.join(target, "new")))
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            be.check_out_location(os.path.join(shared, "alias", "new"))

    def test_a_trusted_link_into_an_untrusted_directory_is_refused(self):
        group = self.directory("group", 0o770)
        make_dir(group, name="ev")
        trusted = self.directory("trusted")
        os.symlink(os.path.join(group, "ev"), os.path.join(trusted, "lnk"))
        with self.assertRaisesRegex(be.EvidenceError, "group members can write"):
            be.load_dir(os.path.join(trusted, "lnk"), instrumented=False)

    def test_a_relative_link_inside_a_trusted_directory_is_followed(self):
        trusted = self.directory("trusted")
        real = os.path.join(trusted, "real")
        os.mkdir(real)
        out = make_dir(real, name="ev")
        os.symlink("real", os.path.join(trusted, "lnk"))
        self.assertEqual(be.load_dir(os.path.join(trusted, "lnk", "ev"), instrumented=False)["rows"],
                         be.load_dir(out, instrumented=False)["rows"])

    def test_an_absolute_link_inside_a_trusted_directory_is_followed(self):
        trusted = self.directory("trusted")
        out = make_dir(self.directory("real"), name="ev")
        os.symlink(os.path.dirname(out), os.path.join(trusted, "lnk"))
        self.assertEqual(be.load_dir(os.path.join(trusted, "lnk", "ev"), instrumented=False)["rows"],
                         be.load_dir(out, instrumented=False)["rows"])

    def test_parent_components_follow_the_filesystem_not_the_spelling(self):
        # Lexically, "lnk/../ev" is ev beside lnk. The kernel goes through the link first, to deep/inner, so it is
        # deep/ev. The two collections differ in repetitions, so the wrong reading would be caught.
        trusted = self.directory("trusted")
        deep = os.path.join(trusted, "deep")
        os.mkdir(deep)
        inner = os.path.join(deep, "inner")
        os.mkdir(inner)
        through_link = make_dir(deep, name="ev", reps=3)
        make_dir(trusted, name="ev", reps=2)
        os.symlink(inner, os.path.join(trusted, "lnk"))
        rows = be.load_dir(os.path.join(trusted, "lnk", "..", "ev"), instrumented=False)["rows"]
        self.assertEqual(rows, be.load_dir(through_link, instrumented=False)["rows"])
        self.assertNotEqual(rows, be.load_dir(os.path.join(trusted, "ev"), instrumented=False)["rows"])

    def test_a_loop_of_links_is_refused(self):
        trusted = self.directory("trusted")
        os.symlink(os.path.join(trusted, "b"), os.path.join(trusted, "a"))
        os.symlink(os.path.join(trusted, "a"), os.path.join(trusted, "b"))
        with self.assertRaisesRegex(be.EvidenceError, "too many symbolic links"):
            be.load_dir(os.path.join(trusted, "a", "ev"), instrumented=False)

    def test_missing_output_components_are_created_privately_after_validation(self):
        trusted = self.directory("trusted")
        canonical, out_fd = be.create_output_directory(os.path.join(trusted, "new1", "new2", "ev"))
        os.close(out_fd)
        self.assertEqual(canonical, os.path.join(os.path.realpath(trusted), "new1", "new2", "ev"))
        for path in (os.path.join(trusted, "new1"), os.path.join(trusted, "new1", "new2")):
            self.assertEqual(stat_mode(path), 0o700, path)

    def test_a_missing_component_under_an_untrusted_directory_creates_nothing(self):
        group = self.directory("group", 0o770)
        with self.assertRaisesRegex(be.EvidenceError, "group members can write"):
            be.create_output_directory(os.path.join(group, "n1", "ev"))
        self.assertFalse(os.path.exists(os.path.join(group, "n1")))

    def test_a_missing_component_followed_by_dotdot_is_refused_as_the_kernel_refuses_it(self):
        trusted = self.directory("trusted")
        with self.assertRaisesRegex(be.EvidenceError, "does not exist"):
            be.create_output_directory(os.path.join(trusted, "missing", "..", "ev"))
        self.assertFalse(os.path.exists(os.path.join(trusted, "ev")))

    def test_a_trailing_slash_on_a_file_is_refused(self):
        trusted = self.directory("trusted")
        plain = os.path.join(trusted, "plain")
        write(plain, "x")
        with self.assertRaisesRegex(be.EvidenceError, "is not a directory"):
            be.load_dir(plain + "/", instrumented=False)

    def test_relative_paths_are_taken_from_the_working_directory_and_checked(self):
        trusted = self.directory("trusted")
        out = make_dir(trusted, name="ev")
        cwd = os.getcwd()
        os.chdir(trusted)
        self.addCleanup(os.chdir, cwd)
        self.assertEqual(be.load_dir("ev", instrumented=False)["rows"], be.load_dir(out, instrumented=False)["rows"])

    def test_resolution_releases_every_descriptor_on_success_and_on_refusal(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("counts descriptors through /proc")
        trusted = self.directory("trusted")
        good = make_dir(trusted, name="ev")
        group = self.directory("group", 0o770)
        os.symlink(os.path.join(trusted, "missing-target"), os.path.join(trusted, "dangling"))
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(2):
            be.load_dir(good, instrumented=False)
            with self.assertRaises(be.EvidenceError):
                be.load_dir(os.path.join(trusted, "dangling"), instrumented=False)
            with self.assertRaises(be.EvidenceError):
                be.create_output_directory(os.path.join(group, "n1", "ev"))
            with self.assertRaises(be.EvidenceError):
                be.create_output_directory(os.path.join(trusted, "missing", "..", "ev"))
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


class ExecutableTrust(unittest.TestCase):
    """Every program the collector runs is validated before it runs: the measured binary, a direct arm's program, a
    wrapper, strace, and the git and go probes. The programs here are harmless: each writes one marker file. Locations
    and modes are live fixtures this test owns. A foreign owner needs privileges this test does not have, so that case
    is mocked, and the test says so."""

    TOOL = (
        "import sys\n"
        "open(sys.argv[1], 'w').write(sys.argv[2])\n"
        "print('goos: linux\\ngoarch: amd64\\npkg: fake\\ncpu: Fake CPU')\n"
        "print(sys.argv[3] + '-4\\t\\t5\\t\\t1.0 ns/op\\t\\t7.0 alloc-bytes/hour')\n"
        "print('PASS')\n"
    )

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.repo = make_git_repo(self.root.name)
        self.marker = os.path.join(self.root.name, "ran.txt")
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(be.PASS_TIMES_ENV, None)
        os.environ.pop(be.PROFILE_DIR_ENV, None)

    def directory(self, name, mode=None):
        path = os.path.join(self.root.name, name)
        os.mkdir(path)
        if mode is not None:
            os.chmod(path, mode)
        return path

    def tool(self, directory, name="tool", mode=0o755):
        path = os.path.join(directory, name)
        write(path, f"#!{sys.executable} -I\n" + self.TOOL)
        os.chmod(path, mode)
        return path

    def plan(self, arms, name="plan.json"):
        path = os.path.join(self.root.name, name)
        write(path, json.dumps({"workload": "fake", "arms": arms}))
        return path

    def arm(self, program, value="REVIEWED"):
        return {"name": ARM_NAME, "argv": [program, self.marker, value, ARM_NAME]}

    def test_a_world_writable_executable_is_refused_before_anything_runs(self):
        tool = self.tool(self.directory("bin"), mode=0o777)
        out = os.path.join(self.root.name, "ev")
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            collect_pinned(self.plan([self.arm(tool)]), out, reps=2, repo=self.repo)
        self.assertFalse(os.path.exists(self.marker))
        self.assertFalse(os.path.exists(out))

    def test_a_group_writable_executable_is_refused_before_anything_runs(self):
        tool = self.tool(self.directory("bin"), mode=0o775)
        out = os.path.join(self.root.name, "ev")
        with self.assertRaisesRegex(be.EvidenceError, "group members can write"):
            collect_pinned(self.plan([self.arm(tool)]), out, reps=2, repo=self.repo)
        self.assertFalse(os.path.exists(self.marker))
        self.assertFalse(os.path.exists(out))

    def test_an_executable_under_a_world_writable_directory_is_refused(self):
        tool = self.tool(self.directory("shared", 0o777))
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            be.load_plan(self.plan([self.arm(tool)]))

    def test_an_executable_reached_through_a_link_in_a_shared_directory_is_refused(self):
        tool = self.tool(self.directory("bin"))
        shared = self.directory("shared", 0o1777)
        os.symlink(tool, os.path.join(shared, "tool"))
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            be.load_plan(self.plan([self.arm(os.path.join(shared, "tool"))]))

    def test_an_executable_owned_by_another_user_is_refused_mocked(self):
        # MOCKED: the program is this user's file, and its descriptor reports another owner. A live foreign owner needs
        # root, which this test does not use.
        tool = self.tool(self.directory("bin"))
        target = os.path.realpath(tool)
        real_fstat = os.fstat

        def foreign(fd):
            st = real_fstat(fd)
            if os.readlink(f"/proc/self/fd/{fd}") == target:
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 4242, st.st_gid, st.st_size,
                                       int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
            return st
        with mock.patch.object(be.os, "fstat", side_effect=foreign):
            with self.assertRaisesRegex(be.EvidenceError, "owned by user 4242"):
                be.load_plan(self.plan([self.arm(tool)]))

    def test_a_trusted_executable_and_a_link_to_it_in_a_trusted_directory_run(self):
        bin_dir = self.directory("bin")
        tool = self.tool(bin_dir)
        os.symlink(tool, os.path.join(bin_dir, "alias"))
        out = os.path.join(self.root.name, "ev")
        collect_pinned(self.plan([self.arm(os.path.join(bin_dir, "alias"))]), out, reps=2, repo=self.repo)
        manifest, _ = load(out)
        self.assertEqual(manifest["binary"], os.path.realpath(tool))
        self.assertEqual(manifest["arms"][0]["argv"][0], os.path.realpath(tool))
        with open(self.marker, encoding="utf-8") as f:
            self.assertEqual(f.read(), "REVIEWED")

    def test_a_wrapper_under_a_world_writable_directory_is_refused(self):
        wrapper = self.tool(self.directory("shared", 0o777), name="wrap")
        measured = self.tool(self.directory("bin"))
        plan = self.plan([{"name": ARM_NAME, "binary": measured,
                           "argv": [wrapper, measured, self.marker, "REVIEWED", ARM_NAME]}])
        with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
            be.load_plan(plan)

    def test_a_trusted_wrapper_runs_the_measured_binary_by_its_validated_spelling(self):
        if not os.path.exists("/usr/bin/env"):
            self.skipTest("needs /usr/bin/env as the wrapper")
        bin_dir = self.directory("bin")
        measured = self.tool(bin_dir)
        alias = os.path.join(bin_dir, "alias")
        os.symlink(measured, alias)
        out = os.path.join(self.root.name, "ev")
        plan = self.plan([{"name": ARM_NAME, "binary": measured,
                           "argv": ["/usr/bin/env", "-i", alias, self.marker, "REVIEWED", ARM_NAME]}])
        collect_pinned(plan, out, reps=2, repo=self.repo)
        manifest, _ = load(out)
        self.assertEqual(manifest["arms"][0]["argv"][0], "/usr/bin/env")
        # The argument that named the measured binary through a link now names its validated spelling instead.
        self.assertEqual(manifest["arms"][0]["argv"][2], measured)
        self.assertEqual(manifest["binary"], os.path.realpath(measured))
        with open(self.marker, encoding="utf-8") as f:
            self.assertEqual(f.read(), "REVIEWED")

    def test_a_bare_wrapper_name_is_taken_from_path_and_its_validated_spelling_is_recorded(self):
        if not os.path.exists("/usr/bin/env"):
            self.skipTest("needs /usr/bin/env")
        bin_dir = self.directory("bin")
        os.symlink("/usr/bin/env", os.path.join(bin_dir, "envwrap"))
        measured = self.tool(bin_dir)
        out = os.path.join(self.root.name, "ev")
        plan = self.plan([{"name": ARM_NAME, "binary": measured,
                           "argv": ["envwrap", "-i", measured, self.marker, "REVIEWED", ARM_NAME]}])
        with mock.patch.dict(os.environ, {"PATH": bin_dir + os.pathsep + os.environ["PATH"]}):
            collect_pinned(plan, out, reps=2, repo=self.repo)
        manifest, _ = load(out)
        self.assertEqual(manifest["arms"][0]["argv"][0], os.path.join(bin_dir, "envwrap"))

    def test_a_bare_wrapper_found_first_in_an_untrusted_path_entry_is_refused_not_replaced(self):
        if not os.path.exists("/usr/bin/env"):
            self.skipTest("needs /usr/bin/env")
        shared = self.directory("shared", 0o777)
        os.symlink("/usr/bin/env", os.path.join(shared, "envwrap"))
        bin_dir = self.directory("bin")
        os.symlink("/usr/bin/env", os.path.join(bin_dir, "envwrap"))
        measured = self.tool(bin_dir)
        plan = self.plan([{"name": ARM_NAME, "binary": measured,
                           "argv": ["envwrap", "-i", measured, self.marker, "REVIEWED", ARM_NAME]}])
        with mock.patch.dict(os.environ, {"PATH": shared + os.pathsep + bin_dir}):
            with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
                be.load_plan(plan)

    def test_a_strace_on_an_untrusted_path_is_refused_not_used(self):
        shared = self.directory("shared", 0o777)
        fake = os.path.join(shared, "strace")
        write(fake, "#!/bin/sh\nexit 0\n")
        os.chmod(fake, 0o755)
        with mock.patch.dict(os.environ, {"PATH": shared}):
            with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
                be.resolve_strace()

    def test_git_on_an_untrusted_path_is_refused_rather_than_run(self):
        shared = self.directory("shared", 0o777)
        fake = os.path.join(shared, "git")
        write(fake, "#!/bin/sh\necho 0000000000000000000000000000000000000000\n")
        os.chmod(fake, 0o755)
        with mock.patch.dict(os.environ, {"PATH": shared}):
            with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
                be.git(self.repo, "rev-parse", "HEAD")

    def test_a_go_probe_on_an_untrusted_path_is_refused_rather_than_taken_as_its_output(self):
        shared = self.directory("shared", 0o777)
        fake = os.path.join(shared, "go")
        write(fake, "#!/bin/sh\necho go0.0.0\n")
        os.chmod(fake, 0o755)
        with mock.patch.dict(os.environ, {"PATH": shared}):
            with self.assertRaisesRegex(be.EvidenceError, "other users can write"):
                be.probe(["go", "version"])

    def test_the_system_links_of_the_root_directory_are_followed(self):
        if not os.path.exists("/bin/sh"):
            self.skipTest("needs /bin/sh")
        _plan, binary = be.load_plan(self.plan([{"name": ARM_NAME, "argv": ["/bin/sh"]}]))
        self.assertEqual(binary, os.path.realpath("/bin/sh"))

    def test_validation_releases_every_descriptor_on_success_and_refusal(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("counts descriptors through /proc")
        good = self.plan([self.arm(self.tool(self.directory("bin")))], name="good.json")
        bad = self.plan([self.arm(self.tool(self.directory("shared", 0o777)))], name="bad.json")
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(2):
            be.load_plan(good)
            with self.assertRaises(be.EvidenceError):
                be.load_plan(bad)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


class OutputFiles(unittest.TestCase):
    """Every evidence file is created relative to the held raw directory, exclusively and privately. The trace descriptor
    is passed to strace, and the run refuses when the directory it holds is moved or replaced. Fake strace unless a test
    says real strace; real strace only runs /bin/true."""

    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.repo = make_git_repo(self.root.name)
        self.child = os.path.join(self.root.name, "child.py")
        write(self.child, CollectEndToEnd.CHILD)
        self.plan = os.path.join(self.root.name, "plan.json")
        write(self.plan, json.dumps({"workload": "fake", "arms": [
            {"name": ARM_NAME, "argv": [sys.executable, "-I", self.child, ARM_NAME]}]}))
        self.log = os.path.join(self.root.name, "calls.jsonl")
        fakebin = os.path.join(self.root.name, "fakebin")
        make_fake_strace(fakebin)
        patcher = mock.patch.dict(os.environ, {"FAKE_STRACE_LOG": self.log,
                                               "PATH": fakebin + os.pathsep + os.environ["PATH"]})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(be.PASS_TIMES_ENV, None)
        os.environ.pop(be.PROFILE_DIR_ENV, None)
        self.arm = {"name": ARM_NAME, "argv": ["/bin/true"]}

    def trace_name(self, rep=1):
        return f"{be.quote(ARM_NAME, safe='')}-r{rep:03d}.strace"

    def collect(self, out, **kwargs):
        return collect_pinned(self.plan, out, reps=2, repo=self.repo, strace=True, **kwargs)

    def test_a_planted_symlink_at_the_trace_name_is_refused_and_its_target_kept(self):
        out = os.path.join(self.root.name, "ev")
        victim = os.path.join(self.root.name, "victim.txt")
        write(victim, "KEEP")
        real_procs = be.procs_running
        planted = []

        def plant():
            if not planted:
                planted.append(True)
                os.symlink(victim, os.path.join(out, "raw", self.trace_name()))
            return real_procs()
        with mock.patch.object(be, "procs_running", side_effect=plant):
            with self.assertRaisesRegex(be.EvidenceError, "already exists"):
                self.collect(out)
        with open(victim, encoding="utf-8") as f:
            self.assertEqual(f.read(), "KEEP")

    def test_an_existing_trace_file_is_refused(self):
        out = os.path.join(self.root.name, "ev")
        os.makedirs(os.path.join(out, "raw"))
        write(os.path.join(out, "raw", self.trace_name()), "old")
        with self.assertRaisesRegex(be.EvidenceError, "already exists"):
            be.run_once(self.arm, 1, 1, out, "/bin/true", os.path.join(self.root.name, "fakebin", "strace"), None)

    def test_a_raw_directory_substituted_during_the_collection_is_refused(self):
        out = os.path.join(self.root.name, "ev")
        elsewhere = os.path.join(self.root.name, "elsewhere")
        os.mkdir(elsewhere)
        real_run = be.run_once
        swapped = []

        def substitute_after_the_first_run(*args, **kwargs):
            result = real_run(*args, **kwargs)
            if not swapped:
                swapped.append(True)
                os.rename(os.path.join(out, "raw"), os.path.join(out, "raw.moved"))
                os.symlink(elsewhere, os.path.join(out, "raw"))
            return result
        with mock.patch.object(be, "run_once", side_effect=substitute_after_the_first_run):
            with self.assertRaisesRegex(be.EvidenceError, "replaced during the collection"):
                self.collect(out)
        self.assertEqual(os.listdir(elsewhere), [])

    def test_evidence_files_and_the_trace_file_are_private(self):
        out = os.path.join(self.root.name, "ev")
        self.collect(out)
        names = [os.path.join(out, "raw", name) for name in os.listdir(os.path.join(out, "raw"))]
        self.assertTrue(any(name.endswith(".strace") for name in names))
        for path in names + [os.path.join(out, "manifest.json"), os.path.join(out, "runs.jsonl")]:
            self.assertEqual(stat_mode(path), 0o600, path)

    def test_the_trace_descriptor_is_released_on_success_and_on_refusal(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("counts descriptors through /proc")
        out = os.path.join(self.root.name, "ev")
        os.makedirs(os.path.join(out, "raw"))
        raw_fd = os.open(os.path.join(out, "raw"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        strace = os.path.join(self.root.name, "fakebin", "strace")
        try:
            before = len(os.listdir("/proc/self/fd"))
            be.run_once(self.arm, 1, 1, out, "/bin/true", strace, None, raw_fd=raw_fd)
            with self.assertRaises(be.EvidenceError):  # the same trace name again: refused before strace starts
                be.run_once(self.arm, 1, 1, out, "/bin/true", strace, None, raw_fd=raw_fd)
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        finally:
            os.close(raw_fd)

    def test_a_directory_moved_during_execution_is_refused(self):
        out = os.path.join(self.root.name, "ev")
        moved = out + ".moved"
        with mock.patch.dict(os.environ, {"FAKE_MOVE_FROM": out, "FAKE_MOVE_TO": moved}):
            with self.assertRaisesRegex(be.EvidenceError, "moved or replaced during the collection"):
                self.collect(out)
        self.assertTrue(os.path.isdir(moved))

    @unittest.skipUnless(REAL_STRACE, "strace is not installed")
    def test_real_strace_writes_a_private_trace_that_parses(self):
        out = os.path.join(self.root.name, "real")
        os.makedirs(os.path.join(out, "raw"))
        real = os.path.abspath(REAL_STRACE)
        rec = be.run_once(self.arm, 1, 1, out, "/bin/true", real, None)
        self.assertEqual(rec["exit"], 0)
        trace = os.path.join(out, rec["trace"])
        self.assertEqual(stat_mode(trace), 0o600)
        self.assertEqual(sha(trace), rec["trace_sha256"])
        with open(trace, encoding="utf-8") as f:
            calls, total = be.strace_summary_rows(f.read())
        self.assertGreater(total, 0)
        self.assertTrue(calls)

    def test_a_manifest_rewrite_refuses_a_fifo_without_blocking(self):
        directory = os.path.join(self.root.name, "fifo-dir")
        os.mkdir(directory)
        os.mkfifo(os.path.join(directory, "manifest.json"))
        code = ("import os, sys; sys.path.insert(0, %r); import bench_evidence as be; "
                "d = os.open(%r, os.O_RDONLY | os.O_DIRECTORY); "
                "be.write_json_at(d, 'manifest.json', {'x': 1}, create=False)"
                % (os.path.dirname(be.__file__), directory))
        done = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("cannot write manifest.json", done.stderr)


if __name__ == "__main__":
    unittest.main()
