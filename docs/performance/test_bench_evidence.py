"""Deterministic, rootless checks for bench_evidence.py. No wall-clock assertions.

Run from the repository root:
  python3 -B -I -m unittest discover -s docs/performance -p 'test_bench_evidence.py'
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

import bench_evidence as be

ARMS = ["stable/incremental", "events/fresh"]
SHA = "c" * 40
BINARY_SHA = "b" * 64

# Layout copied from `go test -bench` on Go 1.27.4: tab-separated fields and a
# -16 GOMAXPROCS suffix on the name.
GO_OUT = (
    "goos: linux\ngoarch: amd64\npkg: fixture\ncpu: Fixture CPU\n"
    "BenchmarkRealWatchPasses/{arm}-16\t\t{iters}\t\t{ns} ns/op\t\t{alloc} alloc-bytes/hour\t\t1 allocs/op\n"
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


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def sha(path):
    return be.sha256_file(path)


def make_dir(root, arms=ARMS, reps=3, instrumented=False, name="latency"):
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
            write(os.path.join(out, stderr_rel), "")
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
        "tool": be.TOOL, "workload": "fixture", "instrumented": instrumented, "reps": reps,
        "complete": True, "plan_sha256": "p" * 64, "binary": "/nonexistent/diag.test",
        "binary_sha256": BINARY_SHA, "build": {"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64"},
        "env": {
            "git_sha": SHA, "git_dirty": False, "go_version": "go version go1.27.4 linux/amd64",
            "go_env": {"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOFLAGS": ""},
            "kernel": "7.3.4-test", "cpu_model": "Fixture CPU", "os": "Fixture OS",
        },
        "arms": [{"name": a, "argv": ["/nonexistent/diag.test"]} for a in arms],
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
        parsed = be.parse_go_output(GO_OUT.format(arm="stable/incremental", iters=720, ns=2.5, alloc=7))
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
            {"name": "stable/incremental", "argv": [self.binary, "-test.run", "^$"]},
            {"name": "events/fresh", "argv": [self.binary, "-test.run", "^$"]},
        ]}
        plan.update(changes)
        path = os.path.join(self.dir.name, "plan.json")
        write(path, json.dumps(plan))
        return path

    def test_accepts_one_binary(self):
        plan, binary = be.load_plan(self.plan())
        self.assertEqual(binary, os.path.realpath(self.binary))
        self.assertEqual([a["name"] for a in plan["arms"]], ARMS)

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
        self.assertIn("| stable/incremental | 720 | ns/op | 3 | 102 | 102.9 | 101 | 103 | 1.0 |", text)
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
        self.assertIn("| stable/incremental | all syscalls | 3 | 160 |", text)
        self.assertIn("Syscalls per pass: not measured", text)
        self.assertIn("stable/incremental allocs/op", text)

    def test_strace_must_not_change_constant_counts(self):
        lat = make_dir(self.root.name)
        sy = make_dir(self.root.name, instrumented=True, name="strace")
        manifest, records = load(sy)
        rec = find(records, "stable/incremental", 1)
        set_raw(sy, rec, GO_OUT.format(arm="stable/incremental", iters=720, ns=1, alloc=1)
                .replace("1 allocs/op", "2 allocs/op"))
        save(sy, manifest, records)
        with self.assertRaisesRegex(be.EvidenceError, "strace changed stable/incremental allocs/op"):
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
        records[0]["arm"] = "events/other"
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
        write(os.path.join(out, records[0]["raw"]), GO_OUT.format(arm="stable/incremental", iters=720, ns=1, alloc=1))
        self.assertRefused(out, "raw output changed")

    def test_fail_closed_on_wrong_benchmark_name_and_empty_output(self):
        out = make_dir(self.root.name)
        manifest, records = load(out)
        set_raw(out, records[0], GO_OUT.format(arm="events/fresh", iters=720, ns=1, alloc=1))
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
        rec = find(records, "stable/incremental", 2)
        set_raw(out, rec, GO_OUT.format(arm="stable/incremental", iters=721, ns=1, alloc=1))
        save(out, manifest, records)
        self.assertRefused(out, "iteration count differs")

        out = make_dir(self.root.name, name="units")
        manifest, records = load(out)
        rec = find(records, "stable/incremental", 2)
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
        other = GO_OUT.format(arm="events/fresh", iters=720, ns=1, alloc=1).replace("Fixture CPU", "Other CPU")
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
        "print(f'BenchmarkFake/{name}-4\\t\\t5\\t\\t{len(name) * 1.5} ns/op\\t\\t7.0 alloc-bytes/hour')\n"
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

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo, *args], check=True, capture_output=True,
                              text=True, env=self.env).stdout

    def plan(self):
        argv = [sys.executable, "-I", self.child]
        path = os.path.join(self.root.name, "plan.json")
        write(path, json.dumps({"workload": "fake", "arms": [
            {"name": "stable/incremental", "argv": argv + ["stable/incremental"]},
            {"name": "events/fresh", "argv": argv + ["events/fresh"]},
        ]}))
        return path

    def test_collect_then_report_round_trip(self):
        out = os.path.join(self.root.name, "evidence")
        be.collect(self.plan(), out, reps=2, repo=self.repo)
        manifest, records = load(out)
        self.assertTrue(manifest["complete"])
        self.assertEqual(manifest["env"]["git_sha"], self.git("rev-parse", "HEAD").strip())
        self.assertFalse(manifest["env"]["git_dirty"])
        self.assertEqual(len(records), 4)
        # Rotation: rep 1 starts with the first arm, rep 2 with the second.
        order = {(r["rep"], r["pos"]): r["arm"] for r in records}
        self.assertEqual(order[(1, 1)], "stable/incremental")
        self.assertEqual(order[(2, 1)], "events/fresh")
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
            be.collect(self.plan(), out, reps=2, repo=self.repo)
        os.remove(os.path.join(self.repo, "untracked.txt"))
        os.makedirs(out)
        with self.assertRaisesRegex(be.EvidenceError, "already exists"):
            be.collect(self.plan(), out, reps=2, repo=self.repo)

    def test_rejects_zero_and_huge_reps(self):
        for reps in (0, 1, be.MAX_REPS + 1):
            with self.subTest(reps=reps), self.assertRaises(be.EvidenceError):
                be.collect(self.plan(), os.path.join(self.root.name, f"r{reps}"), reps=reps, repo=self.repo)

    def test_cli_rejects_tmp_before_collecting(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = be.main(["collect", self.plan(), "--out", "/tmp/bench-evidence-not-created", "--reps", "2"])
        self.assertEqual(code, 1)
        self.assertIn("under /tmp", err.getvalue())
        self.assertFalse(os.path.exists("/tmp/bench-evidence-not-created"))


if __name__ == "__main__":
    unittest.main()
