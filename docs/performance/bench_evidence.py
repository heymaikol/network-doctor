#!/usr/bin/env python3
"""Collect repeated benchmark runs with provenance, then report them with checks.

Standard library only, no network.

Trust model. A plan is an executable specification. collect runs the programs its arms name, with the operator's
privileges and environment, so running a plan is running its contents. Trust the contents you reviewed, not the path:
collect requires --plan-sha256, the digest of the bytes you reviewed, and refuses any other bytes or a missing digest.
Plans written by an agent, or obtained from an untrusted source, must be reviewed and pinned before they are run; the
collector does not sandbox them. The output directory is operator-selected and must not be writable by other users.
Evidence directories are data: their records are checked, and no recorded path is trusted (see read_evidence).

Directory trust. The output location and every existing directory above it are checked through open descriptors, from /
down: each must be a directory owned by root or by you, and writable by neither its group nor others. Missing components
are created only after that check, with mode 0700. These are metadata checks of your own account. They do not protect
against root, nor against any process running under your user id, and they are not a sandbox.

Threat model. Operator-selected paths: the plan, the output directory and the evidence root are chosen by the operator,
and links at those paths are followed. Untrusted evidence contents: records are data, checked against the manifest and
the recorded hashes. Those hashes detect accidental change and a mismatched collection; a party able to rewrite a
directory can rewrite its records, and no content is authenticated. Untrusted plans: a plan runs with the operator's
privileges, so collect runs one only when its bytes hash to the digest the operator supplied. Reviewed plan integrity:
the digest is checked against the bytes that are parsed, which come from one read. Filesystem ownership and permissions:
the checks on output and evidence locations are metadata checks. They are not a defence against root, or against any
process running under the operator's user id. The binary a plan names is not covered by the digest: its bytes are
recorded before it runs, but they are not authorized. The collector is not a sandbox, and it does not limit what a
reviewed command does.

Evidence roots. An evidence directory is opened only where its location passes the checks an output location passes,
through held descriptors from / down. That establishes where the bytes come from, not that they are authentic.

Executable trust. Every program the collector runs is validated before it runs: the measured binary, the program of a
direct arm, the wrapper of a wrapped arm, strace, and the git and go probes. Each is resolved by trusted_walk and must
be a regular file that root or the operator owns, writable by neither its group nor others. A name without a slash is
searched in PATH, as subprocess searches it: the first executable there is the program, and it is refused if it fails
validation, never replaced by a later entry. A wrapped arm runs its wrapper by the validated spelling, and the argument
that names the measured binary is replaced by that spelling. These are metadata checks. They do not cover the
interpreters, shared libraries or environment a program depends on, or what a wrapper runs after it starts, and root or
a process under the operator's user id can replace any of them. The plan digest authenticates the plan bytes, not
executable bytes.

Contract change. Earlier versions refused only three literal temporary directories. The rule now is the property above, so
a location under any group-writable or foreign-owned directory is also refused. Locations under ~/.cache and similar
private directories are unaffected.

Durability. Validating a directory establishes trust in its location at the time of the check. It does not make the
directory durable: the collector promises nothing about the evidence surviving later cleanup, reboots or filesystem
failure. Keep evidence somewhere you back up.

Platform. The collector needs Linux: it reads /proc, and it refuses, by name, any platform that lacks the descriptor
operations (O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK, dir_fd support). There is no fallback to path-based opens.

Descriptor inheritance. Under strace the measured program inherits the trace file's descriptor (see run_once).

  collect PLAN.json --plan-sha256 HEX --out DIR --reps N [--strace]
      Run every arm of PLAN once per repetition, rotating the arm order by one
      each repetition. Write DIR/manifest.json, DIR/runs.jsonl and DIR/raw/.
      Each run records its exit status, wall time, peak RSS and CPU from
      wait4(2), the SHA-256 of its raw output and of the binary it ran. With
      --strace each arm runs under `strace -f -c` instead, so the directory
      holds syscall counts only, never latency, RSS or CPU.

  report DIR [--syscalls DIR]
      Verify DIR and print Markdown tables. Every check fails closed: a missing,
      duplicated, failed or altered run stops the report rather than shrinking
      it. --syscalls names a --strace directory from the same SHA, binary and
      environment. It contributes the syscall table only.

PLAN.json names one pre-built binary and one argv per arm:

  {"workload": "watch-one-hour",
   "arms": [{"name": "stable/incremental", "argv": ["/abs/diag.test", "-test.run", "^$", ...]}]}

argv[0] must be an executable file, not `go`, so compile time stays outside
every measured region. Build the binary before taking the measurement slot.

Statistics run across repetitions. A Go benchmark value such as ns/op is
already a mean over that process's iterations, so p50 and p95 here are
percentiles of per-process means, not per-pass tail latency. p95 uses
inclusive interpolation, so with fewer than 20 repetitions it sits near the
maximum. The report prints n next to every row.

Process rusage and strace counts cover the whole process, setup included. Go
calls a benchmark body once with b.N=1 before the measured run (observed on Go
1.27.4), so setup runs at least twice per process. Those figures are not
per-pass numbers, and this script never divides them by a pass count.
"""

import argparse
import collections
import hashlib
import json
import math
import os
import platform
import re
import stat
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import quote

TOOL = "bench_evidence/1"
MIN_REPS = 2
MAX_REPS = 100
MAX_ARMS = 50
CV_INVESTIGATE_PCT = 10.0
TOP_SYSCALLS = 10
ARM_NAME = re.compile(r"^Benchmark[A-Za-z0-9_]+(/[A-Za-z0-9_.=+,:-]+)*$")
UNIT = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*(/[A-Za-z][A-Za-z0-9_-]*)?$")
RESULT = re.compile(r"^Benchmark\S+\s+\d+\s")
PROCS_SUFFIX = re.compile(r"-(\d+)$")
HEADER_KEYS = ("goos", "goarch", "cpu")
PASS_TIMES_ENV = "NETDOC_WATCH_PASS_TIMES"
PROFILE_DIR_ENV = "NETDOC_HOUR_PROFILE_DIR"
PASS_TIMES_PREFIX = "NETDOC_WATCH_PASS_NS "
INT = re.compile(r"^[0-9]+$")


class EvidenceError(Exception):
    """A check failed. The message says what to fix, and nothing is reported."""


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def create_private(name, dir_fd=None, text=False):
    """A new evidence file: created exclusively, never through a link, and readable only by its owner. Relative to
    dir_fd when one is given, so the name is resolved in the directory the collector holds."""
    try:
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    except FileExistsError:
        raise EvidenceError(f"{name} already exists; evidence files are created new")
    except OSError as err:
        raise EvidenceError(f"cannot create {name}: {err}")
    return os.fdopen(fd, "w" if text else "wb")


def write_json_at(dir_fd, name, obj, create):
    """The manifest, written through the directory's descriptor. A creation is exclusive. A rewrite opens the existing
    file without truncating it, without following a link and without blocking on a FIFO. Only a regular file this user
    owns is truncated and written."""
    if create:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    else:
        flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
    except FileExistsError:
        raise EvidenceError(f"{name} already exists; evidence files are created new")
    except OSError as err:
        raise EvidenceError(f"cannot write {name}: {err}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EvidenceError(f"{name} is not a regular file")
        if st.st_uid != os.geteuid():
            raise EvidenceError(f"{name} is not owned by you")
        os.ftruncate(fd, 0)
        view = memoryview((json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        while view:
            view = view[os.write(fd, view):]
    finally:
        os.close(fd)


def sha256_fd(fd):
    """SHA-256 of what a descriptor holds, read through the same descriptor the bytes were written through."""
    digest, offset = hashlib.sha256(), 0
    while True:
        chunk = os.pread(fd, 1 << 20, offset)
        if not chunk:
            return digest.hexdigest()
        digest.update(chunk)
        offset += len(chunk)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


# The reader needs descriptor-relative opens and no-follow. Without them it refuses; it never falls back.
EVIDENCE_OPEN_SUPPORTED = (all(hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK"))
                           and all(fn in os.supports_dir_fd for fn in (os.open, os.stat, os.readlink)))


REQUIRED_DESCRIPTOR_OPS = ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")


DIR_FD_OPEN = os.open in getattr(os, "supports_dir_fd", set())  # the real os.open, recorded before any test hook
DIR_FD_STAT_LINK = all(fn in getattr(os, "supports_dir_fd", set()) for fn in (os.stat, os.readlink))


def descriptor_capabilities():
    """The descriptor operations this platform provides, by name. The platform facts are fixed at import, so a hook that
    replaces os.open during a test does not change what the platform offers."""
    present = {name for name in REQUIRED_DESCRIPTOR_OPS if hasattr(os, name)}
    if DIR_FD_OPEN and DIR_FD_STAT_LINK:
        present.add("dir_fd")
    return present


def require_descriptor_support(label):
    """Refuse, before any filesystem operation, a platform that lacks a descriptor operation. There is no fallback to
    path-based opens: those trust names, which is the thing this code avoids."""
    missing = sorted((set(REQUIRED_DESCRIPTOR_OPS) | {"dir_fd"}) - descriptor_capabilities())
    if missing or not EVIDENCE_OPEN_SUPPORTED:
        detail = ", ".join(missing) or "the platform check"
        raise EvidenceError(f"{label}: this platform cannot open evidence without following links (missing {detail}); "
                            "collect and report on Linux")

def read_evidence(root, rel):
    """The bytes of one file that a collected directory names. Evidence records are untrusted, so the file is reached
    through descriptors. Each directory component is opened relative to the one before it with O_NOFOLLOW, so no
    component can be a link, and a link swapped in after an open cannot redirect the walk. The final open is
    non-blocking, so a FIFO, device or socket cannot hang the reader, and fstat refuses anything that is not a
    regular file. The caller hashes and parses these same bytes. The root may be a symlink the operator chose; nothing
    beneath it may be one.

    Assumptions. Each file is read once, through one descriptor, and the bytes hashed are the bytes parsed. Files are
    not read together as a snapshot, so a writer that changes one file while another is read is not detected beyond
    the recorded hashes. The recorded hashes detect accidental change and mismatched collections; a party able to
    rewrite the directory can also rewrite its records, so the check is not protection against that party. The root's
    location is checked when it is opened (see open_evidence_root); its contents are not authenticated by that check.

    Limits. A regular file is read whole into memory, and the collector sets no file-size limit. Legitimate collections
    have not been shown to need one, so none is imposed here.

    root is either a path, opened and closed here, or a descriptor the caller holds. load_dir holds one for the whole
    load, so replacing the path between reads cannot redirect them."""
    label = root if isinstance(root, str) else "the evidence directory"
    require_descriptor_support(label)
    if not isinstance(rel, str) or not rel or os.path.isabs(rel) or "\0" in rel:
        raise EvidenceError(f"{label}: recorded path {rel!r} must be a relative path")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise EvidenceError(f"{label}: recorded path {rel!r} has an empty, '.' or '..' component")
    owned = isinstance(root, str)
    root_fd = open_evidence_root(root) if owned else root
    fds = []
    try:
        base = root_fd
        for part in parts[:-1]:
            fds.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=base))
            base = fds[-1]
        fds.append(os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=base))
        if not stat.S_ISREG(os.fstat(fds[-1]).st_mode):
            raise EvidenceError(f"{label}: recorded path {rel!r} is not a regular file")
        chunks = []
        while True:
            chunk = os.read(fds[-1], 1 << 20)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
    except OSError as err:
        raise EvidenceError(f"{label}: cannot open recorded path {rel!r} inside the directory: {err}")
    finally:
        for fd in fds:
            os.close(fd)
        if owned:
            os.close(root_fd)


def open_evidence_root(path):
    """The descriptor of the operator-selected evidence directory. The path is resolved by trusted_walk: a link is
    followed only from a directory that was validated, and every directory on the resolved path must be owned by root
    or by the operator and writable by neither its group nor others. The root must exist and must be a directory.
    Only the final descriptor is returned. Nothing beneath the root may be a link (see read_evidence)."""
    require_descriptor_support(path)
    try:
        trusted = trusted_walk(path, path, allow_missing=False)
    except EvidenceError as err:
        raise EvidenceError(f"{path}: cannot open the evidence directory: {err}")
    if trusted.entry is not None:
        os.close(trusted.fd)
        raise EvidenceError(f"{path}: cannot open the evidence directory: {path} is not a directory")
    return trusted.fd


def read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def probe(argv, strip=True):
    """Stdout of a best-effort probe, or None if the tool is missing or fails. The program is validated like any other
    the collector runs: an untrusted one is refused, not treated as missing."""
    found = trusted_executable(argv[0], argv[0], search_path=True)
    if found is None:
        return None
    try:
        result = subprocess.run([found[0], *argv[1:]], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip() if strip else result.stdout


def git(repo, *args):
    found = trusted_executable("git", "git", search_path=True)
    if found is None:
        raise EvidenceError(f"{repo} is not a git checkout; the manifest needs a commit SHA")
    try:
        result = subprocess.run([found[0], "-C", repo, *args], capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        raise EvidenceError(f"{repo} is not a git checkout; the manifest needs a commit SHA")
    return result.stdout.strip()


def host_facts():
    cpu = None
    for line in (read_text("/proc/cpuinfo") or "").splitlines():
        if line.startswith("model name"):
            cpu = line.split(":", 1)[1].strip()
            break
    pretty = None
    for line in (read_text("/etc/os-release") or "").splitlines():
        if line.startswith("PRETTY_NAME="):
            pretty = line.split("=", 1)[1].strip().strip('"')
            break
    governor = read_text("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    no_turbo = read_text("/sys/devices/system/cpu/intel_pstate/no_turbo")
    return {
        "kernel": platform.release(),
        "os": pretty,
        "cpu_model": cpu,
        "logical_cpus": os.cpu_count(),
        "cpu_governor": governor.strip() if governor else None,
        "intel_pstate_no_turbo": no_turbo.strip() if no_turbo else None,
    }


def procs_running():
    for line in (read_text("/proc/stat") or "").splitlines():
        if line.startswith("procs_running "):
            return int(line.split()[1])
    return None


def capture_env(repo):
    go_keys = ("GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS")
    go_lines = probe(["go", "env", *go_keys], strip=False)
    env = host_facts()
    env.update({
        "git_sha": git(repo, "rev-parse", "HEAD"),
        # Untracked files count too: a stray .go file changes the build.
        "git_dirty": bool(git(repo, "status", "--porcelain")),
        "go_version": probe(["go", "version"]),
        "go_env": dict(zip(go_keys, go_lines.split("\n"))) if go_lines is not None else None,
    })
    return env


def build_settings(binary):
    """Build settings and VCS stamp from `go version -m`; None if not a Go binary.

    `go test -c` binaries carry settings such as -tags and CGO_ENABLED but no
    vcs.revision, so the git SHA comes from the checkout in that case.
    """
    text = probe(["go", "version", "-m", binary])
    if text is None:
        return None
    lines = text.splitlines()
    # The first line is "<path>: go<version>", the toolchain that built the binary.
    settings = {"toolchain": lines[0].partition(": ")[2].strip()} if lines else {}
    for line in lines:
        parts = line.split("\t")
        if len(parts) == 3 and parts[1] == "build":
            key, _, value = parts[2].partition("=")
            settings[key] = value
    return settings


def dirname(path):
    """Directory name only, so a report pasted elsewhere carries no home path."""
    return os.path.basename(os.path.normpath(path))


def validate_directory(fd, path, out):
    """A directory held by descriptor is trusted for evidence only if it is a directory, owned by root or by the operator,
    and writable by neither its group nor others. These are metadata properties of the operator's account. They do not
    protect against root, or against processes running under the operator's own user id."""
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise EvidenceError(f"{out} is under {path}, which is not a directory")
    if st.st_uid not in (0, os.geteuid()):
        raise EvidenceError(f"{out} is under {path}, which is owned by user {st.st_uid}, not by you or root; "
                            "keep it in a directory you own")
    if st.st_mode & stat.S_IWOTH:
        raise EvidenceError(f"{out} is under {path}, which other users can write; keep it in a directory only you can "
                            "write, such as ~/.cache")
    if st.st_mode & stat.S_IWGRP:
        raise EvidenceError(f"{out} is under {path}, which group members can write; keep it in a directory only you "
                            "can write, such as ~/.cache")


MAX_LINK_FOLLOWS = 40  # the kernel's own bound on symbolic links in one path walk
MAX_PATH_STEPS = 4096  # bounds the components a walk handles, including those that links add
Trusted = collections.namedtuple("Trusted", "fd where missing entry")


def trusted_walk(path, label, allow_missing):
    """Resolve path through descriptors, as the kernel resolves it, validating each directory before anything in it is
    read. The walk starts at /. Each directory is opened without following links and validated (validate_directory)
    before its entries are looked at. A link is read only from a directory already validated, and its target is
    resolved from that directory, or from / when the target is absolute. '..' opens the real parent, so the walk
    follows the filesystem and not the spelling: nothing is normalized lexically, and nothing is resolved by realpath
    first. A relative path is taken from the working directory, whose own ancestors are validated like any others.
    Returns Trusted(fd, where, missing, entry). fd is the deepest validated directory the path reaches, and where is
    its canonical path as it was when validated. When the last component is not a directory, entry names it inside
    fd, and the caller opens it. Components that do not exist are an error unless allow_missing is set; then they are
    listed in order in missing, and nothing is created here. A missing component followed by '..' is refused, as the
    kernel refuses it. Every descriptor the walk opens is closed on every exit except the one returned."""
    require_descriptor_support(label)
    if not isinstance(path, str) or not path or "\0" in path:
        raise EvidenceError(f"{label}: not a usable path")
    if not os.path.isabs(path):
        try:
            path = os.path.join(os.getcwd(), path)
        except OSError as err:
            raise EvidenceError(f"{label}: cannot read the working directory ({err})")
    held, kept = [], None

    def open_directory(name, base):
        try:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=base)
        except OSError as err:
            raise EvidenceError(f"{label}: {name!r} is not a plain directory ({err})")
        held.append(fd)
        where = canonical_fd_path(fd)
        validate_directory(fd, where, label)
        return fd, where

    try:
        root = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        held.append(root)
        validate_directory(root, "/", label)
        cur, where = root, "/"
        pending = collections.deque(path.split("/"))
        follows = steps = 0
        missing, entry = [], None
        while pending:
            steps += 1
            if steps > MAX_PATH_STEPS:
                raise EvidenceError(f"{label}: {path} has too many components")
            name = pending.popleft()
            if name in ("", "."):
                continue
            if missing:
                if name == "..":
                    raise EvidenceError(f"{label}: {path} goes through {missing[0]}, which does not exist")
                missing.append(name)
                continue
            if name == "..":
                cur, where = open_directory("..", cur)
                continue
            try:
                st = os.stat(name, dir_fd=cur, follow_symlinks=False)
            except FileNotFoundError:
                if not allow_missing:
                    raise EvidenceError(f"{label}: {path} does not exist")
                missing.append(name)
                continue
            if stat.S_ISLNK(st.st_mode):
                follows += 1
                if follows > MAX_LINK_FOLLOWS:
                    raise EvidenceError(f"{label}: {path} follows too many symbolic links")
                target = os.readlink(name, dir_fd=cur)
                if target.startswith("/"):
                    cur, where = root, "/"
                pending.extendleft(reversed(target.split("/")))
                continue
            if stat.S_ISDIR(st.st_mode):
                cur, where = open_directory(name, cur)
                continue
            if pending:
                raise EvidenceError(f"{label}: {path} goes through {name}, which is not a directory")
            entry = name
        kept = Trusted(cur, where, missing, entry)
        return kept
    finally:
        for fd in held:
            if kept is None or fd != kept.fd:
                os.close(fd)


def check_out_location(out):
    """Refuse an output location that another user can write, that group members can write, or that another user owns.
    The whole location is resolved by trusted_walk, so a link is followed only from a validated directory, and a link
    inside an untrusted directory is refused along with its target. Nothing is created here."""
    trusted = trusted_walk(out, out, allow_missing=True)
    os.close(trusted.fd)
    if trusted.entry is not None:
        raise EvidenceError(f"{out} exists and is not a directory")


def canonical_fd_path(fd):
    """The canonical path of the directory a descriptor holds. Linux only: the collector already reads /proc."""
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError as err:
        raise EvidenceError(f"cannot resolve the output directory through its descriptor ({err}); collect on Linux")


def create_output_directory(out):
    """Create the fresh, private evidence directory. The whole location is resolved by trusted_walk before anything is
    created, so an untrusted directory anywhere on the way, including one a link leads through, refuses the run and
    leaves nothing behind. Missing components are created relative to the deepest validated directory, with mode
    0700, and each is validated after creation. Before the first is made, that deepest directory must still be where
    it was validated. The new directory's canonical location is read from its own descriptor, not from a pathname."""
    require_descriptor_support(out)
    stripped = out.rstrip("/")
    if os.path.basename(stripped) in ("", ".", ".."):
        raise EvidenceError(f"{out} must name a new directory")
    trusted = trusted_walk(stripped, out, allow_missing=True)
    held, created, out_fd = [trusted.fd], [], None  # (parent descriptor, name) for each directory this call made
    try:
        if trusted.entry is not None or not trusted.missing:
            raise EvidenceError(f"{out} already exists; choose a fresh directory")
        if canonical_fd_path(trusted.fd) != trusted.where:
            raise EvidenceError(f"{out}: its parent directory moved during creation; nothing was created in it")
        base = trusted.fd
        for component in trusted.missing:
            os.mkdir(component, 0o700, dir_fd=base)
            created.append((base, component))
            base = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=base)
            held.append(base)
            if stat.S_IMODE(os.fstat(base).st_mode) & 0o077:
                raise EvidenceError(f"{out}: a directory created for it is not private")
            validate_directory(base, canonical_fd_path(base), out)
        canonical = canonical_fd_path(base)
        if canonical != os.path.join(trusted.where, *trusted.missing):
            raise EvidenceError(f"{out}: its directory moved during creation")
        created.clear()
        out_fd = base
        return canonical, out_fd
    except BaseException as err:
        for base_fd, component in reversed(created):  # undo only what this call made
            try:
                os.rmdir(component, dir_fd=base_fd)
            except OSError:
                pass
        if isinstance(err, FileExistsError):
            raise EvidenceError(f"{out} already exists; choose a fresh directory") from err
        if isinstance(err, OSError) and not isinstance(err, EvidenceError):
            raise EvidenceError(f"cannot create {out}: {err}") from err
        raise
    finally:
        for fd in held:
            if fd != out_fd:
                os.close(fd)


def assert_same_directory(path, fd):
    """The directory at path must still be the one held by fd. A replaced directory means a path was changed under
    the run, so the collection stops."""
    try:
        now = os.stat(path)
    except FileNotFoundError:
        raise EvidenceError(f"{path} was moved or replaced during the collection; refusing to continue")
    held = os.fstat(fd)
    if (now.st_dev, now.st_ino) != (held.st_dev, held.st_ino):
        raise EvidenceError(f"{path} was replaced during the collection; refusing to continue")


def trusted_executable(name, label, search_path=False):
    """The validated executable a name selects, as (spelling, canonical, device, inode), or None when search_path finds
    no program.

    The spelling is an absolute path, made from the name, or from the PATH entry the name was found in, and the working
    directory. trusted_walk validates it, and the collector runs that spelling, so the program that runs is the one
    validated. The canonical path is the file's own path, and the device and inode identify the file. A name without a
    slash is searched in PATH as subprocess searches it: the first entry naming an existing, executable file is the
    program. A program that fails validation is refused; a later entry is never tried. The file must be a regular file
    that root or the operator owns, writable by neither its group nor others, and executable by the operator. These are
    metadata checks."""
    if search_path and os.sep not in name:
        spelling = None
        for directory in os.get_exec_path():
            base = directory if os.path.isabs(directory) else os.path.join(os.getcwd(), directory)
            candidate = os.path.join(base, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                spelling = candidate
                break
        if spelling is None:
            return None
    else:
        spelling = name if os.path.isabs(name) else os.path.join(os.getcwd(), name)
    trusted = trusted_walk(spelling, label, allow_missing=False)
    if trusted.entry is None:
        os.close(trusted.fd)
        raise EvidenceError(f"{label}: {spelling} is a directory, not an executable file")
    try:
        fd = os.open(trusted.entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=trusted.fd)
    except OSError as err:
        raise EvidenceError(f"{label}: cannot open {spelling}: {err}")
    finally:
        os.close(trusted.fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EvidenceError(f"{label}: {spelling} is not an executable file: it is not a regular file")
        if st.st_uid not in (0, os.geteuid()):
            raise EvidenceError(f"{label}: {spelling} is owned by user {st.st_uid}, not by you or root")
        if st.st_mode & stat.S_IWOTH:
            raise EvidenceError(f"{label}: other users can write {spelling}, so they could replace the program it runs")
        if st.st_mode & stat.S_IWGRP:
            raise EvidenceError(f"{label}: group members can write {spelling}, so they could replace the program")
        if not os.access(spelling, os.X_OK):
            raise EvidenceError(f"{label}: {spelling} is not an executable file for you")
        return spelling, canonical_fd_path(fd), st.st_dev, st.st_ino
    finally:
        os.close(fd)


def same_file(path, identity):
    """Whether path names the file with this device and inode. It only finds the argument of a wrapper that names the
    measured binary. The program runs by its validated spelling, never by this name."""
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return False
    return (st.st_dev, st.st_ino) == identity


def read_plan(path):
    """The bytes of an operator-selected plan, read through one descriptor. Only a regular file is accepted: a FIFO or
    device would block the reader, and a directory is not a plan. The hash and the parse use these same bytes. A link
    at the plan path is followed, since the operator selected it."""
    require_descriptor_support(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as err:
        raise EvidenceError(f"cannot open plan {path}: {err}")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise EvidenceError(f"plan {path} is not a regular file")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
    except OSError as err:
        raise EvidenceError(f"cannot read plan {path}: {err}")
    finally:
        os.close(fd)


def load_plan(path, passtiming=False, expected_sha256=None):
    """The plan at path, parsed from the bytes read. When expected_sha256 is given, those bytes must hash to it before
    anything in them is parsed or any path in them is examined."""
    raw = read_plan(path)
    digest = sha256_bytes(raw)
    if expected_sha256 is not None and digest != expected_sha256:
        raise EvidenceError("plan bytes do not match the authorized SHA-256; nothing was run")
    try:
        plan = json.loads(raw)
    except ValueError as err:
        raise EvidenceError(f"plan is not JSON: {err}")
    if not isinstance(plan, dict):
        raise EvidenceError("plan must be a JSON object")
    workload = plan.get("workload")
    if not isinstance(workload, str) or not workload.strip():
        raise EvidenceError('plan needs a non-empty "workload" label')
    arms = plan.get("arms")
    if not isinstance(arms, list) or not 1 <= len(arms) <= MAX_ARMS:
        raise EvidenceError(f"plan needs 1 to {MAX_ARMS} arms")
    names, binaries, clean = set(), set(), []
    for arm in arms:
        if not isinstance(arm, dict):
            raise EvidenceError("each arm must be an object with name and argv")
        name, argv = arm.get("name"), arm.get("argv")
        if not isinstance(name, str) or not ARM_NAME.match(name) or ".." in name:
            raise EvidenceError(f"bad arm name {name!r}")
        if name in names:
            raise EvidenceError(f"duplicate arm {name!r}")
        names.add(name)
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise EvidenceError(f"arm {name!r} needs a non-empty argv list of strings")
        declared = arm.get("binary")
        if declared is None:
            # Direct: argv[0] is the measured program, named by a path. Nothing is searched in PATH.
            _spelling, binary, _dev, _ino = trusted_executable(argv[0], f"arm {name!r}")
            invocation = [binary, *argv[1:]]
        else:
            # A wrapper (for example unshare) runs first: the measured binary is declared explicitly
            # and must be the one executable argument of the invocation, exactly once.
            if not isinstance(declared, str) or not declared:
                raise EvidenceError(f"arm {name!r}: binary must be a non-empty path")
            wrapper = trusted_executable(argv[0], f"arm {name!r} wrapper", search_path=True)
            if wrapper is None:
                raise EvidenceError(f"arm {name!r}: wrapper {argv[0]!r} is not an executable on PATH")
            measured, binary, dev, ino = trusted_executable(declared, f"arm {name!r}")
            hits = [i for i, a in enumerate(argv) if same_file(a, (dev, ino))]
            if len(hits) != 1:
                raise EvidenceError(f"arm {name!r}: declared binary must appear exactly once in argv, "
                                    f"found {len(hits)}")
            invocation = list(argv)
            invocation[0] = wrapper[0]
            if hits[0] != 0:
                invocation[hits[0]] = measured
        if os.path.basename(binary) in ("go", "go.exe"):
            raise EvidenceError(f"arm {name!r} runs go; build the test binary and measure that instead")
        binaries.add(binary)
        entry = {"name": name, "argv": invocation, "binary": binary}
        if passtiming:
            passes = arm.get("passes")
            if type(passes) is not int or passes < 2:
                raise EvidenceError(f"arm {name!r}: passtiming needs an integer \"passes\" count of at least 2")
            entry["passes"] = passes
        clean.append(entry)
    if len(binaries) != 1:
        raise EvidenceError("all arms must run one binary; use one directory per binary")
    return {"workload": workload.strip(), "arms": clean, "plan_sha256": digest}, binaries.pop()


def strace_summary_rows(text):
    """Return ({syscall: calls}, total) from `strace -c` output.

    Data rows and the total row share one layout: % time, seconds, usecs/call,
    calls, optional errors, name. So calls is always the fourth field.
    ponytail: per-pass syscalls are not derived, because setup is included and
    no setup-free count exists. Add a second benchtime arm for a differential
    when a report needs per-pass counts.
    """
    counts, total = {}, None
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("%") or set(fields[0]) == {"-"}:
            continue
        if len(fields) not in (5, 6):
            continue
        try:
            calls = int(fields[3])
        except ValueError:
            continue
        if fields[-1] == "total":
            total = calls
        else:
            counts[fields[-1]] = calls
    if total is None:
        raise EvidenceError("strace summary has no total row")
    if sum(counts.values()) != total:
        raise EvidenceError(f"strace summary is inconsistent: rows sum to {sum(counts.values())}, total says {total}")
    return counts, total


def _passtiming_fields(line, arm, where):
    """Validate one passtiming line and return its (b_n, passes, durations in ns)."""
    fields = {}
    for token in line.split()[1:]:
        key, sep, value = token.partition("=")
        if not sep or key in fields:
            raise EvidenceError(f"{where}: malformed or repeated passtiming field {token!r}")
        fields[key] = value
    if set(fields) != {"sched", "arm", "b_n", "passes", "ns"}:
        raise EvidenceError(f"{where}: passtiming line has fields {sorted(fields)}")
    if f"{fields['sched']}/{fields['arm']}" != arm.partition("/")[2]:
        raise EvidenceError(f"{where}: passtiming line is for {fields['sched']}/{fields['arm']}")
    if not INT.match(fields["b_n"]) or not INT.match(fields["passes"]):
        raise EvidenceError(f"{where}: b_n and passes must be integers")
    values = fields["ns"].split(",")
    if len(values) != int(fields["passes"]):
        raise EvidenceError(f"{where}: {len(values)} pass durations for {fields['passes']} passes")
    if not all(INT.match(v) and int(v) > 0 for v in values):
        raise EvidenceError(f"{where}: pass durations must be positive integer nanoseconds")
    return int(fields["b_n"]), int(fields["passes"]), [int(v) for v in values]


def parse_passtiming(text, iters, arm, expected, where):
    """Return one process's measured pass durations in ns from its passtiming lines.

    The benchmark prints one line per invocation with b.N > 1, after the timer stops.
    A line with b_n == 1 is Go's calibration invocation. Every line is validated, then
    calibration lines are excluded from the sample. Exactly one measured line must remain,
    and it must match this arm's iteration count and the plan's pass count.
    """
    lines = [line for line in text.splitlines() if line.startswith(PASS_TIMES_PREFIX)]
    records = [_passtiming_fields(line, arm, where) for line in lines]
    measured = [rec for rec in records if rec[0] != 1]
    if len(measured) != 1:
        raise EvidenceError(f"{where}: expected one measured passtiming line, found {len(measured)} "
                            "(b_n=1 calibration lines are excluded)")
    b_n, passes, values = measured[0]
    if b_n != iters:
        raise EvidenceError(f"{where}: b_n {b_n} differs from the result's {iters} iterations")
    if passes != expected:
        raise EvidenceError(f"{where}: {passes} passes recorded, plan expects {expected}")
    return values


def pass_stats(pass_ns):
    """Within-run values in ms/pass: p50 is the median, p95 inclusive interpolation."""
    ms = [v / 1e6 for v in pass_ns]
    return statistics.median(ms), statistics.quantiles(ms, n=100, method="inclusive")[94]


def parse_go_output(text):
    """Parse one `go test -bench` run: the header and the single result line."""
    header, results = {}, []
    for line in text.splitlines():
        key, sep, value = line.partition(": ")
        if sep and key in HEADER_KEYS:
            header[key] = value
        elif RESULT.match(line):
            results.append(line)
    if len(results) != 1:
        raise EvidenceError(f"expected one benchmark result line, found {len(results)}")
    fields = results[0].split()
    if len(fields) < 4 or len(fields) % 2:
        raise EvidenceError(f"malformed result line: {results[0]!r}")
    metrics = {}
    for value_text, unit in zip(fields[2::2], fields[3::2]):
        if not UNIT.match(unit):
            raise EvidenceError(f"impossible unit {unit!r} in {results[0]!r}")
        try:
            value = float(value_text)
        except ValueError:
            raise EvidenceError(f"non-numeric value {value_text!r} in {results[0]!r}")
        if not math.isfinite(value) or value < 0:
            raise EvidenceError(f"impossible value {value_text} {unit} in {results[0]!r}")
        if unit in metrics:
            raise EvidenceError(f"unit {unit!r} appears twice in {results[0]!r}")
        metrics[unit] = value
    name = fields[0]
    suffix = PROCS_SUFFIX.search(name)
    return {
        "header": header,
        "name": name,
        "base": name[: suffix.start()] if suffix else name,
        "procs": int(suffix.group(1)) if suffix else None,
        "iters": int(fields[1]),
        "metrics": metrics,
    }


def resolve_strace():
    """The strace executable: the validated spelling of the first executable named strace on PATH. The version probe and
    every measured run use that spelling, so no other program can be selected partway through a collection, and strace
    runs the traced program by its absolute spelling rather than by a PATH search of its own."""
    found = trusted_executable("strace", "strace", search_path=True)
    if found is None:
        raise EvidenceError("--strace needs strace on PATH; syscall counts are not measured")
    return found[0]


def run_once(arm, rep, pos, out, binary, strace_exe, env=None, raw_fd=None):
    """One run of one arm. Every evidence file is created relative to raw_fd, the held raw directory, by a single-component
    name, so no path is resolved again after the directory was validated. Without raw_fd (direct callers only) the raw
    directory is opened here from out and closed on return.

    Under strace the trace file is created exclusively in the raw directory and its descriptor is passed to strace with
    pass_fds. strace is told to write to /proc/self/fd/N, which names that file and no path, and '--' ends strace's
    options. Descriptor inheritance: the measured program is a child of strace, so it also inherits the trace descriptor,
    which is an extra open file in its process. It does not change its argv or environment, but it is present, so
    syscall counts from strace runs are not a zero-overhead measurement of the program."""
    # ponytail: no per-run timeout, so a hung arm holds the measurement slot until
    # interrupted. Add a bounded wait when the collector runs unattended.
    # Percent-encoding is one-to-one; "/" -> "__" was not, since arm names may contain "__".
    stem = f"{quote(arm['name'], safe='')}-r{rep:03d}"
    raw_name, stderr_name, trace_name = stem + ".txt", stem + ".stderr", stem + ".strace"
    raw_rel = os.path.join("raw", raw_name)
    # stderr gets its own file: an interleaved stderr write can split a Go result line.
    stderr_rel = os.path.join("raw", stderr_name)
    trace_rel = os.path.join("raw", trace_name) if strace_exe else None
    argv = list(arm["argv"])
    before_procs = procs_running()
    binary_sha = sha256_file(binary)
    own_fd = raw_fd is None
    if own_fd:
        raw_fd = os.open(os.path.join(out, "raw"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with create_private(raw_name, dir_fd=raw_fd) as raw, create_private(stderr_name, dir_fd=raw_fd) as err:
            trace = create_private(trace_name, dir_fd=raw_fd) if strace_exe else None
            pass_fds = ()
            try:
                if trace is not None:
                    # strace treats an output name beginning with '|' or '!' as a command. /proc/self/fd/N cannot begin
                    # that way, and it names the trace file this run created.
                    argv = [strace_exe, "-f", "-c", "-o", f"/proc/self/fd/{trace.fileno()}", "--", *argv]
                    pass_fds = (trace.fileno(),)
                start = time.perf_counter()
                proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=raw, stderr=err, env=env,
                                        pass_fds=pass_fds)
                _, status, usage = os.wait4(proc.pid, 0)
                wall = time.perf_counter() - start
                raw_sha, stderr_sha = sha256_fd(raw.fileno()), sha256_fd(err.fileno())
                trace_sha = sha256_fd(trace.fileno()) if trace is not None else None
            finally:
                if trace is not None:
                    trace.close()
    finally:
        if own_fd:
            os.close(raw_fd)
    proc.returncode = os.waitstatus_to_exitcode(status)
    record = {
        "arm": arm["name"],
        "rep": rep,
        "pos": pos,
        "exit": proc.returncode,
        "wall_s": wall,
        "maxrss_kib": usage.ru_maxrss,
        "user_s": usage.ru_utime,
        "sys_s": usage.ru_stime,
        "procs_running_before": before_procs,
        "raw": raw_rel,
        "raw_sha256": raw_sha,
        "stderr": stderr_rel,
        "stderr_sha256": stderr_sha,
        "binary_sha256": binary_sha,
    }
    if trace_rel:
        record["trace"] = trace_rel
        record["trace_sha256"] = trace_sha
    return record


def collect(plan_path, out, reps, plan_sha256, strace=False, repo=".", passtiming=False):
    """Run every arm of a plan. plan_sha256 is required: the SHA-256 of the plan bytes the operator reviewed. The plan is
    refused unless its bytes hash to it, and that check comes before anything is parsed, executed or created."""
    require_descriptor_support(str(out))
    check_out_location(out)  # first, so a refused location costs nothing else
    if not MIN_REPS <= reps <= MAX_REPS:
        raise EvidenceError(f"--reps must be {MIN_REPS} to {MAX_REPS}, got {reps}")
    if strace and passtiming:
        raise EvidenceError("--strace and --passtiming are separate runs; collect them separately")
    # Profiling perturbs timing, and no collector mode takes profiles, so refuse it in every mode.
    if os.environ.get(PROFILE_DIR_ENV) is not None:
        raise EvidenceError(f"{PROFILE_DIR_ENV} is set; unset it, profiles would contaminate this collection")
    if not passtiming and os.environ.get(PASS_TIMES_ENV) is not None:
        raise EvidenceError(f"{PASS_TIMES_ENV} is set; unset it for latency runs, or use --passtiming")
    # The operator's authorization of an executable plan: the exact bytes reviewed, and no others. It is required, and
    # checked against the bytes read before they are parsed. A digest shows the bytes are the ones reviewed; it does not
    # show that the commands in them are safe to run.
    if plan_sha256 is None:
        raise EvidenceError("collect needs --plan-sha256: the SHA-256 of the plan you reviewed; nothing was run")
    if not isinstance(plan_sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", plan_sha256):
        raise EvidenceError("--plan-sha256 must be 64 hexadecimal digits")
    plan, binary = load_plan(plan_path, passtiming, expected_sha256=plan_sha256.lower())
    child_env = dict(os.environ, **{PASS_TIMES_ENV: "1"}) if passtiming else None
    strace_exe = resolve_strace() if strace else None
    env = capture_env(repo)
    if env["git_dirty"]:
        raise EvidenceError("working tree is dirty; commit or set the changes aside, then measure one clean SHA")
    if strace:
        env["strace_version"] = (probe([strace_exe, "-V"]) or "unknown").splitlines()[0]
    out, out_fd = create_output_directory(out)
    try:
        os.mkdir("raw", 0o700, dir_fd=out_fd)
        raw_fd = os.open("raw", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=out_fd)
        try:
            arms = plan["arms"]
            manifest = {
                "tool": TOOL,
                "workload": plan["workload"],
                "instrumented": strace or passtiming,
                "passtiming": passtiming,
                "reps": reps,
                "complete": False,
                "plan_sha256": plan["plan_sha256"],
                "binary": binary,
                "binary_sha256": sha256_file(binary),
                "build": build_settings(binary),
                "env": env,
                "arms": arms,
                "created_utc": utc_now(),
                "finished_utc": None,
            }
            write_json_at(out_fd, "manifest.json", manifest, create=True)
            with create_private("runs.jsonl", dir_fd=out_fd, text=True) as runs:
                for rep in range(1, reps + 1):
                    shift = (rep - 1) % len(arms)
                    for pos, arm in enumerate(arms[shift:] + arms[:shift], 1):
                        assert_same_directory(out, out_fd)
                        assert_same_directory(os.path.join(out, "raw"), raw_fd)
                        record = run_once(arm, rep, pos, out, binary, strace_exe, child_env, raw_fd=raw_fd)
                        runs.write(json.dumps(record, sort_keys=True) + "\n")
                        runs.flush()
            manifest["complete"] = True
            manifest["finished_utc"] = utc_now()
            write_json_at(out_fd, "manifest.json", manifest, create=False)
        finally:
            os.close(raw_fd)
    finally:
        os.close(out_fd)
    return out


def load_dir(path, instrumented, passtiming=False):
    """The collection at path, verified. The root is opened once and held until the load ends."""
    root_fd = open_evidence_root(path)
    try:
        return _load_dir(path, root_fd, instrumented, passtiming)
    finally:
        os.close(root_fd)


def _load_dir(path, root_fd, instrumented, passtiming):
    manifest_bytes = read_evidence(root_fd, "manifest.json")
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError as err:
        raise EvidenceError(f"cannot read {path}/manifest.json: {err}")
    if not isinstance(manifest, dict) or manifest.get("tool") != TOOL:
        raise EvidenceError(f"{path} is not a {TOOL} directory")
    if manifest.get("complete") is not True:
        raise EvidenceError(f"{path}: collection did not finish; collect again")
    if manifest.get("instrumented") is not instrumented or manifest.get("passtiming", False) is not passtiming:
        kind = "passtiming" if passtiming else "strace" if instrumented else "latency"
        raise EvidenceError(f"{path}: expected a {kind} directory")
    env = manifest["env"]
    if env.get("git_dirty") is not False:
        raise EvidenceError(f"{path}: collected from a dirty tree")
    reps = manifest["reps"]
    if not isinstance(reps, int) or not MIN_REPS <= reps <= MAX_REPS:
        raise EvidenceError(f"{path}: reps must be {MIN_REPS} to {MAX_REPS}, got {reps!r}")
    build = manifest.get("build") or {}
    if build.get("vcs.revision") not in (None, env["git_sha"]):
        raise EvidenceError(f"{path}: binary was built from {build['vcs.revision']}, not {env['git_sha']}")
    arm_names = [arm["name"] for arm in manifest["arms"]]
    arm_passes = {arm["name"]: arm.get("passes") for arm in manifest["arms"]}
    if not arm_names or len(set(arm_names)) != len(arm_names):
        raise EvidenceError(f"{path}: arm names are empty or repeated")

    records = []
    try:
        records = [json.loads(line) for line in read_evidence(root_fd, "runs.jsonl").decode("utf-8").splitlines()
                   if line.strip()]
    except ValueError as err:
        raise EvidenceError(f"{path}: cannot read runs.jsonl: {err}")
    expected = {(a, r) for a in arm_names for r in range(1, reps + 1)}
    seen = set()
    for rec in records:
        key = (rec.get("arm"), rec.get("rep"))
        if key not in expected:
            raise EvidenceError(f"{path}: unexpected run {key}")
        if key in seen:
            raise EvidenceError(f"{path}: duplicate run {key}")
        seen.add(key)
    if seen != expected:
        missing = sorted(expected - seen, key=str)
        raise EvidenceError(f"{path}: {len(missing)} of {len(expected)} runs missing, e.g. {missing[0]}")

    rows = {name: [] for name in arm_names}
    header = {}
    binaries = set()
    for rec in sorted(records, key=lambda r: (arm_names.index(r["arm"]), r["rep"])):
        where = f"{path}: {rec['arm']} rep {rec['rep']}"
        if rec["exit"] != 0:
            raise EvidenceError(f"{where} exited {rec['exit']}")
        binaries.add(rec["binary_sha256"])
        raw_bytes = read_evidence(root_fd, rec["raw"])
        if sha256_bytes(raw_bytes) != rec["raw_sha256"]:
            raise EvidenceError(f"{where}: raw output changed since collection")
        text = raw_bytes.decode("utf-8", errors="replace")
        stderr_bytes = read_evidence(root_fd, rec["stderr"])
        if sha256_bytes(stderr_bytes) != rec["stderr_sha256"]:
            raise EvidenceError(f"{where}: stderr output changed since collection")
        err_text = stderr_bytes.decode("utf-8", errors="replace")
        parsed = parse_go_output(text)
        # The arm is the whole sub-benchmark path under the top-level name: "BenchmarkX/stable/incremental".
        if rec["arm"] not in (parsed["base"], parsed["name"]):
            raise EvidenceError(f"{where}: result {parsed['name']!r} does not match this arm")
        if "goos" not in parsed["header"] or "goarch" not in parsed["header"]:
            raise EvidenceError(f"{where}: raw output has no goos/goarch header")
        for key in HEADER_KEYS:
            value = parsed["header"].get(key)
            if header.setdefault(key, value) != value:
                raise EvidenceError(f"{where}: {key} differs from earlier runs")
        row = {**rec, "parsed": parsed, "counts": None, "total": None}
        if instrumented and not passtiming:
            if any(line.startswith("strace:") for line in err_text.splitlines()):
                raise EvidenceError(f"{where}: strace reported an error; no syscall counts")
            trace_bytes = read_evidence(root_fd, rec["trace"])
            if sha256_bytes(trace_bytes) != rec["trace_sha256"]:
                raise EvidenceError(f"{where}: strace summary changed since collection")
            row["counts"], row["total"] = strace_summary_rows(trace_bytes.decode("utf-8", errors="replace"))
        if passtiming:
            row["pass_ns"] = parse_passtiming(err_text, parsed["iters"], rec["arm"],
                                              arm_passes[rec["arm"]], where)
        rows[rec["arm"]].append(row)

    if binaries != {manifest["binary_sha256"]}:
        raise EvidenceError(f"{path}: a run's binary differs from the one recorded at collection")
    for name, arm_rows in rows.items():
        if len({r["parsed"]["iters"] for r in arm_rows}) != 1:
            raise EvidenceError(f"{path}: {name}: iteration count differs between repetitions")
        if len({r["parsed"]["procs"] for r in arm_rows}) != 1:
            raise EvidenceError(f"{path}: {name}: GOMAXPROCS suffix differs between repetitions")
        if len({frozenset(r["parsed"]["metrics"]) for r in arm_rows}) != 1:
            raise EvidenceError(f"{path}: {name}: metric units differ between repetitions")
    return {
        "path": path,
        "manifest": manifest,
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "arms": arm_names,
        "reps": reps,
        "rows": rows,
        "header": header,
        "runs": len(records),
    }


def check_pair(lat, sy):
    """Refuse a mismatched pair; return the constant units that were cross-checked.

    Under strace, a unit that is exactly constant across the clean repetitions
    (a count such as published/hour) must come out identical. If it does not,
    strace changed the workload, so its syscall counts describe a different run.
    """
    ma, mb = lat["manifest"], sy["manifest"]

    def units(d):
        return {arm: sorted(d["rows"][arm][0]["parsed"]["metrics"]) for arm in d["arms"]}

    def iterations(d):  # b.N per arm: the same units at a different N is a different workload
        return {arm: d["rows"][arm][0]["parsed"]["iters"] for arm in d["arms"]}

    differ = [
        field
        for field, a, b in (
            ("workload", ma["workload"], mb["workload"]),
            ("git_sha", ma["env"]["git_sha"], mb["env"]["git_sha"]),
            ("binary_sha256", ma["binary_sha256"], mb["binary_sha256"]),
            ("build", ma.get("build"), mb.get("build")),
            ("kernel", ma["env"]["kernel"], mb["env"]["kernel"]),
            ("cpu_model", ma["env"]["cpu_model"], mb["env"]["cpu_model"]),
            ("go_version", ma["env"]["go_version"], mb["env"]["go_version"]),
            ("arms", lat["arms"], sy["arms"]),
            ("header", lat["header"], sy["header"]),
            ("metric_units", units(lat), units(sy)),
            ("iterations", iterations(lat), iterations(sy)),
        )
        if a != b
    ]
    if differ:
        raise EvidenceError("latency and syscall directories differ in: " + ", ".join(differ))
    checked = []
    for arm in lat["arms"]:
        clean = lat["rows"][arm]
        for unit in sorted(clean[0]["parsed"]["metrics"]):
            values = {r["parsed"]["metrics"][unit] for r in clean}
            if len(values) != 1:
                continue
            constant = values.pop()
            for r in sy["rows"][arm]:
                got = r["parsed"]["metrics"][unit]
                if got != constant:
                    raise EvidenceError(f"strace changed {arm} {unit}: clean {constant:g}, "
                                        f"instrumented {got:g}; its syscall counts are not from this workload")
            checked.append(f"{arm} {unit}")
    return checked


def describe(values):
    ordered = sorted(values)
    mean = statistics.fmean(values)
    cv = statistics.stdev(values) / mean * 100 if len(values) > 1 and mean else None
    return {
        "n": len(values),
        "p50": statistics.median(values),
        "p95": statistics.quantiles(values, n=100, method="inclusive")[94],
        "min": ordered[0],
        "max": ordered[-1],
        "cv": cv,
    }


def cell(x):
    return "n/a" if x is None else f"{x:.6g}"


def cv_cell(cv):
    if cv is None:
        return "n/a"
    flag = " (investigate)" if cv > CV_INVESTIGATE_PCT else ""
    return f"{cv:.1f}{flag}"


def stat_cells(s):
    return [str(s["n"]), cell(s["p50"]), cell(s["p95"]), cell(s["min"]), cell(s["max"]), cv_cell(s["cv"])]


def md_table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return lines


def render(lat, sy, pt=None):
    m = lat["manifest"]
    env = m["env"]
    build = m.get("build")
    go_env = env.get("go_env") or {}
    runs = lat["runs"]
    lines = [
        f"# Benchmark evidence: {m['workload']}",
        "",
        f"- Source: `{dirname(lat['path'])}` (manifest sha256 `{lat['manifest_sha256']}`)",
        f"- Git SHA: `{env['git_sha']}`, clean tree at collection",
        f"- Toolchain: binary built by {(build or {}).get('toolchain', 'not recorded')}; "
        f"collecting shell {env.get('go_version') or 'not recorded'}; "
        f"GOOS/GOARCH: {go_env.get('GOOS')}/{go_env.get('GOARCH')}; "
        f"CGO_ENABLED: {go_env.get('CGO_ENABLED')}; GOFLAGS: {go_env.get('GOFLAGS') or '(none)'}",
        f"- Binary sha256: `{lat['manifest']['binary_sha256']}`; build settings: "
        + ("not a Go binary" if build is None else ", ".join(f"{k}={v}" for k, v in sorted(build.items())) or "none recorded")
        + ("" if build and "vcs.revision" in build else "; no VCS stamp, SHA taken from git"),
        f"- Host: {env.get('os')}; kernel {env['kernel']}; CPU {env.get('cpu_model')}; "
        f"logical CPUs {env.get('logical_cpus')}; governor {env.get('cpu_governor')}; "
        f"intel_pstate no_turbo {env.get('intel_pstate_no_turbo')}",
        f"- Completeness: {runs} of {len(lat['arms']) * lat['reps']} expected runs present, exit 0, "
        f"raw sha256 verified; {lat['reps']} repetitions per arm, {len(lat['arms'])} arms, "
        "arm order rotated per repetition",
        "",
        "## Benchmark values (per process, across repetitions)",
        "",
        "Units are the benchmark's own, verbatim. Values are per-process figures; p50 and p95 are "
        "percentiles across repetitions, not per pass. Custom `/hour` units are loop totals, not hours.",
        "",
    ]
    bench_rows = []
    for arm in lat["arms"]:
        arm_rows = lat["rows"][arm]
        iters = arm_rows[0]["parsed"]["iters"]
        for unit in sorted(arm_rows[0]["parsed"]["metrics"]):
            values = [r["parsed"]["metrics"][unit] for r in arm_rows]
            bench_rows.append([arm, str(iters), unit, *stat_cells(describe(values))])
    lines += md_table(["arm", "b.N", "unit", "n", "p50", "p95", "min", "max", "CV %"], bench_rows)

    lines += ["", "## Process resources (whole process, setup included)", ""]
    proc_rows = []
    for arm in lat["arms"]:
        arm_rows = lat["rows"][arm]
        rss = [r["maxrss_kib"] / 1024 for r in arm_rows]
        cpu = [r["user_s"] + r["sys_s"] for r in arm_rows]
        wall = [r["wall_s"] for r in arm_rows]
        starts = [r["procs_running_before"] for r in arm_rows if r["procs_running_before"] is not None]
        for label, values in (("peak RSS, MiB", rss), ("CPU user+sys, s", cpu), ("wall, s", wall)):
            proc_rows.append([arm, label, *stat_cells(describe(values))])
        proc_rows.append([arm, "procs_running at start, max", str(len(starts)), "", "", "", str(max(starts)) if starts else "n/a", ""])
    lines += md_table(["arm", "metric", "n", "p50", "p95", "min", "max", "CV %"], proc_rows)
    lines += ["", "Peak RSS is the process's maximum resident set (wait4 ru_maxrss), not allocated bytes."]

    if sy is not None:
        checked = check_pair(lat, sy)
        lines += ["", "## Syscalls (instrumented run, strace -c, whole process)", "",
                  f"- Source: `{dirname(sy['path'])}`, {sy['runs']} runs, {sy['reps']} repetitions per arm. "
                  "Counts only: strace inflates latency, so no timing is taken from these runs.",
                  "- Syscalls per pass: not measured. Counts include setup, and no in-process counter exists.",
                  "- Constant counts matched between clean and instrumented runs: "
                  + (", ".join(checked) if checked else "none were constant, so nothing was cross-checked"),
                  ""]
        sys_rows = []
        for arm in sy["arms"]:
            arm_rows = sy["rows"][arm]
            totals = [r["total"] for r in arm_rows]
            sys_rows.append([arm, "all syscalls", *stat_cells(describe(totals))])
            names = set().union(*(r["counts"].keys() for r in arm_rows))
            ranked = sorted(names, key=lambda n: (-describe([r["counts"].get(n, 0) for r in arm_rows])["p50"], n))
            for name in ranked[:TOP_SYSCALLS]:
                sys_rows.append([arm, name, *stat_cells(describe([r["counts"].get(name, 0) for r in arm_rows]))])
        lines += md_table(["arm", "syscall", "n", "p50", "p95", "min", "max", "CV %"], sys_rows)
        lines += ["", f"Top {TOP_SYSCALLS} syscalls per arm by p50; a syscall absent from a run counts as 0."]

    if pt is not None:
        checked = check_pair(lat, pt)
        lines += ["", "## Per-pass timing (passtiming runs: instrumented, not latency)", "",
                  f"- Source: `{dirname(pt['path'])}`, {pt['runs']} runs, {pt['reps']} repetitions per arm. "
                  "Each value is a monotonic time.Now delta around advance plus pass, in ms/pass.",
                  "- These runs carry time.Now overhead, so they are not interchangeable with ordinary CPU, "
                  "allocation, RSS, strace or latency numbers.",
                  "- Within a run, p50 is the median of that run's pass durations and p95 uses inclusive "
                  "linear interpolation (statistics.quantiles, method='inclusive'). Between runs, the median, "
                  "min, max, range and CV are over repetitions. CV above 10% is flagged for investigation, "
                  "not failure.",
                  "- Constant counts matched with latency runs: "
                  + (", ".join(checked) if checked else "none were constant, so nothing was cross-checked"),
                  ""]
        pass_rows = []
        for arm in pt["arms"]:
            per_run = [pass_stats(r["pass_ns"]) for r in pt["rows"][arm]]
            for label, idx in (("within-run p50, ms/pass", 0), ("within-run p95, ms/pass", 1)):
                d = describe([stats[idx] for stats in per_run])
                pass_rows.append([arm, label, str(d["n"]), cell(d["p50"]), cell(d["min"]),
                                  cell(d["max"]), cell(d["max"] - d["min"]), cv_cell(d["cv"])])
        lines += md_table(["arm", "statistic", "reps", "median", "min", "max", "range", "CV %"], pass_rows)
        counts = ", ".join(f"{arm} {len(pt['rows'][arm][0]['pass_ns'])}" for arm in pt["arms"])
        lines += ["", f"Passes per run: {counts}.", "", "### Raw checksums (passtiming stderr files)", ""]
        sums = [[arm, str(r["rep"]), os.path.basename(r["stderr"]), r["stderr_sha256"]]
                for arm in pt["arms"] for r in pt["rows"][arm]]
        lines += md_table(["arm", "rep", "file", "sha256"], sums)
    lines += [
        "",
        "## Reading these numbers",
        "",
        "- CV above 10% is flagged for investigation, not treated as a failure.",
        "- With n below 20 repetitions, p95 sits near the maximum (inclusive interpolation).",
        "- Process and syscall totals include setup, which Go runs more than once per process; "
        "they are not per-pass figures.",
    ]
    return "\n".join(lines) + "\n"


def report(lat_dir, sys_dir=None, pass_dir=None):
    lat = load_dir(lat_dir, instrumented=False)
    sy = load_dir(sys_dir, instrumented=True) if sys_dir else None
    pt = load_dir(pass_dir, instrumented=True, passtiming=True) if pass_dir else None
    return render(lat, sy, pt)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Collect and report benchmark evidence with checks.")
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("collect", help="run every arm once per repetition and keep the raw evidence")
    c.add_argument("plan", help="plan JSON naming the binary and argv of each arm")
    c.add_argument("--plan-sha256", metavar="HEX",
                   help="required: the SHA-256 of the plan you reviewed; collect refuses unless the plan's bytes hash to it")
    c.add_argument("--out", required=True,
                   help="fresh, private directory for the evidence; shared directories are refused")
    c.add_argument("--reps", type=int, required=True, help=f"repetitions, {MIN_REPS} to {MAX_REPS}")
    c.add_argument("--strace", action="store_true", help="collect syscall counts instead of latency")
    c.add_argument("--passtiming", action="store_true",
                   help="collect per-pass durations; sets NETDOC_WATCH_PASS_TIMES=1 (plan arms need passes)")
    r = sub.add_parser("report", help="verify a collected directory and print Markdown tables")
    r.add_argument("dir", help="latency directory from collect")
    r.add_argument("--syscalls", metavar="DIR", help="--strace directory from the same SHA and binary")
    r.add_argument("--passtiming-dir", dest="pass_dir", metavar="DIR",
                   help="--passtiming directory from the same SHA and binary")
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            print(f"collected: {collect(args.plan, args.out, args.reps, strace=args.strace, repo='.', passtiming=args.passtiming, plan_sha256=args.plan_sha256)}")
        else:
            sys.stdout.write(report(args.dir, args.syscalls, args.pass_dir))
    except (EvidenceError, OSError, subprocess.CalledProcessError) as err:
        print(f"bench_evidence: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
