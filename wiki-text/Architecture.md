# Architecture

<picture><img src="https://raw.githubusercontent.com/heymaikol/network-doctor/main/site/assets/code-flow.svg" width="368" height="356" alt="Five steps: read the target, run the checks side by side, collect evidence, make one diagnosis, show it on the screen or as JSON."></picture>

Read from the code on `main`, not from a plan. Where it is awkward, it says so.

## More

<details markdown="1">
<summary><h3><a id="package-layering" name="package-layering">Packages, and who may use whom</a></h3></summary>

Internal package dependencies point **down** only. These examples show how
the two binaries keep their responsibilities separate:

| Layer | Examples | Role |
|---|---|---|
| 0 | `internal/textsafe`, `internal/report` | Shared foundations. |
| 1 | `internal/diagnostic` | Network semantics, without terminal rendering. |
| 2 | `internal/simulation` | Virtual networks, hunts, and challenges. |
| 3 | `internal/ui` | Terminal interaction and rendering. |
| 4 | `internal/app` | Connects the command modes and builds reports. |

The UI and simulator do not depend on each other. The diagnostic package does
not import the JSON report shape.

Two consequences worth stating plainly:

- **`internal/diagnostic` must never import `internal/ui`.** Network semantics go
  in `diagnostic`; interaction and rendering go in `ui`. This is what lets the
  simulator run the diagnosis engine without a terminal.
- **`internal/simulation` never links into `netdoc`.** The simulator command is
  `cmd/netdoc-sim`. The simulator is a second binary, not a second product.

This is not a convention, it is enforced. `architecture_test.go` in the
repository root parses the imports of every production file under `internal/` and
fails the build if any edge points sideways or up, or if a package appears that
has no declared layer. A transitive violation is caught too, because every direct
edge is checked.

</details>

<details markdown="1">
<summary><h3><a id="flow-1-probes--evidence--diagnosis" name="flow-1-probes--evidence--diagnosis">From a check to a diagnosis</a></h3></summary>

This is the core of `netdoc`, and it is genuinely this simple.

**1. Parse.** `ParseTarget` has two independent axes: the **port** (explicit
`:port` beats a scheme default beats 443) and the **protocol rows** (an explicit
`http`/`https`/`ssh`/`smtp` scheme wins; otherwise it is inferred from the port).
Hosts are validated against a strict allowlist. This is the first trust boundary
and it is fuzz-tested (`FuzzParseTarget`).

**2. Build.** `BuildProbesFromSources` assembles a DAG of `Probe` values. A
`Probe` is deliberately small:

```go
type Probe struct {
    ID   ProbeID
    Name string
    Deps []ProbeID
    Run  func(ctx context.Context, deps map[ProbeID]ProbeResult) ProbeResult
}
```

Which nodes exist depends on the target's protocol, and on whether a
second-opinion resolver is configured, and `--public-dns ""` omits that node
entirely rather than emitting a skipped row.

**3. Select.** `--check` / `--skip` filter the DAG. `--check` keeps the requested
IDs *plus their prerequisite closure*; `--skip` removes IDs and anything left
without a prerequisite. Validation happens before any probe runs, and rejects
unknown IDs with exit 2.

**4. Run.** `RunAll` is a fixpoint scheduler. Every probe whose dependencies all
have results starts immediately, in its own goroutine, under its own timeout
child context. A probe receives an **immutable snapshot** of just its
dependencies' outputs, never the live results map. A failed or skipped
dependency records `SkipPrereq` synchronously, so a chain of doomed probes
resolves without ever spawning a goroutine.

The interactive path schedules probes from the UI. The simulator normally
runs the real binary; its optional lab path also calls `RunAll` directly.

**5. The evidence.** The result of the whole DAG is `map[ProbeID]ProbeResult`.
`ProbeResult` carries the typed facts (status, an optional stable `Cause`,
addresses, the selected IP, source address and interface, per-address attempts,
per-family connectivity, captive-portal evidence, duration) plus derived human
text (`Detail`, `Fix`). **The human text is never parsed back.** Everything
downstream reads the typed fields.

Every probe's human-readable fields pass through `internal/textsafe` on the way
out, so a hostile server's banner cannot inject terminal escapes into your
terminal.

**6. Diagnose.** `Interpret(target, order, results)` returns a structured
diagnosis with the summary, verdict, and supporting findings. It does not run probes. It has
two modes: a truth table over egress/DNS/proxy state for generic runs, and a walk
up the protocol stack (DNS → TCP → TLS → HTTP → banner) reporting the first rung
that broke for targeted runs. Case order is significant and commented as such,
because several cases overlap.

**7. Render.** `internal/ui` draws rows; `internal/app` builds a report from the
same results into `internal/report`'s stable JSON shape. Both read the same typed
results, and there is no second diagnosis path.

</details>

<details markdown="1">
<summary><h3><a id="flow-2-the-simulator-pipeline" name="flow-2-the-simulator-pipeline">How the simulator works</a></h3></summary>

`netdoc-sim` inverts the problem. Instead of observing an unknown network, it
*builds* a network whose fault is known by construction, then grades `netdoc`'s
diagnosis against that.

The simulator validates the YAML before creating namespaces. It then prepares
the environment and applies the initial faults before starting the test clock.
Timed faults can run alongside tests. Each ordinary test compares the diagnosis
with its scenario expectations. The simulator stops the fault scheduler before
collecting final evidence or tearing the environment down.

The structure that makes this trustworthy:

**The launcher holds no privilege.** It re-executes a *director* inside a new
user, network, and mount namespace, with the caller's uid mapped to root **only
there**. The director can create bridges, veth pairs, routes, nftables rules,
qdiscs, and low-port listeners inside its own namespaces; the kernel gives it no
authority over the host network. No root, no sudo, no setuid helper.

**`netdoc` runs unmodified.** The simulator `nsenter`s into the selected client
node and runs the real binary. It does not reimplement probes or verdict logic,
and the process is not handed any token telling it a simulation is happening.

**Evidence is read from the kernel, not from the YAML.** Routes, neighbour state,
nftables counters, and route tables are read back from inside the node *after*
the probes ran. Reachability is measured by the node holder making its own dials
from inside its own namespace.

**Scoring does not use the diagnosis to establish what happened.** Hunts and
Challenge Mode establish the observed result from independent simulator
observations. The diagnosis can disagree with that result; it cannot determine
it. The report may also include diagnostic timing as supplementary context.

**Teardown is structural, not best-effort.** Node processes carry
`PDEATHSIG=SIGKILL`; when the owning process exits, the kernel reclaims their
namespaces and network objects. Nothing is registered under `/run/netns` or
`/etc/netns`. The cleanup defer is registered so that it runs even on panic or
cancellation, under a detached context with its own deadline.

</details>

<details markdown="1">
<summary><h3><a id="flow-3-hunt-challenge-and-the-oracle" name="flow-3-hunt-challenge-and-the-oracle">Hunts, challenges, and who decides</a></h3></summary>

Hunts and Challenge Mode are the same machinery with different contestants.

A Hunt uses a seed to repeatably mutate a base scenario, then runs it through
the ordinary simulator.

The oracle keeps two halves rigidly apart, and this separation is the thing to
understand:

- **`observed`** reads simulator evidence and derived simulator truth **only**,
  never the diagnosis. A mutation that was generated or applied establishes
  nothing on its own; only the certificate a client actually refused, the CONNECT
  a proxy actually declined, the kernel counter that actually matched a packet,
  or the client's own dial of a controlled endpoint does.
- **`recognized`** reads one diagnosis **only**, never simulator evidence.

Recognition is expressed over `netdoc`'s stable *cause vocabulary* and its
structured per-family verdicts, **not** over probe IDs. That is deliberate: a
probe that is renamed, split, or merged without changing what the user is told
leaves the oracle correct.

Challenge Mode adds a person as a second contestant on the `recognized` side, and
adds an eligibility contract deciding which conditions may be set at all. Crucially,
*"Network Doctor already recognizes it"* is **not** part of that contract: a
condition `netdoc` has no vocabulary for is still eligible, and scores as a loss
for `netdoc` rather than being excluded.

The full contract, the four eligibility tests, the evidence predicates, and the
scoring rules are documented authoritatively in
[`docs/simulation.md`](https://github.com/heymaikol/network-doctor/blob/main/docs/simulation.md#the-challenge-contract),
next to the code that implements them. [Hunts and Triage](Hunts-and-Triage) and
[Challenge Mode](Challenge-Mode) explain them conceptually.

</details>

<details markdown="1">
<summary><h3><a id="cross-cutting-design-rules" name="cross-cutting-design-rules">Rules for all code</a></h3></summary>

These hold everywhere and are worth knowing before you write a patch.

**Unprivileged, always.** No probe needs root. No code path escalates privilege
or rewrites configuration. The path-MTU check and the LAN map both use ordinary
sockets.

**Bounded, always.** Every probe has a timeout. Every tool job is cancellable and
its output is capped. Every simulation has setup, cleanup, and evidence deadlines.

**Argument slices, never shell strings.** External commands are built as `[]string`
and executed directly. Scenario values never become shell strings either; the
backend constructs argument slices from validated logical names and addresses.
Scenario authors cannot supply kernel interface names, commands, executable
paths, arbitrary proxy URLs, certificate paths, qdisc handles, or raw firewall
expressions.

**Sanitise everything external.** `internal/textsafe` cleans remote and
subprocess text before it reaches a terminal or a report. It is fuzz-tested
(`FuzzSanitize`), and changing it requires running that fuzz target.

**OS behaviour lives in build-tagged or platform-suffixed files.** All probes, the
diagnosis engine, and the TUI are pure Go and identical across Linux, macOS, and
Windows. Platform-specific garnish (default gateway, Wi-Fi SSID, socket send
queue, OEM code page decoding) is isolated, and degrades to empty rather than
failing the probe when unavailable. Release builds are `CGO_ENABLED=0`, with no cgo.

</details>

<a id="where-next" name="where-next">Next:</a> [Development and Contributing](Development-and-Contributing) · [Hunts and Triage](Hunts-and-Triage) · [How it works](How-Network-Doctor-Works)
