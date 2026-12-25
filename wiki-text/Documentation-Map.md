# Documentation Map

| You want to | Read |
| --- | --- |
| Run it for the first time | [Getting Started](Getting-Started) |
| Understand a result | [Understanding Your Diagnosis](Understanding-Your-Diagnosis) |
| Repair a connection | [Troubleshooting and FAQ](Troubleshooting-and-FAQ) |
| Look up a command or flag | [Reference](https://networkdoctor.dev/docs/reference/#usage-details) |
| Change a text | [Where to put it](#adding-documentation-which-surface) |

## For people who write

<details markdown="1">
<summary><h3><a id="the-rule" name="the-rule">The rule</a></h3></summary>

> **If correctness depends on the documentation changing in the same commit as
> the code, the authoritative version stays in the repository.**

Everything else follows. The wiki may *explain* a concept and link to the
authoritative source; it must not become a second exhaustive copy that can drift
without anything noticing.

The failure mode this prevents is specific and easy to reach: a wiki page that
lists every flag, gets edited through the web UI six months later by someone who
did not touch the code, and quietly disagrees with the binary. Nothing tests a
wiki page. That is the whole reason the boundary is drawn where it is.

</details>

<details markdown="1">
<summary><h3><a id="what-is-authoritative-and-where" name="what-is-authoritative-and-where">What is right when two texts differ?</a></h3></summary>

| Material | Lives in | Why |
|---|---|---|
| Exact `netdoc` flags, defaults, target grammar | `netdoc --help`, `packaging/netdoc.1` | Generated from the flag set; the man page ships with the package |
| Exact `netdoc-sim` commands, flags, exit codes | `netdoc-sim help`, `packaging/netdoc-sim.1`, `packaging/completions/*` | **Tested for exact agreement with the real command** |
| Install commands per platform | [Installation details](https://networkdoctor.dev/docs/installation/) | Changes with releases and packaging |
| Probe behavior, JSON output, verdicts, and exit codes | [Technical reference](https://networkdoctor.dev/docs/reference/) | Changes with the probe implementations |
| The validation gate | [The complete gate](https://networkdoctor.dev/docs/validation/#the-complete-gate) | Lists the checks and required tool versions |
| Package layering rules, PR expectations | `CONTRIBUTING.md` | Ships in tagged releases and offline source trees |
| Simulator setup, scenario schema, fault semantics, evidence fields, campaigns, hunts, triage, the challenge contract | `docs/simulation.md` | Every part of it changes with the code beside it |
| Scenario inventory | `netdoc-sim scenarios` | A hand-written list is a list that goes stale |
| Starter packs, authored cases, answer vocabulary | `netdoc-sim starters` / `authored` / the in-session menu | Same reason |
| Fixed probe endpoints | `internal/diagnostic` + the scenario aliases that claim them | Drift is caught by the [`healthy` canary](Simulator-Overview#the-healthy-canary) |
| Package layering | `architecture_test.go` | Enforced, not described |
| Vulnerability reporting | `SECURITY.md` | Must be present in every checkout |

</details>

<details markdown="1">
<summary><h3><a id="what-this-wiki-owns" name="what-this-wiki-owns">What belongs in this wiki?</a></h3></summary>

Explanation, orientation, and worked reasoning:

- **Why** the probe graph has independent branches, and what each split buys.
- **How to read** a verdict and turn it into a next action.
- **Conceptual architecture**: package boundaries and the two data flows.
- **Conceptual walkthroughs** of Challenge Mode, hunts, and triage.
- **Troubleshooting and FAQ**: behaviour that surprises people.
- **Navigation** to the authoritative sources above.

Where a page states a technical fact, it states it as *understanding* rather than
as a specification, and points at the tested source for the exact values.

</details>

<details markdown="1">
<summary><h3><a id="deliberate-non-duplications" name="deliberate-non-duplications">What is not repeated here,</a> <a id="why-nothing-was-moved-out-of-the-repository" name="why-nothing-was-moved-out-of-the-repository">and why</a></h3></summary>

Exact lists stay beside the code: tests compare them with the program, and every release carries its own copy. This wiki has only one version, the newest.

| You want | Ask |
|---|---|
| Flags | `netdoc --help`, `netdoc-sim help` |
| Scenarios | `netdoc-sim scenarios` |
| Challenge ids | `netdoc-sim challenge`, `netdoc-sim authored` |
| Install commands | [Installation](https://networkdoctor.dev/docs/installation/) |
| All exit codes | [`netdoc`](https://networkdoctor.dev/docs/reference/#exit-codes), [`netdoc-sim`](https://github.com/heymaikol/network-doctor/blob/main/packaging/netdoc-sim.1) |

The answers of Challenge Mode are left out so that nothing is given away.

</details>

<details markdown="1">
<summary><h3><a id="adding-documentation-which-surface" name="adding-documentation-which-surface">Where do I put a new text?</a></h3></summary>

- **Flags, defaults, and exit codes:** update CLI help, the man page, and completions.
- **Other details that change with the code:** use `docs/simulation.md` for
  simulator internals and the README for other project reference.
- **Explanation, orientation, and worked examples:** use this wiki.
- **A detail needed only to understand the implementation:** explain it beside the code.

One extra rule for the simulator: adding a `netdoc-sim` flag or command means
updating the man page **and all three completion files** in the same commit.
`TestShippedSurfacesDeclareExactlyTheRealCommands` and its per-flag sibling will
fail the build otherwise, which is the mechanism working, not an obstacle.

</details>

<details markdown="1">
<summary><h3><a id="keeping-this-wiki-honest" name="keeping-this-wiki-honest">How this wiki stays correct</a></h3></summary>

No test reads this wiki, so:

1. **Link, do not copy.** Every exact value is one click from its tested source.
2. **Write what stays true.** "The row never falls back to port 53" stays. "The timeout is 4 seconds" does not.
3. <a id="quoting-what-netdoc-prints" name="quoting-what-netdoc-prints">**Do not quote whole sentences of `netdoc`.**</a> They change. Say what they mean.

If this wiki and the repository disagree, **the repository is right.** Please open an issue.

</details>

<a id="where-next" name="where-next">Next:</a> [Development and Contributing](Development-and-Contributing) · [Architecture](Architecture)
