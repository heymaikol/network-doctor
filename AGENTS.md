# Repository Guidelines

## Product Principle

Ease of use is how Network Doctor competes: it should be noticeably easier than other network troubleshooting tools. Less is more. Show, don't tell.

- Remove clicks, commands, decisions and reading. Make the next correct action obvious.
- Say what is wrong and what to do, in plain words. Keep raw output and advanced features one step away, not gone.
- A user-visible change names the friction it removes, with a before and after number (steps, time, lines read) where one can be measured. Never claim people understand something without asking people.

Security, accessibility, correctness and release safeguards are not friction.

## Build, Test, and Development Commands

Before considering an ordinary change complete, run `./scripts/check.sh`. Use
`./scripts/check.sh --race` when race testing is relevant to the change.

`scripts/check.sh` is the canonical fast local validation command. It does not
replace the exhaustive validation documented in `docs/validation.md`; run
additional checks there when they apply to the change. `scripts/check` remains a
thin wrapper that forwards to `scripts/check.sh` for older callers.

Before changing behavior, verify the reported issue against the current HEAD. Do not assume an audit finding, issue description, or suggested implementation is still accurate.

## Coding Style & Naming Conventions

Keep OS behavior in build-tagged or platform-suffixed files; pass `GOOS` into testable tables where practical. Preserve probe dependency graph + bounded timeouts. Prefer command argument slices over shell strings. Do not use em dashes anywhere. Rewrite naturally instead; `TestNoEmDashInTrackedTextFiles` fails the build on any that come back.

## Design Principles

**Less is more. Show, don't tell.** This holds for the TUI, the website, the README, the wiki, and the docs.

- Prefer a picture, diagram, symbol, or demonstration where it explains better than a paragraph.
- Make the essential recognizable at once. Reveal technical depth on request.
- Never remove useful information to look minimal, and never add graphics as decoration.
- The measure is greater understanding with less effort, not fewer words.

## Testing Guidelines

Real-socket tests must keep `integration` build tag, stay loopback-only. Ordinary tests deterministic + rootless.

After changing `internal/textsafe`, fuzz sanitizer: `go test -fuzz=FuzzSanitize -fuzztime=10s ./internal/textsafe`. After changing target parsing or the encrypted-DNS response verifier, fuzz it: `go test -fuzz=FuzzParseTarget -fuzztime=10s ./internal/diagnostic` or `go test -fuzz=FuzzEncryptedDNSResponseVerifier -fuzztime=10s ./internal/diagnostic`. After changing credential redaction in `internal/snapshot`, fuzz it: `go test -fuzz=FuzzCredentialValue -fuzztime=10s ./internal/snapshot`. After changing the Challenge Mode hunt generator, fuzz it: `go test -fuzz=FuzzGenerateHuntCase -fuzztime=10s ./internal/simulation`. `internal/ui/jobs_test.go` uses `GO_HELPER` subprocesses to verify process-group cancellation.

Runtime is an invariant too: `internal/diagnostic/budget_test.go` pins the probe graph's stage count, proves both executors overlap independent probes, and bounds a healthy in-memory run. Budgets there are derived from `DefaultProbeTimeout` and `attemptDelay`, not from measured wall clock; if one fails, look for a new dependency edge, a serialized executor, or a probe that waits out a deadline before widening it.

Diagnosis reasoning is also pinned against recorded evidence: `internal/diagnostic.ReplaySnapshot` recomputes a diagnosis from a stored `.ndoc` with no probes, and `testdata/field` holds the cases it is replayed against. See `testdata/field/README.md` before adding one.

## Cross-Platform Guidelines

`scripts/check.sh` compile-checks the supported targets and portability fallback.
Release builds use `CGO_ENABLED=0`; do not introduce cgo. Keep
`internal/diagnostic` independent of `internal/ui`: network semantics in
`diagnostic`, interaction + rendering in `ui`.

## Commit & Pull Request Guidelines

One behavior per commit. PRs explain user-visible effect, list validation commands, link issues, include screenshots or terminal captures for TUI layout changes. Call out platform-specific behavior + any untested OS explicitly.

Keep commit subjects short, simple, and imperative. Do not use Conventional Commit type or scope prefixes (for example, `Add Star History chart`, never `docs: add Star History chart`, `feat: ...`, or `fix: ...`). Do not add AI session links or metadata such as `Claude-Session` or a `Co-Authored-By` trailer. Keep `--help` on standard `fs.PrintDefaults` formatting. Preserve version injection through `-ldflags "-X main.version=..."` (local builds use `dev`). Release = tag commit already on `main`, push `vX.Y.Z`. GoReleaser publishes the GitHub release. The Homebrew formula is maintained in `Homebrew/homebrew-core`.

## Security & Configuration Tips

Keep probes unprivileged, time-bounded, safe for arbitrary host input. Sanitize external command output. Never interpolate targets into shell. No automatic privilege escalation or config rewrites.
