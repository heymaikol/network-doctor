package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The Zsh completion decides what a positional argument means from the flags
// already on the line, and the bracket-balance check in packaging_test.go
// cannot see that decision: it passes whether _netdoc_wants_snapshots is wired
// correctly, wired backwards, or never reached at all.
//
// These tests drive a real zsh instead. The shell runs completion on a
// prepared line under a pseudo-terminal, and the test reads the match list it
// prints back, so what is pinned is the behaviour a user gets rather than the
// shape of the file.
//
// zsh is not a build dependency, so the test skips when it is absent. It is
// present on the Linux and macOS runners this repository builds on.

// zshProbe runs completion for cmdline in dir and returns everything zsh
// printed in response to the Tab.
//
// It uses zsh's own zpty module, which is how zsh's test suite drives
// completion: the completion system needs a terminal and a zle context, and
// neither exists when a script merely sources the file.
const zshProbe = `
emulate -L zsh
zmodload zsh/zpty || exit 77
compdir=$1; shift
zpty -b Z zsh -f
trap 'zpty -d Z' EXIT
zpty -w Z 'PROMPT="RDY>"'
zpty -w Z "fpath=($compdir \$fpath)"
zpty -w Z 'autoload -Uz compinit; compinit -u -D'
zpty -w Z 'setopt NO_BEEP NO_ALWAYS_LAST_PROMPT AUTO_LIST NO_LIST_AMBIGUOUS'
zpty -w Z 'zstyle ":completion:*" completer _complete'
zpty -w Z 'zstyle ":completion:*" menu no'
zpty -w Z 'zstyle ":completion:*" format ""'
# Split marker literals so the shell's command echo cannot satisfy the wait.
# Use a private escape sequence, not Ctrl-T (the macOS terminal status key).
zpty -w Z 'end_probe() { zle -M "__ND_""COMPLETE__"; }; zle -N end_probe; bindkey "\e[99~" end_probe'
zpty -w Z 'print -r -- "__ND_""READY__"'
read_until() {
  local marker=$1 chunk buf=""
  local -i i
  for (( i = 0; i < 250; i++ )); do
    if zpty -r -t Z chunk 2>/dev/null; then
      buf+=$chunk
      if [[ $buf == *"$marker"* ]]; then
        print -rn -- "${buf%%$marker*}"
        return
      fi
    fi
    sleep 0.02
  done
  print -u2 -r -- "zsh probe timed out waiting for $marker: $buf"
  return 1
}
read_until __ND_READY__ >/dev/null || exit 1
# Discard the prompt and typed text before capturing Tab's response.
zpty -n -w Z "$*"$'\e[99~'
read_until __ND_COMPLETE__ >/dev/null || exit 1
zpty -n -w Z $'\t\e[99~'
read_until __ND_COMPLETE__ || exit 1
`

var zshEscape = regexp.MustCompile("\x1b" + `\[[0-9?]*[a-zA-Z]`)

// completionMatches types cmdline into a real zsh, presses Tab, and returns
// the resulting screen with escape sequences removed.
func completionMatches(t *testing.T, dir, cmdline string) string {
	t.Helper()

	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skipf("zsh not installed: %v", err)
	}

	probe := filepath.Join(t.TempDir(), "probe.zsh")
	if err := os.WriteFile(probe, []byte(zshProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	completions, err := filepath.Abs(filepath.Join("packaging", "completions"))
	if err != nil {
		t.Fatal(err)
	}

	// compinit reads the completion by the name it is installed under.
	linked := filepath.Join(t.TempDir(), "_netdoc")
	//nolint:gosec // G304: the path is this repository's own completion file, joined from constants.
	source, err := os.ReadFile(filepath.Join(completions, "netdoc.zsh"))
	if err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // G703: linked is under the test's own TempDir, not caller input.
	if err := os.WriteFile(linked, source, 0o600); err != nil {
		t.Fatal(err)
	}

	//nolint:gosec // G204: the binary is zsh from PATH and the arguments are test-owned paths and lines.
	cmd := exec.Command(zsh, probe, filepath.Dir(linked), cmdline)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 77 {
			t.Skip("this zsh has no zpty module")
		}
		t.Fatalf("zsh probe failed: %v\n%s", err, out)
	}
	return zshEscape.ReplaceAllString(strings.ReplaceAll(string(out), "\r", "\n"), "")
}

// completionFixture is a directory holding one snapshot, one file that is not
// a snapshot, and a subdirectory, so "offered a file" and "offered nothing"
// are told apart by name rather than by counting.
func completionFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"alpha.ndoc", "beta.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestZshCompletionOffersWriteTopologyWithImportTunnels checks that --write-topology
// completes beside --import-tunnels in both spellings, and that --import-tunnels
// completes after --write-topology. The import writes a topology only with both
// flags, so each order must reach the other flag.
func TestZshCompletionOffersWriteTopologyWithImportTunnels(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("zpty needs a pseudo-terminal")
	}

	// zsh redraws only the text it inserts after what is already on the line, so a
	// completed --write-topology= shows on the screen as its tail, "topology=".
	cases := []struct {
		name string
		line string
		want string
	}{
		{
			name: "long write-topology after import-tunnels",
			line: "netdoc --import-tunnels manifest.json --write-",
			want: "topology=",
		},
		{
			name: "short write-topology after import-tunnels",
			line: "netdoc --import-tunnels manifest.json -write-",
			want: "topology=",
		},
		{
			name: "import-tunnels after write-topology",
			line: "netdoc --write-topology out.json --import-",
			want: "--import-tunnels",
		},
	}

	fixture := completionFixture(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := completionMatches(t, fixture, tc.line)
			if !strings.Contains(got, tc.want) {
				t.Errorf("%q offered no %s\n%s", tc.line, tc.want, got)
			}
		})
	}
}

// After --update-check, the companion options the command accepts must still be
// offered, and the options it refuses must not be.
func TestZshCompletionKeepsCompanionsAfterUpdateCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("zpty needs a pseudo-terminal")
	}
	fixture := completionFixture(t)
	got := completionMatches(t, fixture, "netdoc --update-check --")
	for _, want := range []string{"--json", "--no-reference-egress", "--no-update-check"} {
		if !strings.Contains(got, want) {
			t.Errorf("after --update-check, %s was not offered\n%s", want, got)
		}
	}
	// Negative control: a refused option stays excluded.
	if strings.Contains(got, "--iface") {
		t.Errorf("after --update-check, --iface was offered although the command refuses it\n%s", got)
	}
}

func TestZshCompletionOffersSnapshotsOnlyWhereTheyAreRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("zpty needs a pseudo-terminal")
	}

	cases := []struct {
		name string
		line string
		// files is whether the local snapshot is offered as a match.
		files bool
		// flags is whether the option list is still reachable, which is the
		// behaviour an ordinary target had before snapshot completion existed.
		flags bool
	}{
		{
			name:  "compare takes two snapshots",
			line:  "netdoc --compare ",
			files: true,
		},
		{
			name: "compare takes a second snapshot",
			// Both arguments are snapshots, so the rest argument has to be
			// '*:snapshot:', not ':snapshot:'. beta.txt is the one typed and
			// alpha.ndoc the one looked for, because the captured screen holds
			// the echoed line too and a match already on it proves nothing.
			line:  "netdoc --compare beta.txt ",
			files: true,
		},
		{
			name:  "explain takes a topology file",
			line:  "netdoc --explain ",
			files: true,
		},
		{
			// The first positional is the topology file, so the second is the
			// destination, a target. Files must stop after one word. The
			// destination is still pending, so the flag list waits for it, as
			// it does for an ordinary target.
			name:  "explain takes no file for its destination",
			line:  "netdoc --explain beta.txt ",
			files: false,
		},
		{
			name:  "offline two-sided takes snapshots",
			line:  "netdoc --two-sided ",
			files: true,
		},
		{
			name:  "offline two-sided takes a second snapshot",
			line:  "netdoc --two-sided beta.txt ",
			files: true,
		},
		{
			name: "two-sided with via has a live side B",
			line: "netdoc --two-sided --via h1 ",
			// Side B is a host, not a file. Bash and Fish carry the same
			// condition; a file offered here would be wrong in all three.
			files: false,
		},
		{
			name: "two-sided with an attached via value has a live side B",
			line: "netdoc --two-sided --via=h1 ",
			// --via=h1 is the same run as --via h1, so it has to reach the
			// same answer: side B is a host, so no snapshot here. That
			// suppression is what this row pins, rather than the flag list.
			// The flags were only reachable while _arguments could not read
			// the attached value as the option and spent the positional on
			// it. The option spec now takes '=', so the attached form parses
			// like the separated form above and leaves the positional open,
			// and both forms offer neither a snapshot nor the flag list.
			files: false,
		},
		{
			name:  "two-sided with a single-dash attached via value has a live side B",
			line:  "netdoc --two-sided -via=h1 ",
			files: false,
		},
		{
			name: "an ordinary target is not a filename",
			line: "netdoc ",
			// Targets are hostnames, URLs and IP literals. None enumerable,
			// so the local directory is the wrong thing to offer.
			files: false,
		},
		{
			name: "flags stay reachable after an ordinary target",
			line: "netdoc example.com ",
			// The regression this test exists for. A '*:target:' rest
			// argument keeps consuming positionals, so once its action
			// declines to add matches there is nothing to fall back to and
			// the flag list disappears.
			files: false,
			flags: true,
		},
	}

	fixture := completionFixture(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := completionMatches(t, fixture, tc.line)
			if offered := strings.Contains(got, "alpha.ndoc"); offered != tc.files {
				t.Errorf("%q offered the local snapshot = %t, want %t\n%s", tc.line, offered, tc.files, got)
			}
			if offered := strings.Contains(got, "--json"); offered != tc.flags {
				t.Errorf("%q offered the flag list = %t, want %t\n%s", tc.line, offered, tc.flags, got)
			}
		})
	}
}

// zshListedOption matches one entry of zsh's match list, "NAME  -- description".
// Matching the bare name would also count a name that appears only in another
// option's description, such as --verify-ssh in "with --verify-ssh, ...".
var zshListedOption = regexp.MustCompile(`(?m)^\s*(-{1,2}[a-z][a-z-]*)\s+--\s`)

// TestZshCompletionKeepsVerifySSHBesideItsCompanions checks that the verification
// flags complete beside one another. Each companion excluded --verify-ssh, so typing
// any companion removed the mode flag from completion, and a companion's single-dash
// spelling stayed offered after its double-dash spelling was used.
func TestZshCompletionKeepsVerifySSHBesideItsCompanions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("zpty needs a pseudo-terminal")
	}

	cases := []struct {
		name string
		line string
		// listed must be offered and absent must not be. Each prefix still has at
		// least two candidates, so zsh lists them rather than completing one.
		listed []string
		absent []string
	}{
		{
			name:   "mode after a companion",
			line:   "netdoc --verify-user alice --verify-",
			listed: []string{"--verify-ssh", "--verify-auth"},
		},
		{
			name:   "mode after a key file flag",
			line:   "netdoc --verify-key /k/id --verify-",
			listed: []string{"--verify-ssh"},
		},
		{
			name:   "single-dash mode after a companion, which is itself used",
			line:   "netdoc --verify-user alice -verify-",
			listed: []string{"-verify-ssh"},
			absent: []string{"-verify-user"},
		},
		{
			name:   "companion after the mode",
			line:   "netdoc --verify-ssh --verify-",
			listed: []string{"--verify-user", "--verify-auth"},
		},
		{
			name:   "key file flag after a companion",
			line:   "netdoc --verify-user alice --verify-k",
			listed: []string{"--verify-key"},
		},
	}

	fixture := completionFixture(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := completionMatches(t, fixture, tc.line)
			names := map[string]bool{}
			for _, m := range zshListedOption.FindAllStringSubmatch(got, -1) {
				names[m[1]] = true
			}
			for _, want := range tc.listed {
				if !names[want] {
					t.Errorf("%q did not list %s\n%s", tc.line, want, got)
				}
			}
			for _, not := range tc.absent {
				if names[not] {
					t.Errorf("%q still listed %s\n%s", tc.line, not, got)
				}
			}
		})
	}
}
