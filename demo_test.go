package main

import (
	"cmp"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The README's hero GIF is recorded by .github/workflows/demo.yml from
// hero.tape. These tests hold the parts of that arrangement that break
// silently: a recording is still produced when the tape has drifted off the
// program, and recording must never publish tracked media.

type demoWorkflowStep struct {
	Name            string            `yaml:"name"`
	Uses            string            `yaml:"uses"`
	If              string            `yaml:"if"`
	Run             string            `yaml:"run"`
	With            map[string]string `yaml:"with"`
	Env             map[string]string `yaml:"env"`
	ContinueOnError bool              `yaml:"continue-on-error"`
}

type demoWorkflowJob struct {
	If              string             `yaml:"if"`
	Needs           []string           `yaml:"needs"`
	Permissions     map[string]string  `yaml:"permissions"`
	Steps           []demoWorkflowStep `yaml:"steps"`
	ContinueOnError bool               `yaml:"continue-on-error"`
}

type demoWorkflowConfig struct {
	On          map[string]yaml.Node `yaml:"on"`
	Permissions map[string]string    `yaml:"permissions"`
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress *bool  `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Jobs map[string]demoWorkflowJob `yaml:"jobs"`
}

func parseDemoWorkflow(t *testing.T) demoWorkflowConfig {
	t.Helper()
	var workflow demoWorkflowConfig
	if err := yaml.Unmarshal([]byte(demoWorkflow(t)), &workflow); err != nil {
		t.Fatalf("demo.yml is not valid YAML: %v", err)
	}
	return workflow
}

func demoWorkflow(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(".github/workflows/demo.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// demoSteps is the workflow with its commentary removed, for the checks that
// ask what the workflow does rather than what it says.
func demoSteps(t *testing.T) string {
	t.Helper()
	var kept []string
	for _, line := range strings.Split(demoWorkflow(t), "\n") {
		code, _, _ := strings.Cut(line, "#")
		if strings.TrimSpace(code) != "" {
			kept = append(kept, code)
		}
	}
	return strings.Join(kept, "\n")
}

func heroSteps(t *testing.T) string {
	t.Helper()
	tape, err := os.ReadFile("hero.tape")
	if err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, line := range strings.Split(string(tape), "\n") {
		code, _, _ := strings.Cut(line, "#")
		if strings.TrimSpace(code) != "" {
			steps = append(steps, code)
		}
	}
	return strings.Join(steps, "\n")
}

// VHS, ttyd and ffmpeg are the action's job. Installing any of them here would
// mean a second, unpinned toolchain deciding what the recording looks like.
func TestDemoWorkflowRecordsThroughTheOfficialVHSAction(t *testing.T) {
	workflow := demoWorkflow(t)

	if !strings.Contains(workflow, "uses: charmbracelet/vhs-action@") {
		t.Error("demo.yml does not use charmbracelet/vhs-action; nothing records the tape through the official action")
	}
	if !strings.Contains(workflow, "path: hero.tape") {
		t.Error("demo.yml does not hand hero.tape to the action")
	}
	if !strings.Contains(workflow, "uses: actions/upload-artifact@") {
		t.Error("demo.yml does not upload the generated hero GIF")
	}
	// The tape names its own output, and the workflow checks that file. If
	// the tape's Output line moves, the check is watching a stale path.
	tape, err := os.ReadFile("hero.tape")
	if err != nil {
		t.Fatal(err)
	}
	output := regexp.MustCompile(`(?m)^Output\s+(\S+)`).FindSubmatch(tape)
	if output == nil {
		t.Fatal("hero.tape has no Output line")
	}
	if !strings.Contains(workflow, string(output[1])) {
		t.Errorf("hero.tape records to %q, which demo.yml never verifies or uploads", output[1])
	}

	// The dimensions the workflow asserts are copied out of the tape, so a
	// tape resize has to be made deliberately in both places rather than
	// turning the check red on the next unrelated commit.
	for _, set := range []string{"Width", "Height"} {
		m := regexp.MustCompile(`(?m)^Set\s+` + set + `\s+(\d+)`).FindSubmatch(tape)
		if m == nil {
			t.Fatalf("hero.tape does not Set %s", set)
		}
		if !strings.Contains(workflow, `"`+string(m[1])+`"`) {
			t.Errorf("hero.tape sets %s %s, which demo.yml does not check for", set, m[1])
		}
	}
}

// demoAptPackages is every package the workflow installs with apt, in the order
// the workflow names them. Flags are not packages.
func demoAptPackages(t *testing.T) []string {
	t.Helper()
	var pkgs []string
	for _, line := range strings.Split(demoSteps(t), "\n") {
		_, args, ok := strings.Cut(line, "apt-get install")
		if !ok {
			continue
		}
		for _, field := range strings.Fields(args) {
			if !strings.HasPrefix(field, "-") {
				pkgs = append(pkgs, field)
			}
		}
	}
	return pkgs
}

func TestHeroRecordingRunsNetworkDoctorDirectly(t *testing.T) {
	recording := heroSteps(t)
	if !strings.Contains(recording, `Type "netdoc printer.invalid"`) {
		t.Error("hero.tape does not visibly invoke netdoc printer.invalid")
	}
	for _, forbidden := range []string{"netdoc-sim", "nsenter", "netdoc()", `$PWD/netdoc`, "has no A/AAAA", "Fix:", "Next:"} {
		if strings.Contains(recording, forbidden) {
			t.Errorf("hero.tape executable steps contain %q; the recording must run netdoc directly without injected results", forbidden)
		}
	}
}

// VHS gives the recorded command a real xterm-256color pseudo-terminal, but
// inherits NO_COLOR locally and CI on GitHub-hosted runners. termenv treats
// either as an instruction to return its uncolored profile before inspecting
// the TTY, so the tape clears only those inherited policy flags.
func TestHeroRecordingUsesItsColorCapableTerminal(t *testing.T) {
	recording := heroSteps(t)
	for _, env := range []string{`Env NO_COLOR ""`, `Env CI ""`} {
		if !strings.Contains(recording, env) {
			t.Errorf("hero.tape lacks %q; termenv will disable color in a supported recording environment", env)
		}
	}
	for _, forced := range []string{"CLICOLOR_FORCE", "FORCE_COLOR"} {
		if strings.Contains(recording, forced) {
			t.Errorf("hero.tape contains %q; advertise the pseudo-terminal's real capability instead of forcing color", forced)
		}
	}
}

// The recorder belongs to the action, which installs the pinned VHS binary
// along with ttyd, ffmpeg and the fonts it renders with. A second copy
// installed here would be unpinned, and whichever one won the PATH would decide
// what the recording looks like.
func TestDemoWorkflowLeavesTheRecorderToTheAction(t *testing.T) {
	for _, pkg := range demoAptPackages(t) {
		if slices.Contains([]string{"vhs", "ttyd", "ffmpeg", "fontconfig"}, pkg) {
			t.Errorf("demo.yml apt-installs %q, which charmbracelet/vhs-action already provides", pkg)
		}
		if strings.HasPrefix(pkg, "fonts-") {
			t.Errorf("demo.yml apt-installs the font package %q; the action installs the fonts VHS renders with", pkg)
		}
	}
	// Not every install is an apt install: what this workflow replaced fetched
	// a release archive and piped an installer into a shell.
	steps := demoSteps(t)
	for _, vector := range []string{"curl -", "wget ", "install-fonts"} {
		if strings.Contains(steps, vector) {
			t.Errorf("demo.yml uses %q; VHS, ttyd, ffmpeg and the fonts are the action's to install", vector)
		}
	}
}

// Same supply-chain rule the other workflows follow, plus one of its own: the
// VHS binary is a version too, and `latest` would let an upstream release
// change the recording with nothing in this repository to point at.
func TestDemoWorkflowPinsItsActionsAndItsVHS(t *testing.T) {
	workflow := demoWorkflow(t)

	uses := regexp.MustCompile(`uses: (\S+)@(\S+)`).FindAllStringSubmatch(workflow, -1)
	if len(uses) < 3 {
		t.Fatalf("found %d action uses in demo.yml; the test is not reaching the workflow", len(uses))
	}
	sha := regexp.MustCompile(`^[0-9a-f]{40}$`)
	for _, m := range uses {
		if !sha.MatchString(m[2]) {
			t.Errorf("demo.yml uses %q, which is not pinned to a commit SHA", m[0])
		}
	}

	version := regexp.MustCompile(`(?m)^\s+version: (\S+)`).FindStringSubmatch(workflow)
	if version == nil {
		t.Fatal("demo.yml never pins a VHS version, so the action installs `latest`")
	}
	if version[1] == "latest" {
		t.Error("demo.yml pins VHS to `latest`; an upstream release would change the recording on its own")
	}
}

func TestDemoWorkflowIsArtifactOnly(t *testing.T) {
	workflow := parseDemoWorkflow(t)

	if len(workflow.On) != 2 {
		t.Errorf("demo.yml triggers on %v, want only push and workflow_dispatch", workflow.On)
	}
	if _, ok := workflow.On["workflow_dispatch"]; !ok {
		t.Error("demo.yml cannot be triggered by hand")
	}
	push, ok := workflow.On["push"]
	if !ok {
		t.Fatal("demo.yml does not run on pushes")
	}
	var pushFilter struct {
		Tags        []string `yaml:"tags"`
		Branches    []string `yaml:"branches"`
		Paths       []string `yaml:"paths"`
		PathsIgnore []string `yaml:"paths-ignore"`
	}
	if err := push.Decode(&pushFilter); err != nil {
		t.Fatalf("decode push trigger: %v", err)
	}
	if !slices.Equal(pushFilter.Tags, []string{"v[0-9]+.[0-9]+.[0-9]+"}) || len(pushFilter.Branches) != 0 || len(pushFilter.Paths) != 0 || len(pushFilter.PathsIgnore) != 0 {
		t.Errorf("demo.yml push filter = tags %q, branches %q, paths %q, paths-ignore %q; want every release tag", pushFilter.Tags, pushFilter.Branches, pushFilter.Paths, pushFilter.PathsIgnore)
	}
	if !maps.Equal(workflow.Permissions, map[string]string{"contents": "read"}) {
		t.Errorf("demo.yml permissions = %v, want only contents: read", workflow.Permissions)
	}
	if !strings.Contains(workflow.Concurrency.Group, "${{ github.ref }}") || workflow.Concurrency.CancelInProgress == nil || !*workflow.Concurrency.CancelInProgress {
		t.Errorf("demo.yml concurrency = group %q, cancel-in-progress %v; newer runs for the same ref must cancel obsolete ones", workflow.Concurrency.Group, workflow.Concurrency.CancelInProgress)
	}

	record, ok := workflow.Jobs["hero"]
	if len(workflow.Jobs) != 1 || !ok {
		t.Fatal("demo.yml must have only the read-only recording job")
	}
	if record.If != "" || len(record.Needs) != 0 || record.ContinueOnError {
		t.Error("recording must run unconditionally and fail on validation errors")
	}
	if len(record.Permissions) != 0 && !maps.Equal(record.Permissions, map[string]string{"contents": "read"}) {
		t.Errorf("recording permissions = %v, want inherited or explicit contents: read", record.Permissions)
	}
	checkouts := 0
	for _, step := range record.Steps {
		label := cmp.Or(step.Name, step.Uses)
		if step.If != "" || step.ContinueOnError {
			t.Errorf("recording step %q must require all previous steps to succeed", label)
		}
		if strings.Contains(step.Run, "git commit") || strings.Contains(step.Run, "git push") {
			t.Errorf("recording step %q must not commit or push", label)
		}
		if !strings.HasPrefix(step.Uses, "actions/checkout@") {
			continue
		}
		checkouts++
		if step.With["token"] != "" || step.With["persist-credentials"] != "false" {
			t.Error("recording must not use a custom token or persist credentials")
		}
	}
	if checkouts != 1 {
		t.Errorf("recording uses %d checkouts, want one", checkouts)
	}
	if strings.Contains(demoSteps(t), "secrets.") {
		t.Error("demo workflow must not use external secrets")
	}
}

func TestDemoWorkflowValidatesDerivativesBeforeUpload(t *testing.T) {
	workflow := parseDemoWorkflow(t)
	built, cleared, recorded, verified, converted, uploaded := -1, -1, -1, -1, -1, -1
	for i, step := range workflow.Jobs["hero"].Steps {
		if step.Name == "Build Network Doctor" {
			built = i
			if step.Run != "go build -o netdoc ." || step.Env["CGO_ENABLED"] != "0" {
				t.Error("recording must build the release-shaped Network Doctor binary")
			}
		}
		if step.Name == "Clear checked-in demo outputs" {
			cleared = i
			if step.If != "" || step.ContinueOnError || step.Run != "rm -f -- assets/hero.gif assets/hero.mp4 assets/hero-poster.png site/assets/hero-poster.webp" {
				t.Fatal("recording must remove every old output before starting")
			}
		}
		if strings.HasPrefix(step.Uses, "charmbracelet/vhs-action@") {
			recorded = i
			if step.With["path"] != "hero.tape" {
				t.Error("recording must use hero.tape")
			}
		}
		if step.Name == "Verify the recording" {
			verified = i
			for _, check := range []string{"ffprobe", "-count_frames", `test "${recording[0]}" = "1870"`, `test "${recording[1]}" = "1088"`, `test "${recording[2]}" -ge 100`} {
				if !strings.Contains(step.Run, check) {
					t.Errorf("recording validation lacks %q", check)
				}
			}
		}
		if strings.Contains(step.Run, "python3 .github/scripts/demo_media.py") {
			converted = i
			if step.If != "" || step.ContinueOnError {
				t.Fatal("media conversion must run before every upload")
			}
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			uploaded = i
			if step.With["name"] != "hero-media" || !slices.Equal(strings.Fields(step.With["path"]), []string{"assets/hero.gif", "assets/hero.mp4", "assets/hero-poster.png", "site/assets/hero-poster.webp"}) || step.With["if-no-files-found"] != "error" {
				t.Error("artifact must contain exactly all four media files and reject missing files")
			}
		}
	}
	if built < 0 || built >= cleared || cleared >= recorded || recorded >= verified || verified >= converted || converted >= uploaded {
		t.Fatal("recording must build, clear old outputs, record, verify the GIF, generate and validate derivatives, then upload")
	}

}

func TestDemoMediaValidator(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("Python 3 is not installed; demo workflow runs these offline checks too")
	}
	out, err := exec.Command("python3", "-B", "-m", "unittest", "discover", "-s", ".github/scripts", "-p", "test_demo_media.py").CombinedOutput()
	if err != nil {
		t.Fatalf("demo media validation tests: %v\n%s", err, out)
	}
}
