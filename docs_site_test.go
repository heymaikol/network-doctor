package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
	"gopkg.in/yaml.v3"
)

// The documentation site is published by GitHub Pages onto a custom domain.
// Nothing in the repository is told that address by GitHub, so several files
// hard-code it: the Jekyll config serves from it, cmd/docsite writes every
// internal link against it, and the package managers advertise it as the
// project's homepage. These tests state it once and hold all of them to it,
// because an address that is merely plausible produces a site of 404s that
// still deploys green.
//
// It used to be derived from the module path, which is what a project page
// under <owner>.github.io/<repo> is named after. A custom domain has nothing
// to do with the owner or the repository name, so deriving it is no longer
// possible and the canonical value lives here.
const (
	// docsSite is the documentation site, and the only address that is it.
	docsSite = "https://networkdoctor.dev/"
	// docsBaseURL is the path the site is served under. A domain root serves
	// from /, so there is no base path and every internal link starts there.
	docsBaseURL = ""
)

func siteConfig(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile("site/_config.yml")
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// The site is served from the root of its own domain. Getting url or baseurl
// wrong does not fail any build: it produces canonical tags, a sitemap, and
// asset paths that all point somewhere that does not exist.
func TestSiteIsConfiguredForItsCanonicalAddress(t *testing.T) {
	cfg := siteConfig(t)

	wantURL := strings.TrimSuffix(docsSite, "/")
	if got, _ := cfg["url"].(string); got != wantURL {
		t.Errorf("site/_config.yml url is %q, want %q", got, wantURL)
	}
	// Present and empty, not absent: cmd/docsite rejects a config that never
	// says which of the two shapes of site this is.
	got, ok := cfg["baseurl"]
	if !ok {
		t.Error("site/_config.yml has no baseurl; write it as \"\" so the root hosting is stated rather than assumed")
	}
	if base, _ := got.(string); base != docsBaseURL {
		t.Errorf("site/_config.yml baseurl is %q, want %q: the site is served from the root of %s", base, docsBaseURL, docsSite)
	}
	for _, plugin := range []string{"jekyll-seo-tag", "jekyll-sitemap"} {
		plugins, _ := yaml.Marshal(cfg["plugins"])
		if !strings.Contains(string(plugins), plugin) {
			t.Errorf("site/_config.yml does not enable %s; the site would publish without %s", plugin,
				map[string]string{"jekyll-seo-tag": "titles, descriptions, or canonical URLs", "jekyll-sitemap": "a sitemap"}[plugin])
		}
	}
}

// Google verifies site ownership using this static file, but it is not search
// content. Excluding it from the sitemap must not remove the file itself.
func TestGoogleVerificationFileExcludedFromSitemap(t *testing.T) {
	const file = "google4c08dfd4811462e1.html"
	info, err := os.Lstat("site/" + file)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		t.Fatalf("site/%s is not a nonempty regular verification file", file)
	}

	defaults, ok := siteConfig(t)["defaults"].([]any)
	if !ok {
		t.Fatal("site/_config.yml defaults must be a list")
	}
	matched := 0
	for _, entry := range defaults {
		rule, _ := entry.(map[string]any)
		scope, _ := rule["scope"].(map[string]any)
		if scope["path"] != file {
			continue
		}
		matched++
		values, _ := rule["values"].(map[string]any)
		sitemap, ok := values["sitemap"].(bool)
		if len(scope) != 1 || len(values) != 1 || !ok || sitemap {
			t.Errorf("verification file must have a filename-only sitemap: false default, got %#v", rule)
		}
	}
	if matched != 1 {
		t.Errorf("found %d sitemap defaults for %s, want exactly one", matched, file)
	}
}

// Browsers hide video fallback children even when a source fails to load.
func TestHomepageDemoCompanionIsOutsidePlayer(t *testing.T) {
	data, err := os.ReadFile("site/index.md")
	if err != nil {
		t.Fatal(err)
	}
	page, err := html.Parse(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for node := range page.Descendants() {
		if node.Type != html.ElementNode || node.Data != "a" {
			continue
		}
		var companion bool
		var href string
		for _, attr := range node.Attr {
			switch attr.Key {
			case "class":
				for _, class := range strings.Fields(attr.Val) {
					if class == "terminal-transcript" {
						companion = true
					}
				}
			case "href":
				href = attr.Val
			}
		}
		if !companion {
			continue
		}
		found++
		var label strings.Builder
		for child := range node.Descendants() {
			if child.Type == html.TextNode {
				label.WriteString(child.Data)
			}
		}
		if strings.TrimSpace(label.String()) == "" {
			t.Error("the demo companion link has no label")
		}
		if want := "{{ '/wiki/DNS-Server-Not-Responding/' | relative_url }}#read-the-homepage-demo"; href != want {
			t.Errorf("demo companion URL = %q, want %q", href, want)
		}
		for parent := node; parent != nil; parent = parent.Parent {
			if parent.Type == html.ElementNode && parent.Data == "video" {
				t.Fatal("the demo companion link is hidden inside the video when MP4 loading fails")
			}
			for _, attr := range parent.Attr {
				if attr.Key == "hidden" {
					t.Fatal("the demo companion link or one of its ancestors is hidden")
				}
			}
		}
	}
	if found != 1 {
		t.Fatalf("found %d homepage demo companion links, want one", found)
	}
}

// The audit this change answers found the project's advertised homepage
// pointing at a download page. Every package manager's homepage is a place to
// learn the tool, so all of them point at the documentation site, and none of
// them may quietly go back to a releases URL.
func TestPackagedHomepagesPointAtTheDocumentationSite(t *testing.T) {
	data, err := os.ReadFile(".goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	homepages := regexp.MustCompile(`(?m)^\s*homepage:\s*(\S+)\s*$`).FindAllStringSubmatch(string(data), -1)
	if len(homepages) < 3 {
		t.Fatalf("found %d homepage fields in .goreleaser.yaml; the test is not reaching the publish targets", len(homepages))
	}
	for _, m := range homepages {
		if m[1] != docsSite {
			t.Errorf("a .goreleaser.yaml homepage is %q, want the documentation site %q", m[1], docsSite)
		}
	}
}

// The RPM spec's URL is not a homepage advertisement: Source0 and Source1 are
// written as %{url}/releases/download/..., so repointing it at the site would
// break the source fetch for optional manual RPM builds. Keep the repository URL.
func TestRPMSpecURLStaysTheRepositoryItsSourcesComeFrom(t *testing.T) {
	data, err := os.ReadFile("packaging/network-doctor.spec")
	if err != nil {
		t.Fatal(err)
	}
	spec := string(data)
	m := regexp.MustCompile(`(?m)^URL:\s+(\S+)\s*$`).FindStringSubmatch(spec)
	if m == nil {
		t.Fatal("the spec has no URL: field")
	}
	if !strings.HasPrefix(m[1], "https://github.com/") {
		t.Errorf("spec URL is %q; Source0 derives from it and must stay a github.com repository URL", m[1])
	}
	if !strings.Contains(spec, "Source0:        %{url}/releases/download/") {
		t.Error("the spec no longer derives Source0 from %{url}; this test's reason to exist changed")
	}
}

// Repointing the homepage is not a licence to rewrite every GitHub URL: the
// README's visible download link is supposed to point at the latest release;
// linking to pinned assets would send readers to an old release.
func TestREADMEKeepsDownloadLinksOnTheReleasesPage(t *testing.T) {
	data, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(data)

	const latestRelease = "https://github.com/heymaikol/network-doctor/releases/latest"
	_, install, ok := strings.Cut(readme, "\n## Install\n")
	if !ok {
		t.Fatal("README has no Install section")
	}
	install, _, _ = strings.Cut(install, "\n## ")
	const installLink = "[Download a package or binary](" + latestRelease + ")"
	if !strings.HasPrefix(strings.TrimSpace(install), installLink) {
		t.Error("README Install must start with the visible link to the latest release")
	}

	wantReleaseLinks := 1
	if _, status, ok := strings.Cut(readme, "\n## Project status\n"); ok {
		status, _, _ = strings.Cut(status, "\n## ")
		status = strings.TrimSpace(status)
		if closed, _, ok := strings.Cut(status, "</details>"); ok &&
			strings.HasPrefix(closed, "<details>\n") &&
			strings.Contains(closed, "[Latest release]("+latestRelease+")") {
			wantReleaseLinks++
		}
	}
	if strings.Count(readme, latestRelease) != wantReleaseLinks || strings.Count(readme, "/releases") != wantReleaseLinks {
		t.Error("README may link only to the latest release in Install and optionally in the closed Project status details")
	}
	if !strings.Contains(readme, docsSite) {
		t.Errorf("README never links to the documentation site %s, which is how the site gets found", docsSite)
	}
	if !strings.Contains(readme, "## Documentation") {
		t.Error("README has no Documentation section pointing at the site")
	}
}

func TestPublicSupportUsesCanonicalURLs(t *testing.T) {
	const personalDiagnosis = "/personal-network-diagnosis/"
	for _, surface := range []struct {
		file, url string
		count     int
	}{
		// Keep help and information discoverable without linking to paused intake.
		{"README.md", "https://networkdoctor.dev" + personalDiagnosis, 1},
		{"README.md", "https://tally.so/", 0},
		{"site/index.md", `href="{{ '` + personalDiagnosis + `' | relative_url }}"`, 1},
		{"site/personal-network-diagnosis.md", "permalink: " + personalDiagnosis, 1},
		{"site/index.md", "Eligibility requests are paused.", 1},
		{"site/personal-network-diagnosis.md", "Eligibility requests are paused.", 1},
		{"site/personal-network-diagnosis.md", "{: #diagnosis-intake}", 1},
		{"site/personal-network-diagnosis.md", `id="before-you-share-a-report"`, 1},
		{"site/personal-network-diagnosis.md", `id="prepare-the-report"`, 1},
		{"site/personal-network-diagnosis.md", "https://tally.so/", 0},
		{"site/index.md", "https://tally.so/", 0},
		// README offers exactly the original monthly route and a direct one-time route.
		{"README.md", "https://github.com/sponsors/heymaikol", 2},
		{"README.md", "(https://github.com/sponsors/heymaikol)", 1},
		{"README.md", "(https://github.com/sponsors/heymaikol?frequency=one-time)", 1},
		// The shared layout has separate homepage and documentation footers.
		{"site/_layouts/default.html", "https://github.com/sponsors/heymaikol", 2},
		{".goreleaser.yaml", "https://github.com/sponsors/heymaikol", 1},
	} {
		// #nosec G304 -- file comes from this fixed list of public surfaces.
		data, err := os.ReadFile(surface.file)
		if err != nil {
			t.Fatal(err)
		}
		if count := strings.Count(string(data), surface.url); count != surface.count {
			t.Errorf("%s contains %s %d times, want %d", surface.file, surface.url, count, surface.count)
		}
	}
}

// The complete contributor gate promises to use the same tool versions as CI.
// Keep that promise tied to the commands and action inputs that actually run
// them, rather than to version strings copied into this test.
func TestValidationGateToolVersionsMatchCI(t *testing.T) {
	gateDoc, err := os.ReadFile("docs/validation.md")
	if err != nil {
		t.Fatal(err)
	}
	gate := string(gateDoc)

	data, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				Run  string            `yaml:"run"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatalf("ci.yml is not valid YAML: %v", err)
	}
	lint, ok := workflow.Jobs["lint"]
	if !ok {
		t.Fatal("ci.yml has no lint job")
	}

	ciVersions := map[string][]string{}
	govulncheck := regexp.MustCompile(`(?m)^\s*go run golang\.org/x/vuln/cmd/govulncheck@(\S+)\s`)
	for _, step := range lint.Steps {
		switch {
		case strings.HasPrefix(step.Uses, "golangci/golangci-lint-action@"):
			ciVersions["golangci-lint"] = append(ciVersions["golangci-lint"], step.With["version"])
		case step.Uses == "":
			for _, match := range govulncheck.FindAllStringSubmatch(step.Run+"\n", -1) {
				ciVersions["govulncheck"] = append(ciVersions["govulncheck"], match[1])
			}
		case strings.HasPrefix(step.Uses, "goreleaser/goreleaser-action@"):
			args := strings.Fields(step.With["args"])
			if len(args) == 1 && args[0] == "check" {
				ciVersions["goreleaser"] = append(ciVersions["goreleaser"], step.With["version"])
			}
		}
	}

	for _, tool := range []struct {
		name, module string
	}{
		{"golangci-lint", "github.com/golangci/golangci-lint/v2/cmd/golangci-lint"},
		{"govulncheck", "golang.org/x/vuln/cmd/govulncheck"},
		{"goreleaser", "github.com/goreleaser/goreleaser/v2"},
	} {
		matches := regexp.MustCompile(`(?m)^\s*go run `+regexp.QuoteMeta(tool.module)+`@(\S+)\s`).FindAllStringSubmatch(gate+"\n", -1)
		if len(matches) != 1 {
			t.Errorf("docs/validation.md has %d go run commands for %s, want exactly one", len(matches), tool.name)
			continue
		}
		versions := ciVersions[tool.name]
		if len(versions) != 1 {
			t.Errorf("CI lint job has %d matching %s invocations, want exactly one", len(versions), tool.name)
			continue
		}
		if matches[0][1] != versions[0] {
			t.Errorf("docs/validation.md runs %s %s, but CI lint runs %s; keep the contributor gate and CI tool versions in sync", tool.name, matches[0][1], versions[0])
		}
	}
}

// The site only exists if the workflow builds and deploys it, from both of its
// sources, with the supply-chain practice the rest of this repository uses.
func TestPagesWorkflowBuildsBothSourcesAndPinsItsActions(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/pages.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)

	for _, want := range []struct{ needle, why string }{
		{".wiki.git", "the wiki is never checked out, so the explanatory pages never reach the site"},
		{"go run ./cmd/docsite -wiki", "the site is never staged from docs/ and the wiki"},
		{"go run ./cmd/docsite -verify", "a site with broken links or base paths would deploy unnoticed"},
		{"actions/jekyll-build-pages@", "nothing renders the Markdown"},
		{"actions/upload-pages-artifact@", "the built site is never handed to Pages"},
		{"actions/deploy-pages@", "nothing deploys"},
		{"gollum:", "a wiki edit would not build or verify the site"},
	} {
		if !strings.Contains(workflow, want.needle) {
			t.Errorf("pages.yml has no %q: %s", want.needle, want.why)
		}
	}

	// Same pinning rule the other workflows follow: a commit SHA, with the
	// human-readable version in a trailing comment.
	pinned := regexp.MustCompile(`uses: \S+@(\S+)`)
	uses := pinned.FindAllStringSubmatch(workflow, -1)
	if len(uses) < 4 {
		t.Fatalf("found %d action uses in pages.yml; the test is not reaching the workflow", len(uses))
	}
	sha := regexp.MustCompile(`^[0-9a-f]{40}$`)
	for _, m := range uses {
		if !sha.MatchString(m[1]) {
			t.Errorf("pages.yml uses %q, which is not pinned to a commit SHA", m[0])
		}
	}

	// Least privilege: read-only by default, with write scopes only on the
	// job that deploys.
	before, after, ok := strings.Cut(workflow, "\njobs:")
	if !ok {
		t.Fatal("pages.yml has no jobs block")
	}
	if !strings.Contains(before, "permissions:\n  contents: read") {
		t.Error("pages.yml does not default to contents: read")
	}
	build, deploy, ok := strings.Cut(after, "\n  deploy:")
	if !ok {
		t.Fatal("pages.yml has no deploy job")
	}
	if strings.Contains(build, "write") {
		t.Error("the build job grants a write permission; only the deploy job needs one")
	}
	for _, scope := range []string{"pages: write", "id-token: write"} {
		if !strings.Contains(deploy, scope) {
			t.Errorf("the deploy job is missing %q, which Pages deployment requires", scope)
		}
	}
	// Read from the deploy job's own condition. A substring search of the text
	// after `deploy:` would also accept the same line on a job declared later.
	if err := deployGateError(data); err != nil {
		t.Error(err)
	}
}

const pagesManualMain = "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'"

// pagesDeployCondition is the only condition under which pages.yml publishes.
const pagesDeployCondition = pagesManualMain + " && inputs.preview_only != true"
const pagesPreviewCondition = "github.event_name == 'workflow_dispatch' && inputs.preview_only == true"
const pagesPreviewStep = "Capture exact public preview output"

// pagesDeployAction is the action that publishes the site.
const pagesDeployAction = "actions/deploy-pages@"

// pagesUploadAction hands the built site to the deploy job.
const pagesUploadAction = "actions/upload-pages-artifact@"

// deployGateError requires the deploy job and the artifact upload to use the
// same restricted condition. It also rejects duplicate or misplaced actions.
func deployGateError(data []byte) error {
	var workflow struct {
		On struct {
			WorkflowDispatch struct {
				Inputs map[string]struct {
					Type     string    `yaml:"type"`
					Default  yaml.Node `yaml:"default"`
					Required yaml.Node `yaml:"required"`
				} `yaml:"inputs"`
			} `yaml:"workflow_dispatch"`
		} `yaml:"on"`
		Jobs map[string]struct {
			If    string `yaml:"if"`
			Steps []struct {
				Name string `yaml:"name"`
				If   string `yaml:"if"`
				Uses string `yaml:"uses"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		return err
	}
	preview, ok := workflow.On.WorkflowDispatch.Inputs["preview_only"]
	if !ok || preview.Type != "boolean" ||
		preview.Default.Tag != "!!bool" || preview.Default.Value != "false" ||
		preview.Required.Tag != "!!bool" || preview.Required.Value != "false" {
		return errors.New("preview_only must be an optional Boolean with an explicit false default")
	}
	deploy, ok := workflow.Jobs["deploy"]
	if !ok {
		return errors.New("pages.yml has no deploy job")
	}
	if deploy.If != pagesDeployCondition {
		return fmt.Errorf("jobs.deploy.if is %q, want %q: previews, push, pull_request and gollum must not deploy", deploy.If, pagesDeployCondition)
	}
	var publishers []string
	var uploaders []string
	var previews []string
	for name, job := range workflow.Jobs {
		for _, step := range job.Steps {
			if step.Name == pagesPreviewStep {
				if name != "build" || step.If != pagesPreviewCondition {
					return fmt.Errorf("preview capture in jobs.%s has if %q, want jobs.build with if %q", name, step.If, pagesPreviewCondition)
				}
				previews = append(previews, name)
			}
			action := strings.ToLower(step.Uses)
			if strings.HasPrefix(action, pagesDeployAction) {
				publishers = append(publishers, name)
			}
			if strings.HasPrefix(action, pagesUploadAction) {
				if name != "build" || step.If != pagesDeployCondition {
					return fmt.Errorf("%s in jobs.%s has if %q, want jobs.build with if %q", pagesUploadAction, name, step.If, pagesDeployCondition)
				}
				uploaders = append(uploaders, name)
			}
		}
	}
	if len(publishers) != 1 || publishers[0] != "deploy" {
		return fmt.Errorf("pages.yml must run %s exactly once, in jobs.deploy; found in jobs %v", pagesDeployAction, publishers)
	}
	if len(uploaders) != 1 || uploaders[0] != "build" {
		return fmt.Errorf("pages.yml must run %s exactly once, in jobs.build; found in jobs %v", pagesUploadAction, uploaders)
	}
	if len(previews) != 1 || previews[0] != "build" {
		return fmt.Errorf("pages.yml must capture preview output exactly once, in jobs.build; found in jobs %v", previews)
	}
	return nil
}

// actualPagesActionUse locates the current pinned uses value for a test
// mutation. The production workflow is still validated by deployGateError
// before any mutation. Never treat a floating tag as a pin in this fixture.
func actualPagesActionUse(workflow string, actionPrefix string) (string, error) {
	pattern := regexp.MustCompile(`(?m)^        uses: (` + regexp.QuoteMeta(actionPrefix) + `[0-9a-f]{40}(?:[[:blank:]]+#.*)?)$`)
	matches := pattern.FindAllStringSubmatch(workflow, -1)
	if len(matches) != 1 {
		return "", fmt.Errorf("expected one pinned %s step, found %d", actionPrefix, len(matches))
	}
	return matches[0][1], nil
}

// Each case edits the workflow in the repository, so a case fails only for the
// reason its name gives. The last case is the one a substring check passes: the
// right condition on a job after deploy, and none on deploy itself.
func TestPagesDeployGateIsReadFromTheDeployJob(t *testing.T) {
	repoWorkflow, err := os.ReadFile(".github/workflows/pages.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := deployGateError(repoWorkflow); err != nil {
		t.Fatalf("the workflow in the repository fails its own gate: %v", err)
	}

	gate := "    if: " + pagesDeployCondition + "\n"
	captureGate := "        if: " + pagesPreviewCondition + "\n"
	edit := func(old, replacement string) string {
		t.Helper()
		if n := strings.Count(string(repoWorkflow), old); n != 1 {
			t.Fatalf("test edit %q matches %d times in pages.yml, want 1", old, n)
		}
		return strings.Replace(string(repoWorkflow), old, replacement, 1)
	}
	laterJob := "\n  publish:\n    runs-on: ubuntu-latest\n    if: " + pagesDeployCondition + "\n    steps:\n      - run: true\n"
	publishUses, err := actualPagesActionUse(string(repoWorkflow), pagesDeployAction)
	if err != nil {
		t.Fatal(err)
	}
	deployUse := "        uses: " + publishUses + "\n"
	uploadGate := "      - if: " + pagesDeployCondition + "\n        uses: " + pagesUploadAction
	uploadUses, err := actualPagesActionUse(string(repoWorkflow), pagesUploadAction)
	if err != nil {
		t.Fatal(err)
	}
	uploadStep := "      - if: " + pagesDeployCondition + "\n        uses: " + uploadUses + "\n        with:\n          path: _site\n"
	// extraJob publishes from a job other than deploy, with the given if (none if empty).
	extraJob := func(cond string) string {
		job := "\n  publish:\n    runs-on: ubuntu-latest\n"
		if cond != "" {
			job += "    if: " + cond + "\n"
		}
		return job + "    steps:\n      - uses: " + publishUses + "\n"
	}

	for _, tc := range []struct {
		name    string
		src     string
		wantErr bool
	}{
		{"deploy job renamed", edit("\n  deploy:\n", "\n  publish:\n"), true},
		{"deploy condition removed", edit(gate, ""), true},
		{"preview can deploy", edit(gate, "    if: "+pagesManualMain+"\n"), true},
		{"preview defaults on", edit("        default: false\n", "        default: true\n"), true},
		{"preview default removed", edit("        default: false\n", ""), true},
		{"preview input is text", edit("        type: boolean\n", "        type: string\n"), true},
		{"preview input made required", edit("        required: false\n", "        required: true\n"), true},
		{"preview capture condition removed", edit(captureGate, ""), true},
		{"deploy condition widened", edit(gate, "    if: "+pagesDeployCondition+" || github.event_name == 'push'\n"), true},
		{"correct condition only on a later job", edit(gate, "") + laterJob, true},
		{"additional job publishes with no condition", string(repoWorkflow) + extraJob(""), true},
		{"additional job publishes with widened condition", string(repoWorkflow) + extraJob(pagesDeployCondition+" || github.event_name == 'push'"), true},
		{"deploy job has no publishing step", edit(deployUse, "        run: true\n"), true},
		{"deploy job publishes twice", edit(deployUse, deployUse+"      - uses: "+publishUses+"\n"), true},
		{"upload condition removed", edit(uploadGate, "      - uses: "+pagesUploadAction), true},
		{"preview can upload", edit(uploadGate, "      - if: "+pagesManualMain+"\n        uses: "+pagesUploadAction), true},
		{"upload condition widened", edit(uploadGate, "      - if: "+pagesDeployCondition+" || github.event_name == 'push'\n        uses: "+pagesUploadAction), true},
		{"upload action missing", edit("        uses: "+pagesUploadAction, "        run: true"), true},
		{"upload action duplicated in build", edit("          path: _site\n", "          path: _site\n"+uploadStep), true},
		{"upload action moved to a later job", edit(uploadStep, "") + "\n  stage:\n    runs-on: ubuntu-latest\n    steps:\n" + uploadStep, true},
		{"additional job publishes under an upper-case action name", string(repoWorkflow) + strings.Replace(extraJob(""), "actions/deploy-pages@", "Actions/Deploy-Pages@", 1), true},
		{"unrelated job appended after deploy", string(repoWorkflow) + "\n  lint-docs:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := deployGateError([]byte(tc.src))
			if tc.wantErr && err == nil {
				t.Error("the gate accepted a workflow that violates its deployment or preview restrictions")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("the gate rejected a workflow it should accept: %v", err)
			}
		})
	}
}

// The verifier that holds every internal link, heading anchor, and base path is
// only useful before a merge, so the workflow runs on pull requests too. That
// costs a rule about the concurrency group: a newly queued run cancels the
// group's previously pending run. Only a non-preview dispatch on main deploys,
// so only those runs share the deploy group. Every other run gets a group of
// its own and cannot discard a pending main deploy.
func TestPagesWorkflowVerifiesPullRequestsWithoutContendingWithDeploys(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/pages.yml")
	if err != nil {
		t.Fatal(err)
	}
	// Pointers and raw nodes: every field here is written as an empty or false
	// value, so "absent" and "present" are otherwise the same decode.
	var workflow struct {
		On          map[string]yaml.Node `yaml:"on"`
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress *bool  `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}

	if _, ok := workflow.On["pull_request"]; !ok {
		t.Error("pages.yml does not trigger on pull_request, so a broken link or moved anchor goes green and only fails after it has merged")
	}
	// Unfiltered: the site is staged from docs/, the wiki, site/, cmd/docsite,
	// and the summaries in internal/diagnostic, so no subset of this repository
	// is safe to skip. A bare
	// `pull_request:` decodes to a null scalar; any branch or path filter makes
	// it a mapping instead, which is what this rejects.
	if node, ok := workflow.On["pull_request"]; ok && node.Tag != "!!null" {
		t.Errorf("pages.yml filters the pull_request trigger with %s; any filter leaves some pull request able to break a link unchecked", node.Tag)
	}

	// The exact expression, not a substring: any other shape can put a build-only
	// run in the deploy group, where a newly queued run cancels a pending deploy.
	const wantGroup = "${{ " + pagesDeployCondition + " && 'pages-deploy' || format('pages-build-{0}', github.run_id) }}"
	if workflow.Concurrency.Group != wantGroup {
		t.Errorf("concurrency group is %q, want %q: a build-only run in the deploy group could cancel a pending main deploy", workflow.Concurrency.Group, wantGroup)
	}
	if workflow.Concurrency.CancelInProgress == nil || *workflow.Concurrency.CancelInProgress {
		t.Error("concurrency cancel-in-progress is not false; a half-replaced site is worse than a late one")
	}
}

// The documentation moved off the GitHub project page onto its own domain. The
// old address still resolves, which is the problem: a link left behind goes on
// working, quietly sending readers and crawlers at an address this project has
// stopped publishing to. The repository URLs keep their github.com host, so
// this looks only for the old documentation site.
//
// The file list comes from git for the reasons the em dash guard gives, and
// this file is excluded because the address it is looking for is written here.
func TestNoStaleDocumentationSiteURL(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed, and the tracked-file list comes from it")
	}
	if err := exec.Command("git", "rev-parse", "--is-inside-work-tree").Run(); err != nil {
		t.Skip("not a git checkout, so there are no tracked files to read")
	}
	// Exit status 1 is git grep for "no match", which is the passing case.
	out, err := exec.Command("git", "grep", "-In", "--fixed-strings",
		"-e", "heymaikol.github.io", "--", ".", ":!docs_site_test.go").Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return
	}
	if err != nil {
		t.Fatalf("git grep: %v", err)
	}
	t.Errorf("the retired project-page documentation URL is still on %d tracked line(s); the site is %s:\n%s",
		len(strings.Split(strings.TrimSpace(string(out)), "\n")), docsSite, out)
}

func TestDownloadLinks(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil && os.Getenv("CI") == "" {
		t.Skip("Node.js is unavailable locally")
	}
	// The page script is TypeScript; build it the way scripts/site-scripts.sh does.
	script := filepath.Join(t.TempDir(), "download.js")
	// #nosec G204 -- every argument is fixed here, and script is this test's own temp path.
	build := exec.Command("go", "tool", "-modfile=tools/go.mod", "esbuild", "site/ts/download.ts",
		"--outfile="+script, "--target=es2020", "--charset=utf8", "--log-level=warning")
	if out, err := build.CombinedOutput(); err != nil {
		if os.Getenv("CI") == "" {
			t.Skipf("esbuild from tools/go.mod is unavailable locally: %v\n%s", err, out)
		}
		t.Fatalf("build site/ts/download.ts: %v\n%s", err, out)
	}
	test := exec.Command("node", "--test", ".github/scripts/test_download.mjs")
	test.Env = append(os.Environ(), "DOWNLOAD_JS="+script)
	out, err := test.CombinedOutput()
	if err != nil {
		t.Fatalf("download links: %v\n%s", err, out)
	}
}

func TestThemeSwitch(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil && os.Getenv("CI") == "" {
		t.Skip("Node.js is unavailable locally")
	}
	// Built the way scripts/site-scripts.sh builds the inlined head scripts.
	script := filepath.Join(t.TempDir(), "theme.js")
	// #nosec G204 -- every argument is fixed here, and script is this test's own temp path.
	build := exec.Command("go", "tool", "-modfile=tools/go.mod", "esbuild", "site/ts/inline/theme.ts",
		"--outfile="+script, "--target=es2020", "--charset=utf8", "--log-level=warning")
	if out, err := build.CombinedOutput(); err != nil {
		if os.Getenv("CI") == "" {
			t.Skipf("esbuild from tools/go.mod is unavailable locally: %v\n%s", err, out)
		}
		t.Fatalf("build site/ts/inline/theme.ts: %v\n%s", err, out)
	}
	// Jekyll reads the script as a template and the page as HTML, so it must
	// hold nothing either would take for its own.
	built, err := os.ReadFile(script) // #nosec G304 -- this test's own temp path.
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"{{", "{%", "</script", "<!--"} {
		if strings.Contains(string(built), token) {
			t.Errorf("the built theme script contains %q, which would break the page it is inlined in", token)
		}
	}
	test := exec.Command("node", "--test", ".github/scripts/test_theme.mjs")
	test.Env = append(os.Environ(), "THEME_JS="+script)
	if out, err := test.CombinedOutput(); err != nil {
		t.Fatalf("theme switch: %v\n%s", err, out)
	}
}

// The theme switch turns dark colours on and off by rewriting each
// "@media (prefers-color-scheme: dark)" rule. A dark rule in another form, or
// one joined to another condition, would keep following the computer.
func TestDarkRulesFollowTheThemeSwitch(t *testing.T) {
	media := regexp.MustCompile(`@media\s*([^{]*prefers-color-scheme[^{]*)\{`)
	// A media attribute (on <link>, <source> or <style>) can't be reached by the switch at all.
	attribute := regexp.MustCompile(`(?i)\bmedia\s*=\s*["'][^"']*prefers-color-scheme`)
	repo := os.DirFS(".")
	for _, root := range []string{"site", "docs"} {
		err := fs.WalkDir(repo, root, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			switch filepath.Ext(name) {
			case ".css", ".html", ".md", ".scss":
			default:
				return nil
			}
			data, err := fs.ReadFile(repo, name)
			if err != nil {
				return err
			}
			for _, match := range media.FindAllStringSubmatch(string(data), -1) {
				if got := strings.Join(strings.Fields(match[1]), ""); got != "(prefers-color-scheme:dark)" {
					t.Errorf("%s: @media %s: write dark colours under a plain (prefers-color-scheme: dark) rule", name, strings.TrimSpace(match[1]))
				}
			}
			if attribute.Match(data) {
				t.Errorf("%s: a media attribute names the colour scheme, which the theme switch can't change; use an @media rule", name)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// A theme chosen on this site holds on every page, the missing-page page too.
	for _, name := range []string{"site/_layouts/default.html", "site/404.html"} {
		data, err := fs.ReadFile(repo, name)
		if err != nil {
			t.Fatal(err)
		}
		page := string(data)
		at := strings.Index(page, "{% include theme.js %}")
		if at < 0 {
			t.Errorf("%s does not inline theme.js", name)
			continue
		}
		// After every stylesheet, so that it can reach their rules before the page is drawn.
		for _, sheet := range []string{"/assets/style.css", "/assets/docs.css", "signal-paper.css %}", "signal-paper-common.css %}"} {
			if i := strings.LastIndex(page, sheet); i > at {
				t.Errorf("%s inlines theme.js before %s", name, sheet)
			}
		}
		if end := strings.Index(page, "</head>"); end < at {
			t.Errorf("%s inlines theme.js outside the <head>", name)
		}
	}
}

// The page scripts' TypeScript sources sit in site/ and are copied into the
// staging tree with the rest of it; Jekyll must not publish them as pages.
func TestSiteExcludesScriptSources(t *testing.T) {
	data, err := os.ReadFile("site/_config.yml")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Exclude []string `yaml:"exclude"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ts", "tsconfig.json"} {
		if !slices.Contains(config.Exclude, want) {
			t.Errorf("site/_config.yml does not exclude %q, so Jekyll would publish it", want)
		}
	}
}
