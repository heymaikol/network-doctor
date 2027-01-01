package main

import (
	"flag"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var updateNotices = flag.Bool("update-notices", false, "rewrite THIRD_PARTY_NOTICES from the linked modules")

// go-localereader v0.0.1 says MIT in its README and ships no license file.
// This is the file its repository carries.
const localereaderLicense = `The MIT License (MIT)

Copyright (c) 2022 Yasuhiro Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`

// The release ships binaries, and the licenses of what is linked into them ask
// to travel along. THIRD_PARTY_NOTICES is that. Versions are left out so that a
// dependency update fails this only when a module or a license text changes.
// After such a change: go test -run TestThirdPartyNotices . -update-notices
func TestThirdPartyNotices(t *testing.T) {
	if _, err := os.Stat("vendor"); err == nil {
		t.Skip("a vendored build has no module directories to read")
	}
	run := func(env []string, args ...string) string {
		//nolint:gosec // G204: go is from PATH and every argument is a constant in this test.
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}

	dirs := map[string]string{}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for _, goarch := range []string{"amd64", "arm64"} {
			env := []string{"CGO_ENABLED=0", "GOOS=" + goos, "GOARCH=" + goarch}
			list := run(env, "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}{{end}}{{end}}", ".", "./cmd/netdoc-sim")
			for line := range strings.Lines(list) {
				path, dir, _ := strings.Cut(strings.TrimSpace(line), "\t")
				dirs[path] = dir
			}
		}
	}

	licenseFile := regexp.MustCompile(`(?i)^(licen[sc]e|copying|notice|patents)`)
	trailing := regexp.MustCompile(`[ \t\r]+\n`)
	var want strings.Builder
	want.WriteString("Third-party software in Network Doctor\n\n" +
		"The netdoc and netdoc-sim programs contain the software below. Each part keeps\n" +
		"its own license. Network Doctor's own license is in the file LICENSE.\n")
	section := func(name string, texts ...string) {
		rule := strings.Repeat("=", 80)
		want.WriteString("\n" + rule + "\n" + name + "\n" + rule + "\n")
		for _, text := range texts {
			want.WriteString("\n" + strings.TrimSpace(trailing.ReplaceAllString(text+"\n", "\n")) + "\n")
		}
	}
	read := func(dir string) []string {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var texts []string
		for _, entry := range entries {
			if entry.IsDir() || !licenseFile.MatchString(entry.Name()) {
				continue
			}
			//nolint:gosec // G304: a license file in a directory the go command itself named.
			text, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			texts = append(texts, string(text))
		}
		return texts
	}

	goTexts := read(run(nil, "env", "GOROOT"))
	if len(goTexts) == 0 {
		t.Skip("this Go installation does not carry its license")
	}
	section("Go standard library and runtime", goTexts...)
	for _, path := range slices.Sorted(maps.Keys(dirs)) {
		texts := read(dirs[path])
		if len(texts) == 0 && path == "github.com/mattn/go-localereader" {
			texts = []string{localereaderLicense}
		}
		if len(texts) == 0 {
			t.Errorf("%s is linked into a release binary and has no license file", path)
		}
		section(path, texts...)
	}

	if *updateNotices {
		//nolint:gosec // G306: a file the repository publishes, readable like the rest of it.
		if err := os.WriteFile("THIRD_PARTY_NOTICES", []byte(want.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile("THIRD_PARTY_NOTICES")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(got), "\r\n", "\n") != want.String() {
		t.Error("THIRD_PARTY_NOTICES does not match what the release links: go test -run TestThirdPartyNotices . -update-notices")
	}
}

// Every download that can carry a second file carries the licenses.
func TestReleaseShipsNotices(t *testing.T) {
	config, err := os.ReadFile(".goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(config), "\r\n", "\n")
	for _, line := range []string{
		"files: [LICENSE, NOTICE, README.md, THIRD_PARTY_NOTICES]\n",
		"dst: /usr/share/doc/network-doctor/NOTICE\n",
		"dst: /usr/share/doc/network-doctor/THIRD_PARTY_NOTICES\n",
	} {
		if !strings.Contains(text, line) {
			t.Errorf(".goreleaser.yaml no longer has %q", strings.TrimSpace(line))
		}
	}
	if n := strings.Count(text, "- glob: ./THIRD_PARTY_NOTICES\n"); n != 2 {
		t.Errorf("THIRD_PARTY_NOTICES is listed %d times, want it in the release and its checksums", n)
	}
}
