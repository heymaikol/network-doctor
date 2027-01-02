package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 G703 -- a path this test made or was handed
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// read walks the resource directory of an object, as Windows would, and returns
// each resource by type and ID.
func read(t *testing.T, obj []byte) map[[2]uint32][]byte {
	t.Helper()
	f, err := pe.NewFile(bytes.NewReader(obj))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Sections) != 1 || f.Sections[0].Name != ".rsrc" || len(f.COFFSymbols) != 1 {
		t.Fatalf("sections %v, symbols %v", f.Sections, f.COFFSymbols)
	}
	data, err := f.Sections[0].Data()
	if err != nil {
		t.Fatal(err)
	}
	relocated := map[uint32]bool{}
	for _, r := range f.Sections[0].Relocs {
		relocated[r.VirtualAddress] = true
	}
	entries := func(off uint32) (out [][2]uint32) {
		off &^= sub
		for i := range uint32(le.Uint16(data[off+14:])) {
			out = append(out, [2]uint32{le.Uint32(data[off+16+8*i:]), le.Uint32(data[off+20+8*i:])})
		}
		return out
	}
	out := map[[2]uint32][]byte{}
	for _, typ := range entries(0) {
		for _, id := range entries(typ[1]) {
			lang := entries(id[1])
			if len(lang) != 1 || lang[0][0] != enUS {
				t.Fatalf("resource %d/%d: languages %v", typ[0], id[0], lang)
			}
			e := lang[0][1]
			if !relocated[e] {
				t.Fatalf("resource %d/%d: its address is not relocated", typ[0], id[0])
			}
			rva, size := le.Uint32(data[e:]), le.Uint32(data[e+4:])
			out[[2]uint32{typ[0], id[0]}] = data[rva : rva+size]
		}
	}
	return out
}

func TestRunWritesTheVersionAndTheIcon(t *testing.T) {
	dir := t.TempDir()
	const version = "2.6.0-SNAPSHOT-1a2b3c4" // what the snapshot build passes
	if err := run(version, "netdoc.ico", dir); err != nil {
		t.Fatal(err)
	}
	images, err := icons(readFile(t, "netdoc.ico"))
	if err != nil {
		t.Fatal(err)
	}
	var wide []byte
	for _, u := range utf16.Encode([]rune(version + "\x00")) {
		wide = binary.LittleEndian.AppendUint16(wide, u)
	}
	for name, target := range targets {
		obj := readFile(t, filepath.Join(dir, name))
		if le.Uint16(obj) != target.machine {
			t.Errorf("%s: machine %#x", name, le.Uint16(obj))
		}
		got := read(t, obj)
		for _, want := range images {
			if !bytes.Equal(got[[2]uint32{want.typ, want.id}], want.data) {
				t.Errorf("%s: resource %d/%d differs from the icon file", name, want.typ, want.id)
			}
		}
		if len(got) != len(images)+1 || !bytes.Contains(got[[2]uint32{rtVersion, 1}], wide) {
			t.Errorf("%s: %d resources, or no version %s", name, len(got), version)
		}
		checkGroup(t, got)
		f, err := pe.NewFile(bytes.NewReader(obj))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range f.Sections[0].Relocs {
			if r.Type != target.reloc || r.SymbolTableIndex != 0 {
				t.Errorf("%s: relocation type %d, symbol %d", name, r.Type, r.SymbolTableIndex)
			}
		}
	}
}

// checkGroup reads the group list as Windows does, rather than comparing it
// with what icons built: 14 bytes for each image, with its width, size and ID.
func checkGroup(t *testing.T, got map[[2]uint32][]byte) {
	t.Helper()
	group := got[[2]uint32{rtGroupIcon, 1}]
	widths := []byte{16, 32, 48, 64, 0} // 0 means 256
	if len(group) != 6+14*len(widths) || int(le.Uint16(group[4:])) != len(widths) {
		t.Fatalf("group list is %d bytes", len(group))
	}
	for i, width := range widths {
		e := group[6+14*i:]
		id := uint32(le.Uint16(e[12:]))
		if e[0] != width || e[1] != width || int(le.Uint32(e[8:])) != len(got[[2]uint32{rtIcon, id}]) {
			t.Errorf("group entry %d: %dx%d, %d bytes, image %d", i, e[0], e[1], le.Uint32(e[8:]), id)
		}
	}
}

// Windows compares versions by these numbers, not by the text.
func TestVersionNumbers(t *testing.T) {
	v, err := versionResource("12.34.56")
	if err != nil {
		t.Fatal(err)
	}
	at := bytes.Index(v.data, []byte{0xbd, 0x04, 0xef, 0xfe})
	if at < 0 || at%4 != 0 {
		t.Fatalf("fixed version block at %d", at)
	}
	want := []uint32{0xfeef04bd, 0x10000, 12<<16 | 34, 56 << 16, 12<<16 | 34, 56 << 16, 0x3f, 0, 0x40004, 1}
	for i, w := range want {
		if got := le.Uint32(v.data[at+4*i:]); got != w {
			t.Errorf("field %d is %#x, want %#x", i, got, w)
		}
	}
}

// The icon is the website's: its images are copied, not redrawn.
func TestIconKeepsTheWebsiteImages(t *testing.T) {
	site, err := icons(readFile(t, "../../site/assets/favicon.ico"))
	if err != nil {
		t.Fatal(err)
	}
	ours, err := icons(readFile(t, "netdoc.ico"))
	if err != nil {
		t.Fatal(err)
	}
	// The last resource of each is the group list; netdoc.ico adds the 256 px image.
	if len(ours) != len(site)+1 {
		t.Fatalf("%d images, the website has %d", len(ours)-1, len(site)-1)
	}
	for i := range site[:len(site)-1] {
		if !bytes.Equal(ours[i].data, site[i].data) {
			t.Errorf("image %d differs from the website's", i+1)
		}
	}
}

// Set GOWINRES_OUT to a folder where go-winres v0.3.3 wrote version details
// only, for version 12.34.56, to compare the two byte for byte. A version of
// zeros would not show a number in the wrong place.
func TestMatchesGoWinres(t *testing.T) {
	dir := os.Getenv("GOWINRES_OUT")
	if dir == "" {
		t.Skip("GOWINRES_OUT is not set")
	}
	v, err := versionResource("12.34.56")
	if err != nil {
		t.Fatal(err)
	}
	for name, target := range targets {
		if !bytes.Equal(object(target.machine, target.reloc, []resource{v}), readFile(t, filepath.Join(dir, name))) {
			t.Errorf("%s differs from go-winres", name)
		}
	}
}

func TestRejectsBadInput(t *testing.T) {
	for _, version := range []string{"", "2.7", "v2.7.0", "2.7.0;x", "2.7.99999"} {
		if _, err := versionResource(version); err == nil {
			t.Errorf("accepted version %q", version)
		}
	}
	ico := readFile(t, "netdoc.ico")
	for _, b := range [][]byte{nil, ico[:6], ico[:len(ico)-1], []byte("not an icon")} {
		if _, err := icons(b); err == nil {
			t.Errorf("accepted %d bytes as an icon file", len(b))
		}
	}
}

// The publisher and copyright come from NOTICE, and only a suffixed version
// is marked as a prerelease.
func TestPublisherCopyrightAndPrerelease(t *testing.T) {
	if !bytes.Contains(readFile(t, "../../NOTICE"), []byte(copyright)) {
		t.Errorf("NOTICE does not say %q", copyright)
	}
	wide := func(s string) []byte {
		var b []byte
		for _, u := range utf16.Encode([]rune(s + "\x00")) {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
		return b
	}
	for version, flags := range map[string]uint32{"2.7.0": 0, "2.7.0-SNAPSHOT-1a2b3c4": 2} {
		v, err := versionResource(version)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"CompanyName", "Michael Placzek", "InternalName", "LegalCopyright", copyright} {
			if !bytes.Contains(v.data, wide(want)) {
				t.Errorf("%s: no %q", version, want)
			}
		}
		at := bytes.Index(v.data, []byte{0xbd, 0x04, 0xef, 0xfe})
		if got := le.Uint32(v.data[at+28:]); got != flags {
			t.Errorf("%s: file flags %#x, want %#x", version, got, flags)
		}
	}
}

// The linker must carry the version block into a finished program, and Windows
// must read it as written. CI runs this on Windows too, where PowerShell asks
// Windows itself. The program is an empty one, so nothing is downloaded.
func TestLinkedProgramCarriesTheVersion(t *testing.T) {
	const version = "2.7.0-SNAPSHOT-1a2b3c4"
	for _, arch := range []string{"amd64", "arm64"} {
		dir := t.TempDir()
		for name, text := range map[string]string{"go.mod": "module empty\n\ngo 1.24\n", "main.go": "package main\n\nfunc main() {}\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		exe := filepath.Join(dir, "netdoc.exe")
		build := func() {
			cmd := exec.Command("go", "build", "-o", exe, ".") // #nosec G204 -- fixed arguments
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+arch, "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", arch, err, out)
			}
		}
		build()
		if check(version, exe) == nil {
			t.Errorf("%s: accepted a program without version details", arch)
		}
		if err := run(version, "netdoc.ico", dir); err != nil {
			t.Fatal(err)
		}
		build()
		if err := check(version, exe); err != nil {
			t.Errorf("%s: %v", arch, err)
		}
		if check("2.7.0", exe) == nil {
			t.Errorf("%s: accepted another version's details", arch)
		}
		if runtime.GOOS != "windows" {
			continue
		}
		cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			`$v = (Get-Item -LiteralPath $env:EXE).VersionInfo; @($v.ProductName, $v.FileDescription, $v.CompanyName, $v.InternalName, $v.OriginalFilename, $v.LegalCopyright, $v.ProductVersion, $v.FileVersion, $v.IsPreRelease, $v.FileMajorPart, $v.FileMinorPart) -join '|'`)
		cmd.Env = append(os.Environ(), "EXE="+exe)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		want := strings.Join([]string{"Network Doctor", "Network Doctor", "Michael Placzek", "netdoc", "netdoc.exe", copyright, version, version, "True", "2", "7"}, "|")
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("%s: Windows reads %q, want %q", arch, got, want)
		}
	}
}
