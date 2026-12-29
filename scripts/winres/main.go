// Command winres writes the version details and the icon that netdoc.exe
// carries, as rsrc_windows_*.syso files that `go build` links because of their
// names. It uses the standard library only, so a release runs no third-party
// code to produce them.
//
//	go run ./scripts/winres X.Y.Z scripts/winres/netdoc.ico
//	go run ./scripts/winres -check X.Y.Z path/to/netdoc.exe
//
// The second form reads a finished program and fails unless it carries the
// version details for that version.
//
// netdoc.ico is the website's favicon images, unchanged, plus one 256 px image
// of the same logo. The object layout follows github.com/tc-hib/winres (0BSD).
package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Resource types, the language of every resource, and the directory entry flag
// that marks a subdirectory.
const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	enUS        = 0x409
	sub         = 0x80000000
)

var (
	le      = binary.LittleEndian
	release = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,4})(-[0-9A-Za-z.-]+)?$`)
	targets = map[string]struct{ machine, reloc uint16 }{
		"rsrc_windows_amd64.syso": {0x8664, 3},
		"rsrc_windows_arm64.syso": {0xaa64, 2},
	}
)

// The copyright line of NOTICE; a test keeps the two the same.
const copyright = "Copyright 2026 Michael Placzek"

type resource struct {
	typ, id uint32
	data    []byte
}

// put appends fixed-size values in little-endian order.
func put(b []byte, values ...any) []byte {
	for _, v := range values {
		var err error
		if b, err = binary.Append(b, le, v); err != nil {
			panic(err) // only a value without a fixed size, which is a bug here
		}
	}
	return b
}

func pad(b []byte, n int) []byte {
	for len(b)%n != 0 {
		b = append(b, 0)
	}
	return b
}

// node is one VS_VERSIONINFO record. Children and values start on 4 bytes.
func node(key string, text uint16, valueLen int, parts ...[]byte) []byte {
	b := put(nil, uint16(0), uint16(valueLen), text, utf16.Encode([]rune(key+"\x00"))) // #nosec G115 -- under 100
	for _, p := range parts {
		b = append(pad(b, 4), p...)
	}
	le.PutUint16(b, uint16(len(b))) // #nosec G115 -- a few hundred bytes
	return b
}

// versionResource is what Explorer shows under Properties, Details.
func versionResource(version string) (resource, error) {
	v := release.FindStringSubmatch(version)
	if v == nil {
		return resource{}, fmt.Errorf("version %q is not X.Y.Z", version)
	}
	var n [3]uint32
	for i := range n {
		x, _ := strconv.ParseUint(v[i+1], 10, 16) // the pattern allows four digits
		n[i] = uint32(x)                          // #nosec G115 -- parsed as 16 bits
	}
	ms, ls := n[0]<<16|n[1], n[2]<<16
	str := func(key, value string) []byte {
		w := utf16.Encode([]rune(value + "\x00"))
		return node(key, 1, len(w), put(nil, w))
	}
	var flags uint32
	if v[4] != "" {
		flags = 2 // VS_FF_PRERELEASE
	}
	// signature, struct version, file, product, flags mask, flags, OS, type, subtype, date
	fixed := put(nil, []uint32{0xfeef04bd, 0x10000, ms, ls, ms, ls, 0x3f, flags, 0x40004, 1, 0, 0, 0})
	data := node("VS_VERSION_INFO", 0, len(fixed), fixed,
		node("StringFileInfo", 1, 0, node("040904b0", 1, 0,
			// Keys in alphabetical order, as go-winres writes them.
			str("CompanyName", "Michael Placzek"),
			str("FileDescription", "Network Doctor"),
			str("FileVersion", version),
			str("InternalName", "netdoc"),
			str("LegalCopyright", copyright),
			str("OriginalFilename", "netdoc.exe"),
			str("ProductName", "Network Doctor"),
			str("ProductVersion", version))),
		node("VarFileInfo", 1, 0, node("Translation", 0, 4, put(nil, uint32(0x04b00409)))))
	return resource{rtVersion, 1, data}, nil
}

// icons turns a .ico file into the images and the group list that Windows
// reads. The image bytes are copied as they are.
func icons(ico []byte) ([]resource, error) {
	bad := errors.New("not a usable .ico file")
	if len(ico) < 6 || le.Uint16(ico) != 0 || le.Uint16(ico[2:]) != 1 {
		return nil, bad
	}
	n := int(le.Uint16(ico[4:]))
	if n == 0 || len(ico) < 6+16*n {
		return nil, bad
	}
	group := append([]byte(nil), ico[:6]...)
	var res []resource
	for i := range n {
		entry := ico[6+16*i : 22+16*i]
		size, off := uint64(le.Uint32(entry[8:])), uint64(le.Uint32(entry[12:]))
		if size == 0 || off+size > uint64(len(ico)) {
			return nil, bad
		}
		id := uint16(i + 1) // #nosec G115 -- n came from a uint16
		res = append(res, resource{rtIcon, uint32(id), ico[off : off+size]})
		// The group entry is the file's entry with an ID in place of the offset.
		group = le.AppendUint16(append(group, entry[:12]...), id)
	}
	return append(res, resource{rtGroupIcon, 1, group}), nil
}

// table appends one resource directory whose entries are numbered, not named.
func table(b []byte, entries ...[2]uint32) []byte {
	b = put(b, uint32(0), uint32(0), uint32(0), uint16(0), uint16(len(entries))) // #nosec G115
	for _, e := range entries {
		b = put(b, e)
	}
	return b
}

// section lays out .rsrc: the directories for type, then ID, then language,
// then one data entry and the data for each resource. res must be in ascending
// type and ID order. It also returns the offsets that the linker relocates.
func section(res []resource) (b []byte, relocs []uint32) {
	var types [][]resource
	for start, i := 0, 1; i <= len(res); i++ {
		if i == len(res) || res[i].typ != res[start].typ {
			types = append(types, res[start:i])
			start = i
		}
	}
	level2 := 16 + 8*len(types)
	level3 := level2 + 16*len(types) + 8*len(res)
	entry := level3 + 24*len(res)
	offset := entry + 16*len(res)

	var root [][2]uint32
	at := level2
	for _, t := range types {
		root = append(root, [2]uint32{t[0].typ, sub | uint32(at)}) // #nosec G115
		at += 16 + 8*len(t)
	}
	b = table(nil, root...)
	at = level3
	for _, t := range types {
		var ids [][2]uint32
		for _, r := range t {
			ids = append(ids, [2]uint32{r.id, sub | uint32(at)}) // #nosec G115
			at += 24
		}
		b = table(b, ids...)
	}
	for i := range res {
		b = table(b, [2]uint32{enUS, uint32(entry + 16*i)}) // #nosec G115
	}
	for i, r := range res {
		relocs = append(relocs, uint32(entry+16*i))                           // #nosec G115
		b = put(b, uint32(offset), uint32(len(r.data)), uint32(0), uint32(0)) // #nosec G115
		offset += (len(r.data) + 7) &^ 7
	}
	for _, r := range res {
		b = pad(append(b, r.data...), 8)
	}
	return b, relocs
}

// object is a COFF file holding one .rsrc section.
func object(machine, reloc uint16, res []resource) []byte {
	rsrc, relocs := section(res)
	size := uint32(len(rsrc))    // #nosec G115
	count := uint16(len(relocs)) // #nosec G115
	symbols := 60 + size + 10*uint32(count)
	name := [8]byte{'.', 'r', 's', 'r', 'c'}

	b := put(nil, machine, uint16(1), uint32(0), symbols, uint32(1), uint16(0), uint16(0))
	b = put(b, name, uint32(0), uint32(0), size, uint32(60), 60+size, uint32(0), count, uint16(0), uint32(0x40000040))
	b = append(b, rsrc...)
	for _, at := range relocs {
		b = put(b, at, uint32(0), reloc)
	}
	b = put(b, name, uint32(0), int16(1), uint16(0), uint8(3), uint8(0)) // the section symbol
	return put(b, uint32(4))                                             // empty string table
}

// run writes one object per Windows architecture into dir.
func run(version, icoPath, dir string) error {
	ico, err := os.ReadFile(icoPath) // #nosec G304 G703 -- named by the release configuration
	if err != nil {
		return err
	}
	res, err := icons(ico)
	if err != nil {
		return fmt.Errorf("%s: %w", icoPath, err)
	}
	v, err := versionResource(version)
	if err != nil {
		return err
	}
	res = append(res, v)
	for name, t := range targets {
		if err := os.WriteFile(filepath.Join(dir, name), object(t.machine, t.reloc, res), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// check fails unless the program carries exactly the version block for version,
// so a missing or leftover resource file stops a build. The build hook runs for
// every target, so a file that is not an .exe passes.
func check(version, exe string) error {
	if !strings.HasSuffix(exe, ".exe") {
		return nil
	}
	v, err := versionResource(version)
	if err != nil {
		return err
	}
	f, err := pe.Open(exe)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // only read from
	if s := f.Section(".rsrc"); s != nil {
		data, err := s.Data()
		if err != nil {
			return err
		}
		// The linker copies the block as it is; only its address is relocated.
		if bytes.Contains(data, v.data) {
			return nil
		}
	}
	return fmt.Errorf("%s does not carry the version details for %s", exe, version)
}

func main() {
	var err error
	switch {
	case len(os.Args) == 4 && os.Args[1] == "-check":
		err = check(os.Args[2], os.Args[3])
	case len(os.Args) == 3:
		err = run(os.Args[1], os.Args[2], ".")
	default:
		fmt.Fprintln(os.Stderr, "usage: winres X.Y.Z file.ico | winres -check X.Y.Z program.exe")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
