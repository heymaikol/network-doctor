package app

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineImportReportWriteFailure(t *testing.T) {
	for _, complete := range []bool{true, false} {
		_, ospf := stageFRRBcast(t)
		captures := []string{tunnelEntry("links.json", "ip-link-r1", "r1", "ip -d -j link")}
		if complete {
			captures = append(captures, tunnelEntry("links-r2.json", "ip-link-r2", "r2", "ip -d -j link"))
		} else {
			editFRRJSON(t, ospf, func(m map[string]any) {
				frrManifestCapture(m, 2)["frr_version"] = "10.6.0"
			})
		}
		_, tunnels := writeTunnelFiles(t, map[string]string{
			"base.json": omittedInterfaceTopology, "links.json": tunnelLinks, "links-r2.json": tunnelLinks,
			"manifest.json": tunnelManifestText("base.json", captures...),
		})
		for _, tc := range []struct{ flag, manifest string }{
			{"--import-frr-ospf", ospf}, {"--import-tunnels", tunnels},
		} {
			for _, jsonOut := range []bool{false, true} {
				name, want := "complete", 0
				if !complete {
					name, want = "incomplete", 1
				}
				args := []string{tc.flag, tc.manifest}
				if jsonOut {
					name += "/json"
					args = append(args, "--json")
				} else {
					name += "/text"
				}
				t.Run(tc.flag+"/"+name, func(t *testing.T) {
					dir := t.TempDir()
					root := openRoot(t, dir)
					withTopology := func(path string) []string {
						return append(append([]string(nil), args...), "--write-topology", path)
					}
					goodPath := filepath.Join(dir, "good.json")
					var report, stderr bytes.Buffer
					if got := run(withTopology(goodPath), &report, &stderr); got != want || report.Len() < 16 || stderr.Len() != 0 {
						t.Fatalf("writable report: exit %d, expected %d; stderr %q", got, want, stderr.String())
					}
					checkTopology := func(name string) {
						t.Helper()
						if !complete {
							if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
								t.Fatalf("unexpected artifact after incomplete import: %v", err)
							}
							return
						}
						good, err := root.ReadFile("good.json")
						if err != nil {
							t.Fatal(err)
						}
						written, err := root.ReadFile(name)
						if err != nil || !bytes.Equal(good, written) {
							t.Fatalf("published topology missing or different: %v", err)
						}
					}
					var partial partialWriter
					for i, sink := range []io.Writer{failWriter{}, &partial} {
						stderr.Reset()
						name := []string{"refused.json", "partial.json"}[i]
						path := filepath.Join(dir, name)
						checkedSink := importReportSink(func(data []byte) (int, error) {
							checkTopology(name)
							return sink.Write(data)
						})
						if got := run(withTopology(path), checkedSink, &stderr); got != 2 || !strings.Contains(stderr.String(), "cannot write report: disk full") {
							t.Fatalf("unwritable report: exit %d, expected 2; stderr %q", got, stderr.String())
						}
						checkTopology(name)
					}
					if !bytes.Equal(partial.buf.Bytes(), report.Bytes()[:16]) {
						t.Fatalf("partial sink did not retain the first 16 report bytes")
					}
				})
			}
		}
	}
}

type importReportSink func([]byte) (int, error)

func (sink importReportSink) Write(data []byte) (int, error) { return sink(data) }
