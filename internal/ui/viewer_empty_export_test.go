package ui

import (
	"bytes"
	"encoding/base64"
	"io/fs"
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestViewerDoesNotExportEmptyPayload(t *testing.T) {
	ch := make(chan tea.Msg, 2)
	var dropped int64
	streamReader(strings.NewReader("\x1b[31m\x1b[0m\n"), "test-tool", "offline", 1, ch, &dropped)
	var sanitized []string
	select {
	case msg := <-ch:
		sanitized = []string{msg.(ToolOutputMsg).Line}
	default:
		t.Fatal("no emitted row for formatted empty line")
	}
	if len(sanitized) != 1 || sanitized[0] != "" {
		t.Fatalf("sanitized empty line not reproduced: %v", sanitized)
	}
	for _, tc := range []struct {
		name   string
		lines  []string
		filter string
		want   string
	}{
		{name: "not yet", lines: nil}, {name: "zero match", lines: []string{"existing synthetic output"}, filter: "unmatched"},
		{name: "one sanitized empty row", lines: sanitized},
		{name: "two sanitized empty rows", lines: []string{sanitized[0], sanitized[0]}},
		{name: "whitespace only", lines: []string{"  ", "\t"}},
		{name: "visible filtered", lines: []string{"existing synthetic output"}, filter: "synthetic", want: "existing synthetic output"},
		{name: "visible with whitespace", lines: []string{"  padded output  ", "\t"}, want: "  padded output  \n\t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newModel(nil, false)
			m.viewing = true
			m.width = 80
			m.height = 24
			m.cur.status = JobDone
			m.cur.lines = tc.lines
			m.filter = tc.filter
			m.refreshViewport()
			stash := reportWriteFile
			t.Cleanup(func() { reportWriteFile = stash })
			var saved []byte
			var saves int
			reportWriteFile = func(_ string, data []byte, _ fs.FileMode) error {
				saves++
				saved = append([]byte(nil), data...)
				return nil
			}
			sandboxedStderr, err := os.CreateTemp(t.TempDir(), "copy-control")
			if err != nil {
				t.Fatal(err)
			}
			old := os.Stderr
			os.Stderr = sandboxedStderr
			u, _ := m.Update(keyPress("y"))
			os.Stderr = old
			if err := sandboxedStderr.Close(); err != nil {
				t.Fatal(err)
			}
			out, err := os.ReadFile(sandboxedStderr.Name())
			if err != nil {
				t.Fatal(err)
			}
			y := asModel(t, u)
			u, _ = m.Update(keyPress("w"))
			w := asModel(t, u)
			if tc.want != "" {
				encoded := base64.StdEncoding.EncodeToString([]byte(tc.want))
				if saves != 1 || string(saved) != tc.want || !bytes.Contains(out, []byte("52;c;"+encoded)) {
					t.Errorf("nonempty output changed: saves=%d bytes=%d copy bytes=%d", saves, len(saved), len(out))
				}
				return
			}
			if saves != 0 || len(out) != 0 {
				t.Errorf("empty export saves=%d saved bytes=%d copy-request bytes=%d", saves, len(saved), len(out))
			}
			if !strings.Contains(y.notice, "No visible output") || !strings.Contains(w.notice, "No visible output") {
				t.Errorf("missing a clear empty export explanation: copy=%q save=%q", y.notice, w.notice)
			}
		})
	}
}
