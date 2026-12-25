package ui

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// drawnEverywhere are the symbols seen in a real Windows console with its own
// font. Others show as a box there. Try a new one there before adding it.
const drawnEverywhere = "←↑→↓─━│┃┊┏┓└┗┛├┝┣┥┫╌╭╮╯╰▸◆○●✓✗"

func TestSymbolsAreDrawnByTheWindowsConsole(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok {
				return true
			}
			for _, r := range lit.Value {
				if r <= unicode.MaxLatin1 || !unicode.IsSymbol(r) {
					continue
				}
				if seen++; !strings.ContainsRune(drawnEverywhere, r) {
					t.Errorf("%s draws %q (%U), which the Windows console may show as a box", name, r, r)
				}
			}
			return true
		})
	}
	if seen == 0 {
		t.Fatal("found no symbol at all")
	}
}
