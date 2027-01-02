package ui

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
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
			if !ok || lit.Kind != token.STRING && lit.Kind != token.CHAR {
				return true
			}
			// Decoded, or a symbol written as an escape would go unseen.
			value, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range value {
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
