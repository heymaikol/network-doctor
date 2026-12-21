package ui

import (
	"strings"
	"unicode/utf8"
)

// isCanonicalSimpleSGR reports whether CSI SGR parameter string params is a
// single non-reverse, non-background, non-underline style whose canonical
// cellbuf.Style.Sequence() representation equals "\x1b[" + params + "m".
// Such styles have cellbuf's hasBlankStyle() == true, so spaces remain
// word-wrap breakpoints and line-break style reset/restore matches cellbuf.Wrap
// byte-for-byte.
func isCanonicalSimpleSGR(params string) bool {
	if params == "" {
		return false
	}
	rest := params
	// Optional leading "1;" (Bold) or "2;" (Faint), matching cellbuf's attribute
	// order (Bold, Faint, ... before ForegroundColor).
	if rest == "1" || rest == "2" {
		return true
	}
	if strings.HasPrefix(rest, "1;") {
		rest = rest[2:]
		if rest == "2" {
			return true
		}
		rest = strings.TrimPrefix(rest, "2;")
	} else {
		rest = strings.TrimPrefix(rest, "2;")
	}
	return isCanonicalForegroundSGR(rest)
}

func isCanonicalForegroundSGR(s string) bool {
	// Standard 30-37 or bright 90-97 foreground.
	if len(s) == 2 && (s[0] == '3' || s[0] == '9') && s[1] >= '0' && s[1] <= '7' {
		return true
	}
	// 256-color foreground: 38;5;N with N in [16, 255] (0..15 normalize to 30..37/90..97).
	if strings.HasPrefix(s, "38;5;") {
		n, ok := parseCanonicalUint8(s[5:])
		return ok && n >= 16
	}
	// TrueColor foreground: 38;2;R;G;B with canonical decimal octets 0..255.
	if strings.HasPrefix(s, "38;2;") {
		rem := s[5:]
		i := strings.IndexByte(rem, ';')
		if i <= 0 {
			return false
		}
		if _, ok := parseCanonicalUint8(rem[:i]); !ok {
			return false
		}
		rem = rem[i+1:]
		j := strings.IndexByte(rem, ';')
		if j <= 0 {
			return false
		}
		if _, ok := parseCanonicalUint8(rem[:j]); !ok {
			return false
		}
		_, ok := parseCanonicalUint8(rem[j+1:])
		return ok
	}
	return false
}

func parseCanonicalUint8(s string) (uint8, bool) {
	if len(s) == 0 || len(s) > 3 {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	v := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		v = v*10 + int(s[i]-'0')
	}
	if v > 255 {
		return 0, false
	}
	return uint8(v), true
}

// appendWrappedColumnFast mirrors columnLines's lipgloss.NewStyle().Width(width).Render(s)
// followed by trailing-space trim and space-padding to width, for strings made
// solely of printable ASCII, newlines, narrow UI runes, and simple non-stacked
// foreground/bold/faint CSI SGR spans. It returns (out, true) on exact parity
// or (dst, false) whenever full cellbuf/lipgloss semantics are needed.
func appendWrappedColumnFast(dst []string, s string, width int) ([]string, bool) {
	if width < 1 {
		return dst, false
	}
	if len(s) == 0 {
		return append(dst, padSpaces(width)), true
	}

	var (
		lineArr  [256]byte
		wordArr  [64]byte
		lineBuf  = lineArr[:0]
		wordBuf  = wordArr[:0]
		spaceCnt int
		curWidth int
		wordLen  int
		style    string
		curStyle string
		out      = dst
	)

	flushLine := func(emitStyleReset bool) bool {
		if emitStyleReset && curStyle != "" {
			lineBuf = append(lineBuf, "\x1b[m"...)
		}
		trimmedLen := len(lineBuf)
		for trimmedLen > 0 && lineBuf[trimmedLen-1] == ' ' {
			trimmedLen--
		}
		w := curWidth - (len(lineBuf) - trimmedLen)
		if w > width {
			// Trailing spaces preceded an SGR reset or overflowed past width;
			// fall back to lipgloss + ansi.Cut for exact column capping.
			return false
		}
		lineBuf = lineBuf[:trimmedLen]
		if w < width {
			lineBuf = append(lineBuf, padSpaces(width-w)...)
		}
		out = append(out, string(lineBuf))
		lineBuf = lineBuf[:0]
		curWidth = 0
		spaceCnt = 0
		if emitStyleReset && curStyle != "" {
			lineBuf = append(lineBuf, curStyle...)
		}
		return true
	}

	addSpace := func() {
		if spaceCnt > 0 {
			curWidth += spaceCnt
			lineBuf = append(lineBuf, padSpaces(spaceCnt)...)
			spaceCnt = 0
		}
	}

	addWord := func() {
		if len(wordBuf) == 0 {
			return
		}
		curStyle = style
		addSpace()
		curWidth += wordLen
		lineBuf = append(lineBuf, wordBuf...)
		wordBuf = wordBuf[:0]
		wordLen = 0
	}

	for i := 0; i < len(s); {
		b := s[i]
		if b == '\n' {
			if wordLen == 0 {
				if curWidth+spaceCnt <= width && spaceCnt > 0 {
					lineBuf = append(lineBuf, padSpaces(spaceCnt)...)
					curWidth += spaceCnt
				}
				spaceCnt = 0
			}
			addWord()
			if !flushLine(true) {
				return dst, false
			}
			i++
			continue
		}
		if b == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			pStart := i + 2
			j := pStart
			for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
				j++
			}
			if j < len(s) && s[j] == 'm' {
				params := s[pStart:j]
				seq := s[i : j+1]
				if params == "" || params == "0" {
					style = ""
				} else if style == "" && isCanonicalSimpleSGR(params) {
					style = seq
				} else {
					return dst, false
				}
				wordBuf = append(wordBuf, seq...)
				i = j + 1
				continue
			}
			return dst, false
		}
		if b == ' ' {
			addWord()
			spaceCnt++
			i++
			continue
		}
		if b == '-' {
			addSpace()
			if curWidth+wordLen+1 <= width {
				addWord()
				lineBuf = append(lineBuf, '-')
				curWidth++
				i++
				continue
			}
			if wordLen+1 > width {
				addWord()
			}
			wordBuf = append(wordBuf, '-')
			wordLen++
			if curWidth+wordLen+spaceCnt > width {
				if !flushLine(true) {
					return dst, false
				}
			}
			i++
			continue
		}
		if b >= 0x21 && b <= 0x7e {
			if wordLen+1 > width {
				addWord()
			}
			wordBuf = append(wordBuf, b)
			wordLen++
			if curWidth+wordLen+spaceCnt > width {
				if !flushLine(true) {
					return dst, false
				}
			}
			i++
			continue
		}
		if b >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r != utf8.RuneError && r != '\u00a0' && isNarrowUIRune(r) {
				if wordLen+1 > width {
					addWord()
				}
				wordBuf = append(wordBuf, s[i:i+size]...)
				wordLen++
				if curWidth+wordLen+spaceCnt > width {
					if !flushLine(true) {
						return dst, false
					}
				}
				i += size
				continue
			}
		}
		return dst, false
	}

	if wordLen == 0 {
		if curWidth+spaceCnt <= width && spaceCnt > 0 {
			lineBuf = append(lineBuf, padSpaces(spaceCnt)...)
			curWidth += spaceCnt
		}
		spaceCnt = 0
	}
	addWord()
	if curStyle != "" {
		// Unclosed SGR at EOF: let lipgloss handle reset/padding parity.
		return dst, false
	}
	if !flushLine(false) {
		return dst, false
	}
	return out, true
}

// countWrappedFast returns the exact display-line count lipgloss.NewStyle().Width(width).Render(s)
// produces without allocating wrapped strings, or (0, false) when full cellbuf
// semantics are required.
func countWrappedFast(s string, width int) (int, bool) {
	if width < 1 {
		return 0, false
	}
	if len(s) == 0 {
		return 1, true
	}
	lines := 1
	curWidth := 0
	wordLen := 0
	spaceCnt := 0
	styleOpen := false

	addSpace := func() {
		curWidth += spaceCnt
		spaceCnt = 0
	}
	addWord := func() {
		if wordLen == 0 {
			return
		}
		addSpace()
		curWidth += wordLen
		wordLen = 0
	}
	addNewline := func() {
		lines++
		curWidth = 0
		spaceCnt = 0
	}

	for i := 0; i < len(s); {
		b := s[i]
		if b == '\n' {
			if wordLen == 0 {
				if curWidth+spaceCnt > width {
					curWidth = 0
				} else {
					curWidth += spaceCnt
				}
				spaceCnt = 0
			}
			addWord()
			addNewline()
			i++
			continue
		}
		if b == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			pStart := i + 2
			j := pStart
			for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
				j++
			}
			if j < len(s) && s[j] == 'm' {
				params := s[pStart:j]
				if params == "" || params == "0" {
					styleOpen = false
				} else if !styleOpen && isCanonicalSimpleSGR(params) {
					styleOpen = true
				} else {
					return 0, false
				}
				i = j + 1
				continue
			}
			return 0, false
		}
		if b == ' ' {
			addWord()
			spaceCnt++
			i++
			continue
		}
		if b == '-' {
			addSpace()
			if curWidth+wordLen+1 <= width {
				addWord()
				curWidth++
				i++
				continue
			}
			if wordLen+1 > width {
				addWord()
			}
			wordLen++
			if curWidth+wordLen+spaceCnt > width {
				addNewline()
			}
			i++
			continue
		}
		if b >= 0x21 && b <= 0x7e {
			if wordLen+1 > width {
				addWord()
			}
			wordLen++
			if curWidth+wordLen+spaceCnt > width {
				addNewline()
			}
			i++
			continue
		}
		if b >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r != utf8.RuneError && r != '\u00a0' && isNarrowUIRune(r) {
				if wordLen+1 > width {
					addWord()
				}
				wordLen++
				if curWidth+wordLen+spaceCnt > width {
					addNewline()
				}
				i += size
				continue
			}
		}
		return 0, false
	}
	return lines, true
}
