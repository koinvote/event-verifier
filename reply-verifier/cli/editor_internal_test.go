package cli

// The raw-mode line editor (spec §2.3 items 3-9 and §11), fed byte strings
// in the pieces a terminal could deliver them in. The pty tests run the same
// editor end to end; these pin the cases they do not reach.

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

// chunks returns each piece from its own Read, then io.EOF.
type chunks struct{ pieces []string }

func (c *chunks) Read(p []byte) (int, error) {
	if len(c.pieces) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.pieces[0])
	c.pieces[0] = c.pieces[0][n:]
	if c.pieces[0] == "" {
		c.pieces = c.pieces[1:]
	}
	return n, nil
}

type editorLine struct {
	line     string
	overflow bool
	ev       event
}

// editLines reads lines until the editor reports anything but a line, or
// max lines.
func editLines(t *testing.T, max int, pieces ...string) ([]editorLine, string) {
	t.Helper()
	var echo bytes.Buffer
	e := &editor{in: &chunks{pieces: pieces}, echo: &echo}
	var out []editorLine
	for len(out) < max {
		line, overflow, ev := e.readLine()
		out = append(out, editorLine{line, overflow, ev})
		if ev != evLine {
			break
		}
	}
	return out, echo.String()
}

func TestEditorLines(t *testing.T) {
	ln := func(s string) editorLine { return editorLine{line: s, ev: evLine} }
	eof := editorLine{ev: evEOF}
	cancel := editorLine{ev: evCancel}
	cases := []struct {
		name   string
		pieces []string
		want   []editorLine
	}{
		{"CR ends a line", []string{"abc\r"}, []editorLine{ln("abc"), eof}},
		{"LF ends a line", []string{"abc\ndef\n"}, []editorLine{ln("abc"), ln("def"), eof}},
		{"CRLF is one line ending", []string{"a\r\nb\r\n\r\n"}, []editorLine{ln("a"), ln("b"), ln(""), eof}},
		{"CRLF split between reads", []string{"a\r", "\nb\r"}, []editorLine{ln("a"), ln("b"), eof}},
		{"LF not right after CR is a line ending", []string{"a\r\x1b[D\nb\r"}, []editorLine{ln("a"), ln(""), ln("b"), eof}},
		{"Ctrl-D on text does nothing", []string{"ab\x04c\r"}, []editorLine{ln("abc"), eof}},
		{"Ctrl-D on an empty line ends the input", []string{"\x04abc\r"}, []editorLine{eof}},
		{"Ctrl-D after backspacing to empty", []string{"a\x7f\x04"}, []editorLine{eof}},
		{"Ctrl-C cancels", []string{"ab\x03c\r"}, []editorLine{cancel}},
		{"arrow keys, Delete, Home dropped", []string{"a\x1b[Db\x1b[1;5Cc\x1b[3~d\x1bOHe\r"}, []editorLine{ln("abcde"), eof}},
		{"paste markers dropped", []string{"\x1b[200~abc\x1b[201~\r"}, []editorLine{ln("abc"), eof}},
		{"paste markers split between reads", []string{"\x1b[20", "0~ab", "c\x1b", "[201~\r"}, []editorLine{ln("abc"), eof}},
		{"Alt + key dropped", []string{"a\x1bxb\r"}, []editorLine{ln("ab"), eof}},
		{"ESC then Enter keeps the Enter", []string{"ab\x1b\r"}, []editorLine{ln("ab"), eof}},
		{"ESC then a non-ASCII character keeps it", []string{"a\x1b簽\r"}, []editorLine{ln("a簽"), eof}},
		{"an over-long CSI ends and the rest is text", []string{"\x1b[" + strings.Repeat("1", 40) + "x\r"}, []editorLine{ln(strings.Repeat("1", 8) + "x"), eof}},
		{"backspace by character", []string{"a簽\x7f\x08b\r"}, []editorLine{ln("b"), eof}},
		{"backspace on an empty line", []string{"\x7f\x08a\r"}, []editorLine{ln("a"), eof}},
		{"a character split between reads", []string{"\xe7\xb0", "\xbd\r"}, []editorLine{ln("簽"), eof}},
		{"tab is text", []string{"a\tb\r"}, []editorLine{ln("a\tb"), eof}},
		{"other control characters are not", []string{"a\x00\x15\x1ab\r"}, []editorLine{ln("ab"), eof}},
		{"input ends mid-line: the text is the last line", []string{"abc"}, []editorLine{ln("abc"), eof}},
		{"invalid UTF-8 is kept as bytes", []string{"a\xffb\r"}, []editorLine{ln("a\xffb"), eof}},
	}
	for _, c := range cases {
		got, _ := editLines(t, 10, c.pieces...)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: line %d is %+v, want %+v", c.name, i, got[i], c.want[i])
			}
		}
	}
}

// Spec §2.3 item 9: at most maxLineRunes characters are kept; the rest are
// dropped, whole, and the line says so.
func TestEditorOverflow(t *testing.T) {
	for _, c := range []struct {
		name string
		unit string
	}{{"ASCII", "a"}, {"two bytes", "é"}, {"three bytes", "簽"}} {
		got, _ := editLines(t, 2, strings.Repeat(c.unit, maxLineRunes+5)+"\r")
		if len(got) < 1 || got[0].ev != evLine || !got[0].overflow {
			t.Fatalf("%s: %+v", c.name, got)
		}
		if got[0].line != strings.Repeat(c.unit, maxLineRunes) {
			t.Errorf("%s: kept %d bytes, want %d characters", c.name, len(got[0].line), maxLineRunes)
		}
		if k := newTyped(got[0].line, got[0].overflow).runes; k != maxLineRunes {
			t.Errorf("%s: K = %d", c.name, k)
		}
	}
	got, _ := editLines(t, 2, strings.Repeat("a", maxLineRunes)+"\r")
	if got[0].overflow || len(got[0].line) != maxLineRunes {
		t.Errorf("exactly %d characters: overflow %v, %d kept", maxLineRunes, got[0].overflow, len(got[0].line))
	}
	// Backspace after the limit frees room for one more.
	got, _ = editLines(t, 2, strings.Repeat("a", maxLineRunes)+"\x7fb\r")
	if got[0].overflow || got[0].line != strings.Repeat("a", maxLineRunes-1)+"b" {
		t.Errorf("backspace at the limit: overflow %v, ends %q", got[0].overflow, got[0].line[len(got[0].line)-3:])
	}
}

// The echo shows what is kept, and what backspace removes is gone from
// the line. Answer v2 spec 6.6 rule three: the line is redrawn, with
// whichever of the usual sequences; what the terminal then shows is
// compared, not the bytes.
func TestEditorEcho(t *testing.T) {
	_, echo := editLines(t, 1, "ab\x1b[D簽\x7fc\x7f\r")
	if got := lineShown(echo); got != "ab" {
		t.Errorf("echo %q shows %q, want %q", echo, got, "ab")
	}
	_, echo = editLines(t, 1, "\x03")
	if echo != "" {
		t.Errorf("Ctrl-C echoed %q", echo)
	}
}

// lineShown is what the first row of a terminal shows after echo: CR goes
// to the start of the row, BS one column back, ESC [ K (0, 1, 2) clears,
// ESC [ n G goes to a column; a printable ASCII character takes one column
// and any other two (spec 6.6 rule one); the row ends at LF.
func lineShown(echo string) string {
	var row []rune // 0: the second column of a wide character
	c := 0
	put := func(r rune) {
		for len(row) <= c {
			row = append(row, ' ')
		}
		if row[c] == 0 && c > 0 {
			row[c-1] = ' '
		}
		row[c] = r
	}
	for i := 0; i < len(echo); {
		switch b := echo[i]; {
		case b == '\n':
			i = len(echo)
		case b == '\r':
			c, i = 0, i+1
		case b == '\b':
			c, i = max(0, c-1), i+1
		case b == 0x1b && i+1 < len(echo) && echo[i+1] == '[':
			j := i + 2
			for j < len(echo) && (echo[j] >= '0' && echo[j] <= '9') {
				j++
			}
			n := 0
			fmt.Sscanf(echo[i+2:j], "%d", &n)
			if j < len(echo) {
				switch echo[j] {
				case 'K':
					switch n {
					case 0:
						if c < len(row) {
							row = row[:c]
						}
					case 1:
						for k := 0; k <= c && k < len(row); k++ {
							row[k] = ' '
						}
					case 2:
						row = nil
					}
				case 'G':
					c = max(n, 1) - 1
				}
			}
			i = j + 1
		default:
			r, size := utf8.DecodeRuneInString(echo[i:])
			put(r)
			c++
			if !(r >= 0x20 && r <= 0x7e) {
				put(0)
				c++
			}
			i += size
		}
	}
	var b strings.Builder
	for _, r := range row {
		if r != 0 {
			b.WriteRune(r)
		}
	}
	return strings.TrimRight(b.String(), " ")
}
