package cli

// The raw-mode line editor (spec §2.3 items 3-9 and §11), fed byte strings
// in the pieces a terminal could deliver them in. The pty tests run the same
// editor end to end; these pin the cases they do not reach.

import (
	"bytes"
	"io"
	"strings"
	"testing"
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

// The echo shows what is kept and erases what backspace removes, two
// columns for a wide character.
func TestEditorEcho(t *testing.T) {
	_, echo := editLines(t, 1, "ab\x1b[D簽\x7fc\x7f\r")
	if want := "ab簽\b\b  \b\bc\b \b\r\n"; echo != want {
		t.Errorf("echo %q, want %q", echo, want)
	}
	_, echo = editLines(t, 1, "\x03")
	if echo != "" {
		t.Errorf("Ctrl-C echoed %q", echo)
	}
}

func TestDisplayable(t *testing.T) {
	for in, want := range map[string]string{
		"bc1qexample":                "bc1qexample",
		"koinvote.com | type:single": "koinvote.com | type:single",
		"中文 é":                       "中文 é",
		"a\x1b[2Jb":                  `a\x1b[2Jb`,
		"a\nb\rc\td":                 `a\nb\rc\td`,
		"x\u202ey":                   `x\u202ey`,
		"x\u009by":                   `x\u009by`,
		"x\xffy":                     `x\xffy`,
	} {
		if got := displayable(in); got != want {
			t.Errorf("displayable(%q) = %q, want %q", in, got, want)
		}
	}
}
