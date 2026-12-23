package cli

// Answer v2 spec 6.7 item 4: what the third look at the output found no
// test held. Each of these holds now.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// fitShown keeps head, value and tail on one line when the value ends by
// column 80, the tail not counted; otherwise the first line is head and
// tail with no space left at its end, and the value follows on lines of
// its own, each after the continuation prefix, the first one too, each
// within 80 columns.
func TestFitShownLayout(t *testing.T) {
	head := "Receipt: unknown key ID "
	tail := ". Copy that key from the Koinvote verification page and run again with --receipt-pubkey <key>."
	value := func(cols int) string { return `"` + strings.Repeat("k", cols-2) + `"` }

	// Exactly 80 columns up to the end of the value: one line.
	at80 := value(80 - len(head))
	if got := fitShown(head, at80, tail); len(got) != 1 || got[0] != head+at80+tail {
		t.Errorf("value ending on column 80: %q", got)
	}
	// The tail is not counted: a long tail does not move the value.
	if got := fitShown(head, at80, tail+strings.Repeat(" more", 20)); len(got) != 1 {
		t.Errorf("value ending on column 80, a long tail: %d lines", len(got))
	}
	// Column 81: the value on lines of its own.
	at81 := value(81 - len(head))
	got := fitShown(head, at81, tail)
	if len(got) < 2 {
		t.Fatalf("value ending on column 81: %q", got)
	}
	if got[0] != strings.TrimRight(head, " ")+tail {
		t.Errorf("first line %q, want %q", got[0], strings.TrimRight(head, " ")+tail)
	}
	for i, l := range got[1:] {
		if !strings.HasPrefix(l, continuationPrefix) {
			t.Errorf("value line %d has no continuation prefix: %q", i+1, l)
		}
		if displayWidth(l) > 80 {
			t.Errorf("value line %d takes %d columns", i+1, displayWidth(l))
		}
	}
	if joined := strings.ReplaceAll(strings.Join(got[1:], "\n"), "\n"+continuationPrefix, ""); joined != continuationPrefix+at81 {
		t.Errorf("value lines %q do not join to the value", got[1:])
	}

	// With no tail, the first line ends where the head's words do.
	long := value(200)
	got = fitShown("Signature file: cannot read the file: ", long, "")
	if got[0] != "Signature file: cannot read the file:" {
		t.Errorf("first line %q has white space at its end, or more", got[0])
	}
	for i, l := range got {
		if strings.HasSuffix(l, " ") {
			t.Errorf("line %q ends in white space", l)
		}
		if i > 0 && (!strings.HasPrefix(l, continuationPrefix) || displayWidth(l) > 80) {
			t.Errorf("value line %d: %q, want the continuation prefix and at most 80 columns", i, l)
		}
	}
}

// editWithPrompt reads one line with the editor, after prompt, and returns
// it and what was echoed.
func editWithPrompt(t *testing.T, prompt string, pieces ...string) (editorLine, string) {
	t.Helper()
	var echo bytes.Buffer
	e := &editor{in: &chunks{pieces: pieces}, echo: &echo, prompt: prompt}
	e.write(prompt) // as readInteractive does
	line, overflow, ev := e.readLine()
	e.flush()
	return editorLine{line, overflow, ev}, echo.String()
}

// " … (N characters)": N counts characters, not bytes, and those dropped
// past the limit of a line; and a line ended by the end of the input, not
// by Enter, is told the same way.
func TestEchoCount(t *testing.T) {
	prompt := "Bitcoin address: "
	tail := func(n int) string { return fmt.Sprintf(" … (%d characters)", n) }
	for _, c := range []struct {
		name, input string
		n           int
	}{
		{"wide characters", strings.Repeat("中", 40) + "\r", 40},
		{"past the limit of a line", strings.Repeat("a", maxLineRunes+4) + "\r", maxLineRunes + 4},
		{"ended by the end of the input", strings.Repeat("b", 70), 70},
		{"wide characters ended by the end of the input", strings.Repeat("語", 50), 50},
	} {
		_, echo := editWithPrompt(t, prompt, c.input)
		if shown := lineShown(echo); !strings.HasSuffix(shown, tail(c.n)) || !strings.HasPrefix(shown, prompt) {
			t.Errorf("%s: the line shows %q, want %q, the start of it and %q", c.name, shown, prompt, tail(c.n))
		}
		if !strings.HasSuffix(echo, "\r\n") {
			t.Errorf("%s: the echo %q does not end the row", c.name, echo[max(0, len(echo)-40):])
		}
	}
}
