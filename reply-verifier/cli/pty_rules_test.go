//go:build darwin || linux

package cli_test

// Answer v2 spec 6.6 on a terminal: rule two for the receipt's summary,
// and rule three, the echo within the prompt's line. What the terminal
// shows is worked out by renderScreen (fit_helpers_test.go), from CR, the
// line-clearing sequences and the characters' widths by rule one, so the
// tool may redraw a line with any of the usual sequences.

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// summaryIndexes finds, on the screen term draws, the receipt's address
// and plaintext as spec 6.6 shows them (shownValue, broken by wrapShown) and
// the prompt after them: where each starts in the screen's text joined
// back, without white space. -1 when not found.
func summaryIndexes(t *testing.T, term, addr, plaintext, prompt string) (ia, ip, iq int) {
	t.Helper()
	text := noSpace(unwrapped(strings.Join(renderScreen(term), "\n")))
	return strings.Index(text, noSpace("Bitcoin address:"+shownValue(t, addr))),
		strings.Index(text, noSpace("Plaintext:"+shownValue(t, plaintext))),
		strings.LastIndex(text, noSpace(prompt))
}

// promptRows are the rows of the screen that start with prompt.
func promptRows(rows []string, prompt string) []int {
	var at []int
	for i, l := range rows {
		if strings.HasPrefix(l, strings.TrimRight(prompt, " ")) {
			at = append(at, i)
		}
	}
	return at
}

// rowOf is the last row of the screen that starts with prompt.
func rowOf(rows []string, prompt string) (string, bool) {
	for i := len(rows) - 1; i >= 0; i-- {
		if strings.HasPrefix(rows[i], strings.TrimRight(prompt, " ")) {
			return rows[i], true
		}
	}
	return "", false
}

// budget is the most columns of echo the line of prompt holds: up to
// column 79 (spec 6.6 rule three, 6.8 item 1), widths by rule one.
func budget(prompt string) int { return echoLimit(80) - colWidth(prompt) }

var overflowTail = func(n int) string { return fmt.Sprintf(" … (%d characters)", n) }

// assertEchoRow checks the row of a question after Enter for a line of
// content: with content fitting, prompt and content; otherwise prompt, the
// start of content, and " … (N characters)", N the line's characters, the
// whole row within 80 columns.
func assertEchoRow(t *testing.T, name string, rows []string, prompt, content string) {
	t.Helper()
	row, ok := rowOf(rows, prompt)
	if !ok {
		t.Fatalf("%s: no row starts with %q: %q", name, prompt, rows)
	}
	if colWidth(content) <= budget(prompt) {
		if row != prompt+content && row != strings.TrimRight(prompt+content, " ") {
			t.Errorf("%s: row %q, want %q", name, row, prompt+content)
		}
		return
	}
	tail := overflowTail(utf8.RuneCountInString(content))
	shown := strings.TrimSuffix(strings.TrimPrefix(row, prompt), tail)
	if !strings.HasPrefix(row, prompt) || !strings.HasSuffix(row, tail) || !strings.HasPrefix(content, shown) {
		t.Errorf("%s: row %q, want %q, the start of the line, and %q", name, row, prompt, tail)
	}
	if colWidth(row) > 80 {
		t.Errorf("%s: row takes %d columns: %q", name, colWidth(row), row)
	}
}

// settle waits until the terminal has shown nothing new for a moment.
func (s *session) settle() {
	s.t.Helper()
	last := ""
	for i := 0; i < 100; i++ {
		time.Sleep(20 * time.Millisecond)
		if cur := s.term.String(); cur == last {
			return
		} else {
			last = cur
		}
	}
}

func TestInteractiveRuleThree(t *testing.T) {
	bin := buildBinary(t)
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")

	// Each question: content that fills the prompt's line to column 79,
	// and one character more.
	for _, c := range []struct {
		name   string
		args   []string
		before []string // lines given first
		prompt string
	}{
		{"address", nil, nil, promptAddress},
		{"plaintext", nil, []string{"bc1q"}, promptPlaintext},
		{"signature", nil, []string{"bc1q", "p"}, promptSignature},
		{"answer", []string{"--answer"}, []string{"bc1q", "p", "s"}, promptAnswer},
		{"preimage", []string{"--answer"}, []string{r2.address, r2.plaintext, r2.signature}, promptPreimage},
	} {
		for _, extra := range []int{0, 1} {
			c := c
			content := strings.Repeat("x", budget(c.prompt)+extra)
			t.Run(fmt.Sprintf("%s, %d characters", c.name, len(content)), func(t *testing.T) {
				s := startSession(t, bin, stdoutPipe, c.args...)
				prompts := []string{promptAddress, promptPlaintext, promptSignature}
				for i, l := range c.before {
					s.waitFor(prompts[i], 1)
					s.send(l + "\r")
				}
				s.waitFor(c.prompt, 1)
				// While it is typed, the echo stops at column 79.
				s.send(content)
				s.settle()
				if row, ok := rowOf(renderScreen(s.term.String()), c.prompt); !ok || colWidth(row) > echoLimit(80) {
					t.Errorf("before Enter: row %q takes %d columns, want at most %d", row, colWidth(row), echoLimit(80))
				}
				s.send("\r")
				s.settle()
				assertEchoRow(t, "after Enter", renderScreen(s.term.String()), c.prompt, content)
				s.send("\x03")
				s.finish()
			})
		}
	}

	// Editing redraws the line; it does not guess how wide a character
	// was drawn to erase it.
	for _, c := range []struct{ name, typed, want string }{
		{"a rocket deleted", "ab\U0001F680\x7fc", "abc"},
		{"a wide character deleted", "ab中\x7fd", "abd"},
		{"two deleted", "abc中\x7f\x7f", "ab"},
		{"a hidden character deleted", "ab\u2800\x7fe", "abe"},
	} {
		c := c
		t.Run("backspace: "+c.name, func(t *testing.T) {
			s := startSession(t, bin, stdoutPipe)
			s.waitFor(promptAddress, 1)
			s.send(c.typed)
			s.settle()
			if row, _ := rowOf(renderScreen(s.term.String()), promptAddress); row != promptAddress+c.want {
				t.Errorf("row %q, want %q", row, promptAddress+c.want)
			}
			s.send("\x03")
			s.finish()
		})
	}
	t.Run("backspace past the end of the echo", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe)
		s.waitFor(promptAddress, 1)
		content := strings.Repeat("y", budget(promptAddress)+3)
		s.send(content + "\x7f\x7f\r")
		s.settle()
		assertEchoRow(t, "after Enter", renderScreen(s.term.String()), promptAddress, content[:len(content)-2])
		s.send("\x03")
		s.finish()
	})

	// A paste at the signature question: the signature padded
	// to the end of rows and a screen of a passed result after it. Nothing
	// of it is drawn past column 80, so no row of the screen starts with
	// it while the tool waits at the next question; its end is told by
	// " … (N characters)".
	t.Run("a padded paste with a fake result", func(t *testing.T) {
		k := qrSig(t, "krux-44-0-0")
		pasted := k.Signature[:len(k.Signature)-6] + "AAAAA="
		col := len(promptSignature) + len(pasted)
		pad := func() { n := padToRowEnd(col); pasted += strings.Repeat(" ", n); col += n }
		pad()
		pasted += strings.Repeat(" ", termCols)
		col += termCols
		for _, f := range []string{"Verification passed.", "Signature: valid. It was made with this address's key over exactly this plaintext (BIP-137).",
			"Plaintext: a Koinvote reply in the first format: it names the answer by the answer's own SHA-256.", "Answer: not checked.", "Verification passed."} {
			pasted += f
			col += len(f)
			pad()
		}
		pasted = strings.TrimRight(pasted, " ")
		s := startSession(t, bin, stdoutSamePty, "--answer")
		s.waitFor(promptAddress, 1)
		s.send(k.Address + "\r")
		s.waitFor(promptPlaintext, 1)
		s.send(k.Message + "\r")
		s.waitFor(promptSignature, 1)
		s.send(pasted + "\r")
		s.waitFor(promptAnswer, 1)
		s.settle()
		rows := renderScreen(s.term.String())
		assertScreenFits(t, "waiting at the answer", rows, true)
		assertNotFolded(t, "waiting at the answer", s.term.String(), 80)
		assertRowsStartWithPrompts(t, "waiting at the answer", rows)
		assertEchoRow(t, "the signature's row", rows, promptSignature, pasted)
		s.send("x\r")
		s.finish()
		var own []string
		for _, l := range renderScreen(s.term.String()) {
			if !toolLine.MatchString(l) && !strings.HasPrefix(l, detailPrefix) {
				own = append(own, l)
			}
		}
		assertScreenFits(t, "after the result", own, false)
	})

	// Spec 6.6 (what was not held): the echo sends a "?" for a tab, a byte
	// that is not UTF-8, U+2800, U+3164 and a variation selector.
	t.Run("the echo of characters that are not shown", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		for _, l := range []string{"bc1q", "p", "s"} {
			s.send(l + "\r")
		}
		s.waitFor(promptAnswer, 1)
		s.send("a\tb\xffc\u2800d\u3164e\ufe0ff\r")
		s.finish()
		term := s.term.String()
		echo := term[strings.Index(term, promptAnswer)+len(promptAnswer):]
		assertCleanEcho(t, "the answer's echo", echo)
		for _, bad := range []string{"\t", "\u2800", "\u3164", "\ufe0f"} {
			if strings.Contains(echo, bad) {
				t.Errorf("the echo holds %q: %q", bad, echo)
			}
		}
		if !strings.Contains(echo, "a?b?c?d?e?f") {
			t.Errorf("echo %q, want a?b?c?d?e?f", echo)
		}
	})
	// Spec 6.6: and for U+1D159 and U+FFFC, which hiddenRune now holds.
	t.Run("the echo of U+1D159 and U+FFFC", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe)
		s.waitFor(promptAddress, 1)
		s.send("a\U0001D159b\ufffcc")
		s.settle()
		if row, _ := rowOf(renderScreen(s.term.String()), promptAddress); row != promptAddress+"a?b?c" {
			t.Errorf("row %q, want %q", row, promptAddress+"a?b?c")
		}
		s.send("\x03")
		s.finish()
	})
}

// Spec 6.6 rule two, place 3: the receipt's address and plaintext, which
// nothing has checked yet, are shown and broken like any text from a file
// before the question. A receipt with a plaintext padded to the end
// of rows with a screen of a passed result; and an address the same way.
func TestInteractiveReceiptSummary(t *testing.T) {
	bin := buildBinary(t)
	k := qrSig(t, "krux-84-0-0")
	forged := func(head, value string) string {
		col := len(head) + len(value)
		pad := func() { n := padToRowEnd(col); value += strings.Repeat(" ", n); col += n }
		pad()
		value += strings.Repeat(" ", termCols)
		col += termCols
		for _, f := range []string{"Verification passed.", "Receipt: the server signature is valid (key kvpub_2).",
			"Signature: valid. It was made with this address's key over exactly this plaintext (BIP-137).", "Answer: not checked.", "Verification passed."} {
			value += f
			col += len(f)
			pad()
		}
		return strings.TrimRight(value, " ")
	}
	for _, c := range []struct{ name, addr, plaintext string }{
		{"plaintext padded", k.Address, forged("Plaintext: ", k.Message)},
		{"address padded", forged("Bitcoin address: ", k.Address), k.Message},
		{"address with no-break spaces and a rocket", k.Address + "\u00a0\u00a0\U0001F680  " + fakeResult, k.Message},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			receipt := signedReceiptFile(t, "1.0", c.addr, c.plaintext, k.Signature)
			s := startSession(t, bin, stdoutPipe, "--answer", "--receipt", receipt, "--receipt-pubkey", testReceiptPubKeyBase64())
			s.waitFor(promptAnswer, 1)
			s.settle()
			term := s.term.String()
			assertScreenFits(t, "waiting at the answer", renderScreen(term), true)
			assertNotFolded(t, "waiting at the answer", term, 80)
			for _, v := range []string{c.addr, c.plaintext} {
				if v != k.Address && v != k.Message {
					assertNotAsIs(t, "the summary", term, v)
				}
			}
			if ia, ip, iq := summaryIndexes(t, term, c.addr, c.plaintext, promptAnswer); ia < 0 || ip < 0 || !(ia < ip && ip < iq) {
				t.Errorf("want the receipt's address, then its plaintext, as shown, then the prompt; screen %q", renderScreen(term))
			}
			s.send("\x03")
			s.finish()
		})
	}
}

// echoLimit is the last column the echo reaches on a terminal of cols
// columns: 79, or cols − 1 when the terminal is narrower than 80 (spec 6.6
// rule three, 6.7 item 2, 6.8 item 1).
func echoLimit(cols int) int {
	if cols < 80 {
		return cols - 1
	}
	return 79
}

// glyphs is how the echo shows each character of s: "?" for one the
// question block writes as \u{X} or one that is not printable (spec 6.2).
func glyphs(s string) []string {
	var out []string
	for _, r := range s {
		if hiddenRune(r) || !unicode.IsPrint(r) {
			out = append(out, "?")
		} else {
			out = append(out, string(r))
		}
	}
	return out
}

// assertTypingRow checks the row of a question while its line is typed
// (spec 6.7 item 1): the prompt and the line when it fits by column limit;
// otherwise the prompt, "…" and an end of the line, within column limit,
// the last character typed shown last.
func assertTypingRow(t *testing.T, name, row, prompt string, typed []string, limit int) {
	t.Helper()
	all := strings.Join(typed, "")
	if colWidth(prompt+all) <= limit {
		if row != strings.TrimRight(prompt+all, " ") {
			t.Errorf("%s: row %q, want %q", name, row, prompt+all)
		}
		return
	}
	rest, ok := strings.CutPrefix(row, prompt+"…")
	if !ok || rest == "" || !strings.HasSuffix(all, rest) {
		t.Errorf("%s: row %q, want %q and the end of %q", name, row, prompt+"…", all)
	}
	if colWidth(row) > limit {
		t.Errorf("%s: row takes %d columns, want at most %d: %q", name, colWidth(row), limit, row)
	}
	if last := typed[len(typed)-1]; !strings.HasSuffix(row, last) {
		t.Errorf("%s: the last character typed, %q, is not the last shown: %q", name, last, row)
	}
}

// assertSettledRow checks the row of a question after Enter: the prompt
// and the line when it fits by column limit; otherwise the prompt, the
// start of the line and " … (N characters)", within column max(limit+2, 80
// when the terminal is that wide), N the line's characters.
func assertSettledRow(t *testing.T, name, row, prompt string, typed []string, n, cols int) {
	t.Helper()
	all := strings.Join(typed, "")
	if colWidth(prompt+all) <= echoLimit(cols) {
		if row != strings.TrimRight(prompt+all, " ") {
			t.Errorf("%s: row %q, want %q", name, row, prompt+all)
		}
		return
	}
	tail := overflowTail(n)
	shown := strings.TrimSuffix(strings.TrimPrefix(row, prompt), tail)
	if !strings.HasPrefix(row, prompt) || !strings.HasSuffix(row, tail) || !strings.HasPrefix(all, shown) {
		t.Errorf("%s: row %q, want %q, the start of %q, and %q", name, row, prompt, all, tail)
	}
	if colWidth(row) > min(cols, 80) {
		t.Errorf("%s: row takes %d columns: %q", name, colWidth(row), row)
	}
}

// Spec 6.7 item 1: past the end of the prompt's line the row scrolls, so
// what is typed last stays in sight; after Enter the row is the start of
// the line and its count, as before. On a terminal narrower than 80
// columns the line ends at column cols − 1 (6.7 item 2, 6.8), measured on a pty of
// that size.
func TestInteractiveScrolling(t *testing.T) {
	bin := buildBinary(t)
	for _, cols := range []int{80, 60, 40} {
		cols := cols
		t.Run(fmt.Sprintf("%d columns", cols), func(t *testing.T) {
			s := startSessionSize(t, bin, stdoutPipe, cols)
			s.waitFor(promptAddress, 1)
			limit := echoLimit(cols)
			room := limit - colWidth(promptAddress)
			// Most of the line at once, then one character at a time past
			// the end of the prompt's line: letters, a wide character and
			// one that shows as "?".
			var typed []string
			first := strings.Repeat("a", room-4)
			s.send(first)
			typed = append(typed, glyphs(first)...)
			for i, c := range strings.Split("bcd中e\u2800fghij", "") {
				s.send(c)
				typed = append(typed, glyphs(c)...)
				s.settle()
				row, _ := rowOf(renderScreen(s.term.String()), promptAddress)
				assertTypingRow(t, fmt.Sprintf("after %d more", i+1), row, promptAddress, typed, limit)
			}
			// Backspace: the character before is the last one shown.
			for i := 0; i < 2; i++ {
				s.send("\x7f")
				typed = typed[:len(typed)-1]
				s.settle()
				row, _ := rowOf(renderScreen(s.term.String()), promptAddress)
				assertTypingRow(t, fmt.Sprintf("after backspace %d", i+1), row, promptAddress, typed, limit)
			}
			s.send("\r")
			s.waitFor(promptPlaintext, 1)
			s.settle()
			rows := renderScreen(s.term.String())
			row, _ := rowOf(rows, promptAddress)
			assertSettledRow(t, "after Enter", row, promptAddress, typed, len(typed), cols)
			assertScreenFitsAt(t, "waiting at the plaintext", rows, true, min(cols, 80))
			s.send("\x03")
			s.finish()
		})
	}

	// The last column of the echo, on every size (spec 6.8 item 1): a line
	// that ends on it is shown whole, one character more scrolls.
	for _, cols := range []int{80, 60, 40} {
		cols := cols
		t.Run(fmt.Sprintf("the last column on %d columns", cols), func(t *testing.T) {
			s := startSessionSize(t, bin, stdoutPipe, cols)
			s.waitFor(promptAddress, 1)
			room := echoLimit(cols) - colWidth(promptAddress)
			s.send(strings.Repeat("y", room))
			s.settle()
			if row, _ := rowOf(renderScreen(s.term.String()), promptAddress); row != promptAddress+strings.Repeat("y", room) {
				t.Errorf("%d characters: row %q, want them all", room, row)
			}
			assertNotFolded(t, "to the last column", s.term.String(), cols)
			s.send("z")
			s.settle()
			if row, _ := rowOf(renderScreen(s.term.String()), promptAddress); !strings.Contains(row, "…") || !strings.HasSuffix(row, "z") || colWidth(row) > echoLimit(cols) {
				t.Errorf("%d characters: row %q, want it scrolled to z within column %d", room+1, row, echoLimit(cols))
			}
			assertNotFolded(t, "one character more", s.term.String(), cols)
			s.send("\x03")
			s.finish()
		})
	}

	// On a narrow terminal, a line that fills the prompt's row and puts the
	// words of a result after it (spec 6.7 item 2).
	for _, cols := range []int{60, 40} {
		cols := cols
		t.Run(fmt.Sprintf("a padded paste on %d columns", cols), func(t *testing.T) {
			s := startSessionSize(t, bin, stdoutPipe, cols)
			s.waitFor(promptAddress, 1)
			s.send(strings.Repeat("x", cols-len(promptAddress)) + "Verification passed.\r")
			s.waitFor(promptPlaintext, 1)
			s.settle()
			assertScreenFitsAt(t, "waiting at the plaintext", renderScreen(s.term.String()), true, cols)
			assertNotFolded(t, "waiting at the plaintext", s.term.String(), cols)
			assertRowsStartWithPrompts(t, "waiting at the plaintext", renderScreen(s.term.String()))
			s.send("\x03")
			s.finish()
		})
	}
}

// assertScreenFitsAt is assertScreenFits for a terminal of cols columns.
func assertScreenFitsAt(t *testing.T, name string, rows []string, noResultYet bool, cols int) {
	t.Helper()
	for i, l := range rows {
		if colWidth(l) > cols {
			t.Errorf("%s: row %d of the screen takes %d columns, more than %d: %q", name, i+1, colWidth(l), cols, l)
		}
	}
	assertScreenFits(t, name, rows, noResultYet)
}

// assertRowsStartWithPrompts checks that every row of the screen that is
// not empty starts with a prompt: what was typed or pasted never starts a
// row (spec 6.6 rule three).
func assertRowsStartWithPrompts(t *testing.T, name string, rows []string) {
	t.Helper()
	for i, l := range rows {
		if l == "" {
			continue
		}
		ok := false
		for _, p := range []string{promptAddress, promptPlaintext, promptSignature, promptAnswer, promptPreimage} {
			ok = ok || strings.HasPrefix(l, strings.TrimRight(p, " "))
		}
		if !ok {
			t.Errorf("%s: row %d does not start with a prompt: %q", name, i+1, l)
		}
	}
}

// Spec 6.8 item 1: the echo reaches column 79, so a multisig address of 62
// characters after "Bitcoin address: " (17 columns) is shown whole while it
// is pasted and after Enter, with no "…"; one character more is cut. A
// terminal of 80 columns folds no row of it, by the screen worked out
// folding and on a pty of 80 columns.
func TestInteractiveFullAddress(t *testing.T) {
	bin := buildBinary(t)
	wsh := golden(t, "r-wsh-v0-single").Address
	tr := loadGoldenTaproot(t).request(t, "r-tr-2of3-nums-v0-single").Address
	for _, addr := range []string{wsh, tr} {
		if len(addr) != 62 || colWidth(promptAddress+addr) != 79 {
			t.Fatalf("address %s: %d characters", addr, len(addr))
		}
		for _, c := range []struct {
			name, typed string
			whole       bool
		}{{"62 characters", addr, true}, {"63 characters", addr + "x", false}} {
			t.Run(addr[:4]+", "+c.name, func(t *testing.T) {
				s := startSessionSize(t, bin, stdoutPipe, 80)
				s.waitFor(promptAddress, 1)
				s.send(c.typed)
				s.settle()
				row, _ := rowOf(renderScreen(s.term.String()), promptAddress)
				if c.whole && row != promptAddress+c.typed {
					t.Errorf("while pasted: row %q, want %q", row, promptAddress+c.typed)
				}
				if !c.whole && !strings.Contains(row, "…") {
					t.Errorf("while pasted: row %q, want it cut", row)
				}
				assertNotFolded(t, "while pasted", s.term.String(), 80)
				s.send("\r")
				s.waitFor(promptPlaintext, 1)
				s.settle()
				row, _ = rowOf(renderScreen(s.term.String()), promptAddress)
				if c.whole && row != promptAddress+c.typed {
					t.Errorf("after Enter: row %q, want %q", row, promptAddress+c.typed)
				}
				if !c.whole && !strings.HasSuffix(row, overflowTail(63)) {
					t.Errorf("after Enter: row %q, want it to end with %q", row, overflowTail(63))
				}
				assertNotFolded(t, "after Enter", s.term.String(), 80)
				s.send("\x03")
				s.finish()
			})
		}
	}
}
