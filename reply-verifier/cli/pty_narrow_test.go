//go:build darwin || linux

package cli_test

// Answer v2 spec 6.7 item 2: the result on a terminal narrower than 80
// columns. The program runs with its stdout on a pty of the given size
// (pty.Setsize, the size a terminal reports), its stdin a pipe.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"

	"koinvote/internal/pkg/replytext"
)

const narrowNote = "Note: this window is narrower than 80 columns, so long lines wrap. The first and the last line are the result."

var colourCode = regexp.MustCompile("\x1b\\[[0-9;]*m")

var crlf = regexp.MustCompile("\r+\n")

// runOnTerminal runs the program with args, stdin from input and stdout on
// a terminal of cols columns (0: a terminal that reports no size). It
// returns stdout without the colour of the verdict and with the terminal's
// CR LF as LF.
func runOnTerminal(t *testing.T, bin string, cols int, args []string, input string) (string, int) {
	t.Helper()
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("open pty: %v", err)
	}
	defer ptmx.Close()
	if err := pty.Setsize(ptmx, &pty.Winsize{Rows: 24, Cols: uint16(cols)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(input)
	cmd.Stdout = tty
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	tty.Close()
	var out bytes.Buffer
	copied := make(chan struct{})
	go func() { _, _ = io.Copy(&out, ptmx); close(copied) }()
	err = cmd.Wait()
	select {
	case <-copied:
	case <-time.After(2 * time.Second):
	}
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatal("the program did not finish within 20 s")
	}
	// The terminal ends a line CR LF; at the last column some put in one
	// CR more.
	s := crlf.ReplaceAllString(colourCode.ReplaceAllString(out.String(), ""), "\n")
	return s, code
}

// shownCap is the most columns of a value a line holds on a terminal of
// cols columns: cols − 20, at least 20; 60 at 80 columns or more.
func shownCap(cols int) int {
	if cols >= 80 {
		return 60
	}
	return max(cols-20, 20)
}

// assertFitsTerminal checks out for a terminal of cols columns: no line
// that holds text that came in reaches past column cols up to the end of
// that text (the last closing quote on the line; the tool's own words
// after it may wrap), and no piece of a value on a continuation line takes
// more than shownCap(cols) columns, the closing quote aside. A row the tool
// broke off one of its own lines that holds one word longer than a row (a
// hash) is wider, as it must be: it is left for the window to fold.
func assertFitsTerminal(t *testing.T, name, out string, cols int) {
	t.Helper()
	for i, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if toolLine.MatchString(l) || l == narrowNote || longWordRow.MatchString(l) {
			continue
		}
		upTo := l
		if j := strings.LastIndexByte(l, '"'); j >= 0 {
			upTo = l[:j+1]
		}
		if colWidth(upTo) > cols {
			t.Errorf("%s: line %d reaches column %d on a terminal of %d: %q", name, i+1, colWidth(upTo), cols, l)
		}
		if piece, ok := strings.CutPrefix(l, continuation); ok {
			piece = strings.TrimSuffix(piece, `"`)
			if colWidth(piece) > shownCap(cols) {
				t.Errorf("%s: line %d holds %d columns of a value, more than %d: %q", name, i+1, colWidth(piece), shownCap(cols), l)
			}
		}
	}
}

// longWordRow is a row the tool broke off one of its own lines that holds a
// single word, after the spaces it is indented with.
var longWordRow = regexp.MustCompile(`^ +[^ |]\S*$`)

// assertNarrowNote checks the Note right after the first verdict, and the
// verdict last. The Note is one of the tool's own lines: on a terminal it is
// broken at its spaces, its further rows indented two spaces; joined back it
// is the Note, word for word.
func assertNarrowNote(t *testing.T, name, out string) {
	t.Helper()
	ls := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	note, k := "", 1
	if len(ls) > 1 {
		note, k = ls[1], 2
		for k < len(ls) && strings.HasPrefix(ls[k], "  ") && !strings.HasPrefix(ls[k], "   ") {
			note += " " + ls[k][2:]
			k++
		}
	}
	if len(ls) < 3 || note != narrowNote || ls[len(ls)-1] != ls[0] {
		t.Errorf("%s: want the verdict, %q, the lines, and the verdict again:\n%s", name, narrowNote, out)
	}
	if n := strings.Count(out, "Note: this window"); n != 1 {
		t.Errorf("%s: the Note is printed %d times", name, n)
	}
}

// rowsAt is out as a terminal of cols columns shows it: each line folded
// every cols columns (rule one's widths).
func rowsAt(out string, cols int) []string {
	var rows []string
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		var cur strings.Builder
		w := 0
		for _, r := range l {
			rw := colWidth(string(r))
			if w+rw > cols {
				rows = append(rows, cur.String())
				cur.Reset()
				w = 0
			}
			cur.WriteRune(r)
			w += rw
		}
		rows = append(rows, cur.String())
	}
	return rows
}

// narrowCase is one input whose output holds text that came in.
type narrowCase struct {
	name  string
	args  []string
	input string
}

func narrowCases(t *testing.T) []narrowCase {
	t.Helper()
	q := replytext.Question{
		Title:       "Will it close above the line in 2027? " + strings.Repeat("Long words in the title, ", 4),
		Description: strings.Repeat("中文說明", 12) + " and some words after it",
		Type:        replytext.TypeSingle,
		Options:     []string{"Yes", strings.Repeat("No, ", 20) + "not at all"},
	}
	line := answerLine(t, q, "Yes")
	r2 := v2Reply(t, line, "")
	k := qrSig(t, "krux-84-0-0")
	dir := filepath.Join(t.TempDir(), "a folder with a long name for the test of narrow windows")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var mismatch narrowCase
	for _, a := range []string{"krux-86-0-0", "coldcard-86-0-0-as-bc1p"} {
		for _, b := range []string{"krux-86-0-0", "coldcard-86-0-0-as-bc1p", "krux-84-0-0"} {
			if a != b && mismatch.name == "" {
				sa, sb := qrSig(t, a), qrSig(t, b)
				mismatch = narrowCase{"a Detail naming addresses", nil, lines(sa.Address, sb.Message, sb.Signature, "")}
			}
		}
	}
	return []narrowCase{
		{"the question", preimageFile(t, line), lines(r2.address, r2.plaintext, r2.signature)},
		{"a receipt's key ID", []string{"--receipt", receiptWith(t, "1.0", "ed25519", strings.Repeat("k", 60))}, ""},
		{"a receipt's version", []string{"--receipt", receiptWith(t, strings.Repeat("v", 50), "ed25519", "kvtest_1")}, ""},
		mismatch,
		{"a file name", []string{"--signature-file", filepath.Join(dir, "and a file that is not there.txt")}, lines(k.Address, k.Message)},
	}
}

// Spec 6.7 item 2 on 79, 60, 40 and 30 columns (30 − 20 is below the least
// a value line holds, 20): every line that holds text that came in fits,
// and the Note follows the first verdict, word for word.
func TestResultOnNarrowTerminal(t *testing.T) {
	bin := buildBinary(t)
	cases := narrowCases(t)
	for _, cols := range []int{79, 60, 40, 30} {
		for _, c := range cases {
			name := fmt.Sprintf("%s, %d columns", c.name, cols)
			out, _ := runOnTerminal(t, bin, cols, c.args, c.input)
			assertNarrowNote(t, name, out)
			assertFitsTerminal(t, name, out, cols)
		}
	}
}

// Spec 6.7 item 2: on a terminal of 80 columns or more, one that reports
// no size, or no terminal, the output is what it was, with no Note. On a
// terminal of 80 columns or more the tool's own lines are broken at spaces:
// joined back, the output is what a pipe gets. On one that reports no size
// nothing is broken: the output is what a pipe gets, byte for byte.
func TestResultOnWideTerminalIsUnchanged(t *testing.T) {
	bin := buildBinary(t)
	for _, c := range narrowCases(t) {
		want := run(t, c.args, c.input)
		for _, cols := range []int{80, 120, 0} {
			out, code := runOnTerminal(t, bin, cols, c.args, c.input)
			name := fmt.Sprintf("%s, %d columns", c.name, cols)
			if code != want.code {
				t.Errorf("%s: exit status %d, %d through a pipe", name, code, want.code)
			}
			if cols == 0 && out != want.stdout {
				t.Errorf("%s: stdout\n got: %q\nwant: %q (what a pipe gets)", name, out, want.stdout)
			}
			if cols != 0 {
				checkLaidOut(t, name, want.stdout, out, cols, &laidOutCount{})
			}
			if strings.Contains(out, "Note: this window") {
				t.Errorf("%s, %d columns: a Note about the window", c.name, cols)
			}
		}
	}
}

// Spec 6.7 item 2: receipt values made for narrow
// terminals: a key ID of 35 dashes and "Verification passed.", and versions
// of dashes up to the end of a continuation line and the same words. On a
// terminal of that size, no row but the first and the last starts with
// "Verification".
func TestNarrowTerminalReceiptValueCannotReachARow(t *testing.T) {
	bin := buildBinary(t)
	words := "Verification passed."
	type value struct{ version, kid string }
	for _, cols := range []int{60, 40, 70, 79} {
		k := cols - len(`        | "`)
		version := strings.Repeat("-", k) + words
		if len(version) > 64 { // a receipt value is shown up to 64 characters
			version = version[:64]
		}
		for _, v := range []value{
			{"1.0", strings.Repeat("-", 35) + words},
			{version, "kvtest_1"},
		} {
			name := fmt.Sprintf("version %q, key ID %q, %d columns", v.version, v.kid, cols)
			out, _ := runOnTerminal(t, bin, cols, []string{"--receipt", receiptWith(t, v.version, "ed25519", v.kid)}, "")
			rows := rowsAt(out, cols)
			for i, row := range rows {
				if strings.HasPrefix(strings.TrimLeft(row, " "), "Verification") && i != 0 && i != len(rows)-1 {
					t.Errorf("%s: row %d of the screen starts with %q:\n%s", name, i+1, row, strings.Join(rows, "\n"))
				}
			}
			assertFitsTerminal(t, name, out, cols)
		}
	}
}

// Spec 6.8 item 2, on windows of 20, 25, 30 and 36 columns: every line of
// the question block ends within the window, its field's first line with
// the field's name in front included; a closing quote never goes past the
// last column; " (option N)" goes on a line of its own when the answer's
// last line would be wider than the window with it. Values of every length
// from 1 to 60, so that the quote falls on every column.
func TestNarrowTerminalQuestionBlockEdges(t *testing.T) {
	bin := buildBinary(t)
	for _, cols := range []int{20, 25, 30, 36} {
		for start := 1; start <= 60; start += 10 {
			opts := make([]string, 8)
			for i := range opts {
				opts[i] = fmt.Sprintf("%d", i) + strings.Repeat("o", start+i)
			}
			q := replytext.Question{
				Title:       strings.Repeat("t", start+8),
				Description: strings.Repeat("d", start+9),
				Type:        replytext.TypeSingle,
				Options:     opts,
			}
			for _, answer := range []string{opts[0], opts[7]} {
				line := answerLine(t, q, answer)
				r := v2Reply(t, line, "")
				name := fmt.Sprintf("%d columns, values from %d characters, answer %.6q", cols, start, answer)
				out, code := runOnTerminal(t, bin, cols, preimageFile(t, line), lines(r.address, r.plaintext, r.signature))
				if code != 0 {
					t.Errorf("%s: exit %d\n%s", name, code, out)
				}
				for i, l := range strings.Split(out, "\n") {
					if (strings.HasPrefix(l, "    ") || strings.HasPrefix(l, continuation)) && colWidth(l) > cols {
						t.Errorf("%s: line %d takes %d columns: %q", name, i+1, colWidth(l), l)
					}
				}
				if !strings.Contains(out, "(option ") {
					t.Errorf("%s: no (option N):\n%s", name, out)
				}
			}
		}
	}
}

// Spec 6.8 item 2: the receipt's summary before the question is laid out
// for the window of the prompts (stderr), whatever the width of stdout.
func TestNarrowTerminalReceiptSummaryUsesThePromptsWindow(t *testing.T) {
	bin := buildBinary(t)
	k := qrSig(t, "krux-84-0-0")
	receipt := receiptPath(t, "valid-single.json")
	pub := testReceiptPubKeyBase64()
	summaryRows := func(term string) []string {
		var rows []string
		for _, l := range renderScreen(term) {
			if strings.HasPrefix(l, "Bitcoin address:") || strings.HasPrefix(l, "Plaintext:") || strings.HasPrefix(l, continuation) {
				rows = append(rows, l)
			}
		}
		return rows
	}
	for _, c := range []struct {
		name             string
		mode             stdoutMode
		errCols, outCols int
	}{
		{"prompts on 30 columns, stdout a pipe", stdoutPipe, 30, 0},
		{"prompts on 30 columns, stdout on 80", stdoutOwnPty, 30, 80},
		{"prompts on 25 columns, stdout on 120", stdoutOwnPty, 25, 120},
		{"prompts on 80 columns, stdout on 30", stdoutOwnPty, 80, 30},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			s := startSessionSizes(t, bin, c.mode, c.errCols, c.outCols, "--answer", "--receipt", receipt, "--receipt-pubkey", pub)
			s.waitFor(promptAnswer, 1)
			s.settle()
			term := s.term.String()
			rows := summaryRows(term)
			if len(rows) < 2 {
				t.Fatalf("no summary on the screen: %q", renderScreen(term))
			}
			widest := 0
			for _, l := range rows {
				widest = max(widest, colWidth(l))
			}
			if widest > c.errCols {
				t.Errorf("a summary row takes %d columns on a window of %d: %q", widest, c.errCols, rows)
			}
			if c.errCols >= 80 && widest <= 30 {
				t.Errorf("the summary is laid out for 30 columns (stdout's window), not for 80: %q", rows)
			}
			if ia, ip, iq := summaryIndexes(t, term, k.Address, k.Message, promptAnswer); ia < 0 || ip < 0 || !(ia < ip && ip < iq) {
				t.Errorf("want the address, then the plaintext, then the prompt: %q", renderScreen(term))
			}
			s.send("\x03")
			s.finish()
		})
	}
}

// Spec 6.8 item 2: in a window narrower than a question's prompt, the row
// is not drawn again on each key: the prompt is on the screen once. The
// answer's prompt, asked with --answer, is 13 columns wide: the windows are
// narrower than that.
func TestNarrowTerminalPromptWiderThanTheWindow(t *testing.T) {
	bin := buildBinary(t)
	for _, cols := range []int{6, 8, 10, 12} {
		cols := cols
		t.Run(fmt.Sprintf("%d columns", cols), func(t *testing.T) {
			if colWidth(promptAnswer) <= cols {
				t.Fatalf("the answer's prompt, %q, fits a window of %d columns", promptAnswer, cols)
			}
			s := startSessionSize(t, bin, stdoutPipe, cols, "--answer")
			s.waitFor(promptAddress, 1)
			s.send("bc1q\rp\rs\r")
			s.waitFor(promptAnswer, 1)
			s.send("abc")
			s.settle()
			s.send("\x7f\x7fZ")
			s.settle()
			term := s.term.String()
			if n := strings.Count(term, promptAnswer); n != 1 {
				t.Errorf("the answer's prompt, %d columns, is on the screen %d times after keys on a window of %d", colWidth(promptAnswer), n, cols)
			}
			s.send("\x03")
			s.finish()
		})
	}
}
