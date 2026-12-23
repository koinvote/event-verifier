package cli_test

// Answer v2 spec 6.6, rule two: text that came in reaches the terminal one
// way only. One test for each place the tool sends such text out, with
// values holding runs of spaces, U+00A0, emoji and the words of a result.
// The interactive places (the echo, the receipt's summary) are in
// pty_rules_test.go.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"koinvote/cli"
	"koinvote/internal/pkg/replytext"
	"koinvote/internal/pkg/signature"
)

// The words a value uses to look like a result.
const fakeResult = "Verification passed.  \u00a0\U0001F680 Signature: valid."

// Place 1: the question's values. Rows of wide characters
// that the old width table counted as narrow: the line drawn is wider than
// the tool counted, the terminal folds it, and the text after the fill
// starts a row (rockets in an option; small em dashes in a description,
// with U+1D159 as blanks).
func TestRunWideFillerCannotMakeARow(t *testing.T) {
	answerRow := "    answer: " + lookalike + "No" + lookalike + " (option 2)"
	for _, c := range []struct {
		name string
		q    replytext.Question
	}{
		{"rockets in an option", replytext.Question{
			Title: "Will it close above the line in 2027?", Type: replytext.TypeSingle,
			Options: []string{"Yes", "N" + strings.Repeat("\U0001F680", 32) + answerRow},
		}},
		{"small em dashes in the description", replytext.Question{
			Title: "Will it close above the line in 2027?", Type: replytext.TypeSingle,
			Description: strings.Repeat("\ufe58", 31) + "\U0001D159 \U0001D159 answer: " + lookalike + "No" + lookalike + " (option 2)",
			Options:     []string{"Yes", "No"},
		}},
		{"check marks, hexagrams and Tangut", replytext.Question{
			Title: strings.Repeat("\u2705\u4dc0\U00017000", 10) + fakeResult, Type: replytext.TypeSingle,
			Options: []string{"Yes", "No"},
		}},
	} {
		line := answerLine(t, c.q, "Yes")
		r := v2Reply(t, line, "")
		got := run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature))
		expectV2(t, c.name, got, v2Passed(t, line, ""), 0)
		assertLinesFit(t, c.name, got.stdout)
		assertCounts(t, c.name, got.stdout, map[string]int{"Verification": 2, "Signature:": 1, "Plaintext:": 1, "Answer:": 1, "    answer:": 1, "  Question, as signed:": 1})
		for _, v := range append([]string{c.q.Title, c.q.Description}, c.q.Options...) {
			if strings.ContainsAny(v, "\u00a0\U0001D159") || strings.Contains(v, "  ") {
				assertNotAsIs(t, c.name, got.stdout, v)
			}
		}
	}
}

// Spec 6.6: " (option N)" goes on a continuation line of its own when the
// answer's last line would take more than 80 columns with it.
func TestRunOptionNumberOnItsOwnLine(t *testing.T) {
	opts := []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", strings.Repeat("A", 58)}
	q := replytext.Question{Title: "T", Type: replytext.TypeSingle, Options: opts}
	line := answerLine(t, q, opts[9])
	r := v2Reply(t, line, "")
	got := run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature))
	want := `    answer: "` + strings.Repeat("A", 58) + `"` + "\n" + continuation + "(option 10)\n"
	if !strings.Contains(v2Passed(t, line, ""), want) {
		t.Fatalf("the helpers disagree with spec 6.6:\n%s", v2Passed(t, line, ""))
	}
	expect(t, "option 10", got, v2Passed(t, line, ""), 0)
	assertLinesFit(t, "option 10", got.stdout)

	// When it fits, it stays on the answer's line.
	opts[9] = strings.Repeat("A", 54)
	q.Options = opts
	line = answerLine(t, q, opts[9])
	r = v2Reply(t, line, "")
	want = `    answer: "` + strings.Repeat("A", 54) + `" (option 10)` + "\n"
	if !strings.Contains(v2Passed(t, line, ""), want) {
		t.Fatalf("the helpers disagree with spec 6.6:\n%s", v2Passed(t, line, ""))
	}
	expect(t, "option 10, fitting", run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature)), v2Passed(t, line, ""), 0)
}

// Place 5: the Detail line. Of the vendored functions' errors, only the
// single-signature verifier's address mismatch carries text that came in:
// the address given, and the one the signature's key makes ("generated
// address '…' does not match expected address '…'"). Both are addresses the
// tool has decoded, up to 62 characters each, so the line is wider than 80.
func TestRunDetailWithAnAddressFits(t *testing.T) {
	ids := []string{"krux-86-0-0", "coldcard-86-0-0-as-bc1p", "krux-84-0-0", "coldcard-84-0-0", "krux-44-0-0"}
	var addr, msg, sig string
	var err error
	for _, a := range ids {
		for _, b := range ids {
			if a == b {
				continue
			}
			sa, sb := qrSig(t, a), qrSig(t, b)
			ok, e := signature.VerifyBitcoinSignature(mainnetConfig, sa.Address, sb.Message, sb.Signature)
			if !ok && e != nil && errors.Is(e, signature.ErrAddressMismatch) && strings.Contains(e.Error(), sa.Address) && len(sa.Address) == 62 {
				addr, msg, sig, err = sa.Address, sb.Message, sb.Signature, e
			}
		}
	}
	if err == nil {
		t.Fatal("test case: no pair of the camera wallets' signatures gives a mismatch naming a bc1p address")
	}
	got := run(t, nil, lines(addr, msg, sig, ""))
	expect(t, "mismatch", got, v1+ssMismatch+detail(err)+pV1+anSkip, 1)
	assertLinesFit(t, "mismatch", got.stdout)
	if !strings.Contains(noSpace(unwrapped(got.stdout)), noSpace(addr)) {
		t.Errorf("the Detail does not name the address: %q", got.stdout)
	}
	assertCounts(t, "mismatch", got.stdout, map[string]int{"Verification": 2, "Signature:": 1, "Plaintext:": 1, "Answer:": 1})
}

// Place 6: a file name, given on the command line, is in the os error
// text of a file that cannot be read.
func TestRunFileNameIsShown(t *testing.T) {
	dir := filepath.Join(t.TempDir(), fakeResult)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "a  b\u00a0c.txt")
	for _, c := range []struct{ flag, prefix string }{
		{"--signature-file", "Signature file: cannot read the file: "},
		{"--answer-file", "Answer file: cannot read the file: "},
		{"--preimage-file", "Preimage file: cannot read the file: "},
		{"--receipt", "Receipt: cannot read the file: "},
	} {
		got := run(t, []string{c.flag, missing}, "")
		name := c.flag + " of a file that is not there"
		if got.code != 2 || !strings.HasPrefix(got.stdout, v2) || !strings.HasSuffix(got.stdout, "\n"+v2) {
			t.Errorf("%s: code %d, stdout %q", name, got.code, got.stdout)
		}
		if !strings.HasPrefix(noSpace(strings.TrimPrefix(unwrapped(got.stdout), v2)), noSpace(c.prefix)) {
			t.Errorf("%s: stdout %q does not start with %q", name, got.stdout, c.prefix)
		}
		assertNotAsIs(t, name, got.stdout, missing, dir, "a  b", "\u00a0")
		assertLinesFit(t, name, got.stdout)
		assertCounts(t, name, got.stdout, map[string]int{"Could not verify": 2, "Receipt:": strings.Count(c.prefix, "Receipt:")})
	}
}

// Place 6: text from the command line in a usage mistake (an argument that
// is not a flag, a flag that does not exist) goes to stderr the same way.
func TestRunCommandLineTextIsShown(t *testing.T) {
	for _, args := range [][]string{
		{fakeResult},
		{"--" + strings.TrimSuffix(fakeResult, ".")},
		{"--version=" + fakeResult},
	} {
		got := run(t, args, "")
		if got.code != 2 || got.stdout != "" {
			t.Errorf("%q: code %d, stdout %q", args, got.code, got.stdout)
		}
		assertNotAsIs(t, "stderr", got.stderr, strings.TrimPrefix(args[0], "--version="), "  \u00a0")
		head, _, _ := strings.Cut(got.stderr, "\n\n")
		for i, l := range strings.Split(head, "\n") {
			if colWidth(l) > 80 {
				t.Errorf("%q: stderr line %d takes %d columns: %q", args, i+1, colWidth(l), l)
			}
		}
	}
}

// Places the tool prints nothing that came in: an answer that does not
// match is named by its SHA-256 only.
func TestRunAnswerMismatchShowsHashesOnly(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	got := run(t, nil, lines(r.Address, r.Plaintext, r.Full, fakeResult))
	expect(t, "answer", got, v1+msOK(2, 3, 2)+pV1+anNO(sha(fakeResult), r.AnswerHash, false), 1)
	assertNotAsIs(t, "answer", got.stdout, fakeResult, "\U0001F680")
}

// Spec 6.6: in pipe mode a line of more than 65,536 bytes with no line
// break is too long as soon as the buffer is full; the tool does not wait
// for more input, which may never come.
func TestRunLongLineWithoutLineBreakOnOpenStdin(t *testing.T) {
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	big := strings.Repeat("a", 70000)
	for _, c := range []struct{ name, input, line string }{
		{"address", big, "Bitcoin address: longer than 65536 bytes.\n"},
		{"signature", lines(r2.address, r2.plaintext) + big, "Signature: longer than 65536 bytes.\n"},
		{"preimage", lines(r2.address, r2.plaintext, r2.signature) + big, ""},
	} {
		for _, asFile := range []bool{true, false} {
			got, _ := runOpenPipe(t, nil, c.input, asFile)
			if c.line != "" {
				expect(t, c.name, got, v2+c.line, 2)
				continue
			}
			ls := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
			if got.code != 2 || len(ls) != 3 || ls[0] != "Could not verify." || ls[2] != ls[0] || !strings.HasPrefix(ls[1], "SHA-256 preimage: ") {
				t.Errorf("%s: code %d, stdout %q", c.name, got.code, got.stdout)
			}
		}
	}
}

// failingReader fails its first read with err.
type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

// Spec 6.7 item 4: an error reading stdin is shown, not printed as it is
// (an io.Reader passed to Run may say anything).
func TestRunStdinReadErrorIsShown(t *testing.T) {
	text := "read failed: " + fakeResult
	var out, errb bytes.Buffer
	code := cli.Run(testInfo, nil, failingReader{errors.New(text)}, &out, &errb)
	if code != 2 || !strings.HasPrefix(out.String(), v2) || !strings.HasSuffix(out.String(), "\n"+v2) {
		t.Errorf("code %d, stdout %q", code, out.String())
	}
	if !strings.HasPrefix(noSpace(strings.TrimPrefix(unwrapped(out.String()), v2)), noSpace("Bitcoin address: cannot read the input:")) {
		t.Errorf("stdout %q", out.String())
	}
	assertNotAsIs(t, "stdin error", out.String(), text, "  \u00a0")
	assertLinesFit(t, "stdin error", out.String())
}
