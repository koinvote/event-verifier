package cli_test

// --answer: the fourth input (the answer's text, or the SHA-256 preimage for
// a second-format plaintext) is asked for only when the flag is given. On a
// terminal the tool otherwise asks for the address, the plaintext and the
// signature only, and says under "Answer: not checked." how to check the
// answer too. With input from a file or a pipe, a run without the flag reads
// the fourth line as before, when there is one; with the flag the fourth line
// is required. These tests run the tool in pipe mode; the terminal is in
// pty_answer_flag_test.go.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"koinvote/internal/pkg/replytext"
)

const (
	// msgAnswerWithFile is the usage mistake of giving --answer with a file
	// that stands for the fourth input.
	msgAnswerWithFile = "verify-reply: --answer cannot be used with --answer-file or --preimage-file."

	// runAgainLine would tell to run again with --answer: no result has it.
	// A result that does not check the answer says nothing about it.
	runAgainLine = "To check the answer too, run again with --answer."

	// skipWords are what 1.2.0's fourth prompt said: no prompt says them.
	skipWords = "(optional, press Enter to skip)"

	// usageHead starts the usage text.
	usageHead = "Usage: verify-reply [flags]\n"
)

// answerFlagLine is the first line of the usage text's entry for --answer
// (which takes no value): the flag, two spaces or more, and what it does.
// "--answer-file" is another flag.
var answerFlagLine = regexp.MustCompile(`^  --answer {2,}\S`)

// splitUsage splits a usage text into the paragraph before the list of
// flags and the list's entries: an entry is a line that starts with "  -"
// and the lines under it that start with more spaces.
func splitUsage(s string) (intro string, entries [][]string, ok bool) {
	rest, ok := strings.CutPrefix(s, usageHead+"\n")
	if !ok {
		return "", nil, false
	}
	intro, flags, ok := strings.Cut(rest, "\nFlags:\n")
	if !ok || !strings.HasSuffix(flags, "\n") {
		return "", nil, false
	}
	for _, l := range strings.Split(strings.TrimSuffix(flags, "\n"), "\n") {
		switch {
		case strings.HasPrefix(l, "  -"):
			entries = append(entries, []string{l})
		case strings.HasPrefix(l, "   ") && len(entries) > 0:
			entries[len(entries)-1] = append(entries[len(entries)-1], l)
		default:
			return "", nil, false
		}
	}
	return intro, entries, true
}

// usageProblem says what is wrong with got as this version's usage text, or
// returns "". No line of it takes more than 80 columns. It is release
// 1.2.0's (usage120) with these changes. The paragraph before the flags
// names --answer and does not say the answer is asked for, to be left
// empty, when the tool runs without flags. The list of flags has one entry
// more, for --answer, which says what it asks for (the answer's text, or
// the SHA-256 preimage). Each other entry is 1.2.0's, word for word, in
// 1.2.0's order; it may be broken over lines in another place, as several
// of 1.2.0's lines are wider than 80 columns.
func usageProblem(got string) string {
	for i, l := range strings.Split(got, "\n") {
		if colWidth(l) > 80 {
			return fmt.Sprintf("line %d takes %d columns, more than 80: %q", i+1, colWidth(l), l)
		}
	}
	intro, entries, ok := splitUsage(got)
	if !ok {
		return "it is not laid out as the usage text: " + firstLines(got)
	}
	_, entries120, _ := splitUsage(usage120)
	switch {
	case !strings.Contains(intro, "--answer"):
		return "the paragraph before the flags does not name --answer: " + intro
	case strings.Contains(strings.ToLower(intro), "optional"):
		return "the paragraph before the flags still says the answer is optional: " + intro
	}
	var others [][]string
	var answer []string
	for _, e := range entries {
		if answerFlagLine.MatchString(e[0]) {
			if answer != nil {
				return "the list of flags names --answer twice"
			}
			answer = e
			continue
		}
		others = append(others, e)
	}
	if answer == nil {
		return "the list of flags has no entry for --answer"
	}
	what := strings.ToLower(strings.TrimPrefix(strings.Join(answer, " "), "  --answer"))
	if !strings.Contains(what, "answer") || !strings.Contains(what, "preimage") {
		return "the entry for --answer does not say it asks for the answer's text or the SHA-256 preimage: " + strings.Join(answer, "\n")
	}
	// Each entry by its words, one entry a line.
	words := func(es [][]string) string {
		var ls []string
		for _, e := range es {
			ls = append(ls, strings.Join(strings.Fields(strings.Join(e, " ")), " "))
		}
		return strings.Join(ls, "\n")
	}
	if a, b := words(others), words(entries120); a != b {
		return "apart from --answer, the entries of the list of flags are not 1.2.0's, word for word: " + firstDifference(a, b)
	}
	return ""
}

// firstLines is the start of s, for a message.
func firstLines(s string) string {
	ls := strings.SplitN(s, "\n", 4)
	return strings.Join(ls[:min(3, len(ls))], "\n")
}

// firstDifference names the first line at which got and want differ.
func firstDifference(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := 0; i < max(len(g), len(w)); i++ {
		switch {
		case i >= len(g):
			return fmt.Sprintf("line %d, %q, is missing", i+1, w[i])
		case i >= len(w):
			return fmt.Sprintf("line %d, %q, is one more", i+1, g[i])
		case g[i] != w[i]:
			return fmt.Sprintf("line %d is %q, not %q", i+1, g[i], w[i])
		}
	}
	return "they are the same"
}

// cutUsage splits a run's stderr after a mistake on the command line into
// the line about the mistake and the usage text after the blank line.
func cutUsage(stderr string) (head, usage string) {
	head, usage, _ = strings.Cut(stderr, "\n\n")
	return head, usage
}

// With input from a pipe and --answer, the fourth line is required: when it
// is missing, empty or white space only, the run ends as it does when the
// address, the plaintext or the signature is missing: "Could not verify.",
// the line "<question>: missing." naming the fourth question by the name the
// tool gives it ("Answer text", or "SHA-256 preimage" for a second-format
// plaintext), the verdict again, nothing on stderr, exit status 2.
func TestRunAnswerFlagNeedsTheFourthLine(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	hwAddr, hwMsg, hwSig := helloWorld(t)
	answerMissing, preimageMissing := "Answer text: missing.\n", "SHA-256 preimage: missing.\n"

	// What the same input gives with a required question left out: with
	// --answer the fourth is handled the same way.
	expect(t, "the signature line missing, for comparison", run(t, nil, lines(r.Address, r.Plaintext)), v2+"Signature: missing.\n", 2)

	answer := []string{"--answer"}
	for _, c := range []struct{ name, input, line string }{
		{"first format, no fourth line", lines(r.Address, r.Plaintext, r.Full), answerMissing},
		{"first format, no fourth line and no final line break", r.Address + "\n" + r.Plaintext + "\n" + r.Full, answerMissing},
		{"first format, an empty fourth line", lines(r.Address, r.Plaintext, r.Full, ""), answerMissing},
		{"first format, a fourth line of white space", lines(r.Address, r.Plaintext, r.Full, " \t "), answerMissing},
		{"second format, no fourth line", lines(r2.address, r2.plaintext, r2.signature), preimageMissing},
		{"second format, an empty fourth line", pipe(r2, ""), preimageMissing},
		{"second format, a fourth line of white space", pipe(r2, "   "), preimageMissing},
		{"a plaintext not of Koinvote, no fourth line", lines(hwAddr, hwMsg, hwSig), answerMissing},
		// The questions before it are still required first.
		{"no signature either", lines(r.Address, r.Plaintext), "Signature: missing.\n"},
	} {
		expect(t, "--answer, "+c.name, run(t, answer, c.input), v2+c.line, 2)
	}

	// With --signature-file the fourth input is the third line.
	sig := writeFile(t, "sig.txt", []byte(r.Full+"\n"))
	expect(t, "--answer --signature-file, no answer line", run(t, []string{"--answer", "--signature-file", sig}, lines(r.Address, r.Plaintext)), v2+answerMissing, 2)

	// In receipt mode the fourth input is the only line read. As above any
	// problem with the input once a receipt has been checked, the receipt's
	// line comes first.
	pub := testReceiptPubKeyBase64()
	v1Receipt := []string{"--answer", "--receipt", receiptPath(t, "valid-multisig.json"), "--receipt-pubkey", pub}
	expect(t, "--answer --receipt, nothing on stdin", run(t, v1Receipt, ""), v2+rOKOverride+answerMissing, 2)
	expect(t, "--answer --receipt, an empty line", run(t, v1Receipt, "\n"), v2+rOKOverride+answerMissing, 2)
	v2Receipt := []string{"--answer", "--receipt", signedReceiptFile(t, "1.0", r2.address, r2.plaintext, r2.signature), "--receipt-pubkey", pub}
	expect(t, "--answer --receipt of the second format, nothing on stdin", run(t, v2Receipt, ""), v2+rOKOverride+preimageMissing, 2)
}

// With --answer and the fourth line given, the result is the one the same
// lines give without the flag (and the one 1.2.0 gives them).
func TestRunAnswerFlagWithTheFourthLine(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	open := golden(t, "r-wsh-v0-open")
	line := answerLine(t, sampleQuestion, "Yes")
	other := answerLine(t, sampleQuestion, "No")
	r2 := v2Reply(t, line, "")
	hwAddr, hwMsg, hwSig := helloWorld(t)
	q, answer, err := replytext.CheckCanonicalLine(line)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, input, want string
		code              int
		block             bool // the output has a question block: compare with values joined
	}{
		{"first format, the answer", lines(r.Address, r.Plaintext, r.Full, "Yes"), v0 + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash), 0, false},
		{"first format, another answer", lines(r.Address, r.Plaintext, r.Full, "No"), v1 + msOK(2, 3, 2) + pV1 + anNO(sha("No"), r.AnswerHash, false), 1, false},
		{"first format, open, another answer", lines(open.Address, open.Plaintext, open.Full, "multisig"), v1 + msOK(2, 3, 2) + pV1 + anNO(sha("multisig"), open.AnswerHash, true), 1, false},
		{"second format, the line", pipe(r2, line), v0 + ssOK("BIP-137") + pV2 + an2OK(sha(line)) + questionBlock(t, q, answer), 0, true},
		{"second format, another line", pipe(r2, other), v1 + ssOK("BIP-137") + pV2 + an2NO(sha(other), sha(line)), 1, false},
		{"a plaintext not of Koinvote, an answer", lines(hwAddr, hwMsg, hwSig, "x"), v2 + ssOK("BIP-322") + anFmt, 2, false},
		{"answer cut off", lines(r.Address, r.Plaintext, r.Full, strings.Repeat("Y", 4096)), v2 + anCut(4096), 2, false},
	} {
		got := run(t, []string{"--answer"}, c.input)
		if c.block {
			expectV2(t, "--answer, "+c.name, got, c.want, c.code)
		} else {
			expect(t, "--answer, "+c.name, got, c.want, c.code)
		}
		if without := run(t, nil, c.input); got != without {
			t.Errorf("--answer, %s: the result differs from the one without --answer\n got: %q\nwant: %q", c.name, got.stdout, without.stdout)
		}
	}

	rec := []string{"--receipt", receiptPath(t, "valid-multisig.json"), "--receipt-pubkey", testReceiptPubKeyBase64()}
	got := run(t, append([]string{"--answer"}, rec...), "Yes\n")
	expect(t, "--answer --receipt, the answer", got, v0+rOKOverride+msOK(2, 3, 2)+pV1+anOK(r.AnswerHash), 0)
	if without := run(t, rec, "Yes\n"); got != without {
		t.Errorf("--answer --receipt: the result differs from the one without --answer\n got: %q\nwant: %q", got.stdout, without.stdout)
	}
}

// --answer with --answer-file or --preimage-file is a mistake on the command
// line, whatever the files hold or whether they exist: the line
// msgAnswerWithFile, a blank line and the usage text on stderr, nothing on
// stdout, and the exit status of every other mistake there (2).
func TestRunAnswerFlagConflicts(t *testing.T) {
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	ans := writeFile(t, "answer.txt", []byte("Yes\n"))
	pre := writeFile(t, "preimage.txt", []byte(line+"\n"))
	none := filepath.Join(t.TempDir(), "none.txt")
	rec := receiptPath(t, "valid-single.json")
	help := run(t, []string{"--help"}, "").stdout

	// The exit status and the form of every other mistake on the command
	// line, for comparison.
	both := run(t, []string{"--preimage-file", pre, "--answer-file", ans}, "")
	if both.code != 2 || both.stdout != "" || both.stderr != usageBothFiles+"\n\n"+help {
		t.Fatalf("--preimage-file with --answer-file: code %d, stdout %q, stderr %q", both.code, both.stdout, both.stderr)
	}

	for _, args := range [][]string{
		{"--answer", "--answer-file", ans},
		{"--answer-file", ans, "--answer"},
		{"--answer", "--preimage-file", pre},
		{"--preimage-file", pre, "--answer"},
		{"-answer", "-preimage-file", pre},
		{"--answer", "--answer-file", none},
		{"--answer", "--preimage-file", none},
		{"--receipt", rec, "--answer", "--answer-file", ans},
	} {
		got := run(t, args, lines(r2.address, r2.plaintext, r2.signature, line))
		if want := msgAnswerWithFile + "\n\n" + help; got.stderr != want || got.stdout != "" || got.code != 2 {
			t.Errorf("%q: code %d, stdout %q, stderr\n got: %q\nwant: %q", args, got.code, got.stdout, got.stderr, want)
		}
	}

	// All three flags make two mistakes; the tool names one of them, and
	// which one is not fixed.
	args := []string{"--answer", "--answer-file", ans, "--preimage-file", pre}
	got := run(t, args, "")
	if got.code != 2 || got.stdout != "" || (got.stderr != msgAnswerWithFile+"\n\n"+help && got.stderr != usageBothFiles+"\n\n"+help) {
		t.Errorf("%q: code %d, stdout %q, stderr %q", args, got.code, got.stdout, got.stderr)
	}
}

// --help, and the usage text printed after a mistake on the command line,
// name --answer in the paragraph before the flags and in an entry of the
// list of flags; the rest of the text is 1.2.0's.
func TestRunUsageNamesAnswer(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"-help"}} {
		got := run(t, args, "")
		if got.code != 0 || got.stderr != "" {
			t.Errorf("%q: code %d, stderr %q", args, got.code, got.stderr)
		}
		if p := usageProblem(got.stdout); p != "" {
			t.Errorf("%q: %s\n%s", args, p, got.stdout)
		}
	}
	// The checker itself: 1.2.0's text is not this version's.
	if usageProblem(usage120) == "" {
		t.Fatal("usageProblem accepts the usage text of 1.2.0")
	}
	help := run(t, []string{"--help"}, "").stdout
	for _, args := range [][]string{{"--bogus"}, {"extra"}, {"--receipt-pubkey", testReceiptPubKeyBase64()}} {
		got := run(t, args, "")
		_, text, _ := strings.Cut(got.stderr, "\n\n")
		if got.code != 2 || text != help {
			t.Errorf("%q: code %d; the usage text after the mistake is not --help's\n got: %q\nwant: %q", args, got.code, text, help)
		}
	}
}

// With input from a file or a pipe the result is 1.2.0's: "Plaintext:" and
// "Answer: not checked." are printed, with no line under the latter, and the
// verdict is repeated last.
func TestRunCheckAnswerHintNotInPipeMode(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	rec := []string{"--receipt", receiptPath(t, "valid-multisig.json"), "--receipt-pubkey", testReceiptPubKeyBase64()}
	for _, c := range []struct {
		name  string
		args  []string
		input string
		want  string
	}{
		{"no fourth line", nil, lines(r.Address, r.Plaintext, r.Full), v0 + msOK(2, 3, 2) + pV1 + anSkip},
		{"an empty fourth line", nil, lines(r.Address, r.Plaintext, r.Full, ""), v0 + msOK(2, 3, 2) + pV1 + anSkip},
		{"second format, no fourth line", nil, lines(r2.address, r2.plaintext, r2.signature), v0 + ssOK("BIP-137") + pV2 + anSkip},
		{"receipt, nothing on stdin", rec, "", v0 + rOKOverride + msOK(2, 3, 2) + pV1 + anSkip},
	} {
		got := run(t, c.args, c.input)
		expect(t, c.name, got, c.want, 0)
		if strings.Contains(got.stdout, runAgainLine) {
			t.Errorf("%s: the line about --answer in pipe mode: %q", c.name, got.stdout)
		}
	}
}
