//go:build darwin || linux

package cli_test

// --answer on a terminal. Without it the tool asks for the address, the
// plaintext and the signature (in receipt mode, for nothing) and prints the
// result as soon as it has them: what is pasted after the three is not read.
// With it the tool asks the fourth question as well, the one the plaintext
// calls for, and the question must be answered: an empty line asks it
// again, as for the other three. No prompt says it can be skipped.
//
// What a result holds when stdin is a terminal (the tool is used by hand).
// When the fourth input was neither asked for nor given by a file, the
// result has no line about the answer: no "Plaintext:" line (nor its
// account line under it) and no "Answer: not checked."; for a plaintext that
// is not a Koinvote reply's the "Note:" line about it is still printed. The
// verdict is the first line. It is printed again as the last line unless
// stdout and stderr (where the prompts and the echo go) are both terminals
// whose width the program finds and every line of the result is the tool's
// own: a line made where values are laid out (the question block, a Detail,
// a value named in a line, a file name) has it repeated. In receipt mode the receipt's address and plaintext are shown
// on the terminal first, as before a question. With stdin a file or a pipe
// everything is as in 1.2.0.

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

// fourthPrompts are the words every form of the fourth question starts with.
var fourthPrompts = []string{"Answer text", "SHA-256 preimage"}

// noteOnce is the Note on a window narrower than 80 columns when the verdict
// is printed once, as the first line.
const noteOnce = "Note: this window is narrower than 80 columns, so long lines wrap. The first line is the result."

// onSizedTerminal is want, a result written without its verdict repeated
// last, as the tool prints it when stdin is a terminal and stdout and stderr
// are terminals whose width it finds: the verdict is repeated as the last
// line only when a line of the result was made where values are laid out.
func onSizedTerminal(t *testing.T, want string) string {
	t.Helper()
	if want == "" {
		return ""
	}
	ls := strings.Split(strings.TrimSuffix(want, "\n"), "\n")
	for _, l := range ls[1:] {
		if kindOf(t, "the result expected", l) != ownLine {
			return withVerdictLast(want)
		}
	}
	return want
}

// expected is want, a result written without its verdict repeated last, as
// this session's stdout holds it: with stdout and stderr terminals whose
// width the program finds, as onSizedTerminal has it; otherwise with the
// verdict repeated.
func (s *session) expected(want string) string {
	s.t.Helper()
	if s.mayPrintOnce() {
		return onSizedTerminal(s.t, want)
	}
	return withVerdictLast(want)
}

// coloured is out with its verdict lines in their colours, as a terminal
// receives them.
func coloured(out string) string {
	ls := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	first := ls[0]
	c := map[string]string{"Verification passed.": "\x1b[1;32m", "Verification failed.": "\x1b[1;31m", "Could not verify.": "\x1b[1;33m"}[first]
	if c == "" {
		return out
	}
	for i, l := range ls {
		if l == first {
			ls[i] = c + l + "\x1b[0m"
		}
	}
	return strings.Join(ls, "\n") + "\n"
}

// checkResult compares the session's stdout with want, a result written
// without its verdict repeated last and with its Detail lines as detail
// writes them: through a pipe, the lines as they are and the verdict last;
// on a terminal whose width the program finds, coloured, the tool's own lines
// broken at spaces (checkLaidOut), the Note after the first verdict on a
// window narrower than 80 columns, and the verdict last unless mayPrintOnce
// and every line is the tool's own; on a terminal of no width, coloured,
// nothing broken, the verdict last.
func (s *session) checkResult(want string) {
	s.t.Helper()
	got := crlf.ReplaceAllString(s.stdout.String(), "\n")
	switch {
	case s.mode == stdoutPipe:
		if want := withVerdictLast(want); normDetail(got) != normDetail(want) {
			s.t.Errorf("stdout\n got: %q\nwant: %q", got, want)
		}
	case s.stdoutSized():
		full := withVerdictLast(want)
		if s.mayPrintOnce() {
			full = onSizedTerminal(s.t, want)
		}
		if s.outCols < 80 {
			note := narrowNote
			if full == want {
				note = noteOnce
			}
			first, rest, _ := strings.Cut(full, "\n")
			full = first + "\n" + note + "\n" + rest
		}
		checkLaidOut(s.t, "stdout on a terminal", normDetail(coloured(full)), normDetail(got), s.outCols, &laidOutCount{})
	default:
		if want := coloured(withVerdictLast(want)); normDetail(got) != normDetail(want) {
			s.t.Errorf("stdout on a terminal of no width\n got: %q\nwant: %q", got, want)
		}
	}
}

// assertVerdict checks out, what a run printed on stdout, in every session:
// nothing (a run cancelled), or the verdict on its first line, besides on its
// last line, and nowhere else; with mayBeOnce unset, on the last line too.
// No result says to run again with --answer.
func assertVerdict(t *testing.T, name, out string, mayBeOnce bool) {
	t.Helper()
	if strings.Contains(out, runAgainLine) {
		t.Errorf("%s: %q is printed: %q", name, runAgainLine, out)
	}
	if out == "" {
		return
	}
	ls := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	first := colourCode.ReplaceAllString(ls[0], "")
	n := 0
	for i, l := range ls {
		if l == ls[0] {
			n++
			if i != 0 && i != len(ls)-1 {
				t.Errorf("%s: the verdict is on line %d, not only the first and the last: %q", name, i+1, out)
			}
		}
	}
	if !strings.HasSuffix(out, "\n") || (first != "Verification passed." && first != "Verification failed." && first != "Could not verify.") || n > 2 {
		t.Errorf("%s: the first line of stdout is not the verdict, printed once more at most: %q", name, out)
	}
	if !mayBeOnce && n != 2 {
		t.Errorf("%s: the verdict is not repeated as the last line: %q", name, out)
	}
}

// verdictCount is the number of lines of out that are its first line.
func verdictCount(out string) int {
	ls := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	n := 0
	for _, l := range ls {
		if l == ls[0] {
			n++
		}
	}
	return n
}

// answerThree goes through the three questions asked without --answer.
func (s *session) answerThree(address, plaintext, sig string) {
	s.t.Helper()
	s.waitFor(promptAddress, 1)
	s.send(address + "\r")
	s.waitFor(promptPlaintext, 1)
	s.send(plaintext + "\r")
	s.waitFor(promptSignature, 1)
	s.send(sig + "\r")
}

// exitsWithoutAsking waits for the program to exit by itself, and fails at
// once if the terminal shows any of prompts before it does: the program
// must neither ask for them nor wait for input it did not ask for.
func (s *session) exitsWithoutAsking(prompts ...string) {
	s.t.Helper()
	for {
		select {
		case <-s.exited:
			return
		default:
		}
		term := s.term.String()
		for _, p := range prompts {
			if strings.Contains(term, p) {
				s.fail("the program asked %q", p)
			}
		}
		if time.Now().After(s.deadline) {
			s.fail("the program did not exit by itself within %v", ptyDeadline)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// assertNoSkipWords checks that no prompt on the terminal says it can be
// skipped.
func assertNoSkipWords(t *testing.T, term string) {
	t.Helper()
	for _, w := range []string{skipWords, "optional", "skip"} {
		if strings.Contains(term, w) {
			t.Errorf("the terminal shows %q: %q", w, term)
		}
	}
}

// stdoutModes are the outputs a result by hand is checked on: a pipe, a
// terminal of 80 columns, and a terminal that reports no width.
var stdoutModes = []struct {
	name string
	mode stdoutMode
	cols int
}{
	{"stdout a pipe", stdoutPipe, 80},
	{"stdout a terminal", stdoutOwnPty, 80},
	{"stdout a terminal of no width", stdoutOwnPty, 0},
}

// Without --answer: three questions, and the result as soon as the third
// is answered. It says nothing about the answer: with a valid signature it
// is the verdict and the signature's line. The verdict is printed once only
// on a terminal whose width the program finds; through a pipe, or on a
// terminal of no width (where the tool breaks no line), it is repeated last.
func TestInteractiveAsksThreeQuestions(t *testing.T) {
	bin := buildBinary(t)
	r := golden(t, "r-wsh-v0-single")
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	rLogin := signedReply(t, v1Plaintext("single", sha("Yes"), "login"))
	r2Bind := v2Reply(t, line, "bind")
	hwAddr, hwMsg, hwSig := helloWorld(t)
	k44, c44 := qrSig(t, "krux-44-0-0"), qrSig(t, "coldcard-44-0-0")
	mismatch := singleErr(t, c44.Address, k44.Message, k44.Signature)
	sigFile := writeFile(t, "sig.txt", []byte(r.Full+"\n"))
	pub := testReceiptPubKeyBase64()
	v2Receipt := signedReceiptFile(t, "1.0", r2.address, r2.plaintext, r2.signature)

	for _, c := range []struct {
		name    string
		args    []string
		answers []string // one per question; all in one paste with paste set
		paste   string   // pasted at once instead, at the first question
		want    string
		code    int
	}{
		{"first format", nil, []string{r.Address, r.Plaintext, r.Full}, "", v0 + msOK(2, 3, 2), 0},
		{"second format", nil, []string{r2.address, r2.plaintext, r2.signature}, "", v0 + ssOK("BIP-137"), 0},
		{"first format, account:login", nil, []string{rLogin.address, rLogin.plaintext, rLogin.signature}, "", v0 + ssOK("BIP-137"), 0},
		{"second format, account:bind", nil, []string{r2Bind.address, r2Bind.plaintext, r2Bind.signature}, "", v0 + ssOK("BIP-137"), 0},
		// What is pasted after the three is input after the last question:
		// it is not read.
		{"four lines pasted at once", nil, nil, r.Address + "\r" + r.Plaintext + "\r" + r.Full + "\rYes\r", v0 + msOK(2, 3, 2), 0},
		{"--signature-file", []string{"--signature-file", sigFile}, []string{r.Address, r.Plaintext}, "", v0 + msOK(2, 3, 2), 0},
		// The Note about the plaintext is printed, nothing about the answer.
		{"a plaintext not of Koinvote", nil, []string{hwAddr, hwMsg, hwSig}, "", v0 + ssOK("BIP-322") + nFmt, 0},
		// A Detail is laid out as text that came in.
		{"a signature that does not verify", nil, []string{c44.Address, k44.Message, k44.Signature}, "", v1 + ssMismatch + detail(mismatch), 1},
		// In receipt mode the receipt holds the address, the plaintext and
		// the signature: nothing is asked.
		{"receipt, first format", []string{"--receipt", receiptPath(t, "valid-multisig.json"), "--receipt-pubkey", pub}, nil, "", v0 + rOKOverride + msOK(2, 3, 2), 0},
		{"receipt, second format", []string{"--receipt", v2Receipt, "--receipt-pubkey", pub}, nil, "", v0 + rOKOverride + ssOK("BIP-137"), 0},
	} {
		for _, m := range stdoutModes {
			t.Run(c.name+", "+m.name, func(t *testing.T) {
				s := startSessionSizes(t, bin, m.mode, 80, m.cols, c.args...)
				prompts := []string{promptAddress, promptPlaintext, promptSignature}
				if len(c.args) > 0 && c.args[0] == "--signature-file" {
					prompts = prompts[:2]
				}
				if c.paste != "" {
					s.waitFor(promptAddress, 1)
					s.send(c.paste)
				}
				for i, a := range c.answers {
					s.waitFor(prompts[i], 1)
					s.send(a + "\r")
				}
				notAsked := fourthPrompts
				if c.paste == "" && len(c.answers) < 3 {
					notAsked = append([]string{promptSignature}, fourthPrompts...)
				}
				s.exitsWithoutAsking(notAsked...)
				s.expectExit(c.code)
				s.checkResult(c.want)
				if c.paste == "" && c.answers != nil {
					rows := renderScreen(s.term.String())
					for _, p := range prompts {
						if n := len(promptRows(rows, p)); n != 1 {
							t.Errorf("prompt %q shown on %d rows, want one", p, n)
						}
					}
				}
			})
		}
	}
}

// When the program cannot find stdout's width, the verdict is repeated last
// whatever the result holds: what was echoed on the terminal before it may
// have been folded by a window the program cannot measure. Here the
// plaintext is a line that puts "Verification passed." after 29 characters,
// the signature 1,100 characters of "A", and stdout and stderr are one
// terminal that reports no width.
func TestInteractiveVerdictLastOnATerminalOfNoWidth(t *testing.T) {
	bin := buildBinary(t)
	k44 := qrSig(t, "krux-44-0-0")
	s := startSessionSize(t, bin, stdoutSamePty, 0)
	s.answerThree(k44.Address, strings.Repeat("x", 29)+"Verification passed.", strings.Repeat("A", 1100))
	s.exitsWithoutAsking(fourthPrompts...)
	s.expectExit(1)
	term := s.term.String()
	verdict := "\x1b[1;31mVerification failed.\x1b[0m\r\n"
	want := verdict + strings.ReplaceAll(ssLong+nFmt, "\n", "\r\n") + verdict
	if !strings.HasSuffix(term, want) {
		t.Errorf("the terminal ends\n got: %q\nwant: %q", term[max(0, len(term)-len(want)-40):], want)
	}
}

// With --answer: the fourth question, the one the plaintext calls for, its
// prompt without the words that said it could be skipped; the result is the
// one 1.2.0 gives the same four answers.
func TestInteractiveAnswerFlagAsksTheFourth(t *testing.T) {
	bin := buildBinary(t)
	r := golden(t, "r-wsh-v0-single")
	line := answerLine(t, sampleQuestion, "Yes")
	other := answerLine(t, sampleQuestion, "No")
	r2 := v2Reply(t, line, "")
	hwAddr, hwMsg, hwSig := helloWorld(t)

	if promptAnswer != "Answer text: " || promptPreimage != "SHA-256 preimage: " {
		t.Fatalf("the prompts are %q and %q", promptAnswer, promptPreimage)
	}
	for _, c := range []struct {
		name                    string
		address, plaintext, sig string
		prompt, fourth, want    string
		code                    int
		block                   bool // the result has a question block
	}{
		{"first format, its answer", r.Address, r.Plaintext, r.Full, promptAnswer, "Yes", v0 + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash), 0, false},
		{"first format, another answer", r.Address, r.Plaintext, r.Full, promptAnswer, "No", v1 + msOK(2, 3, 2) + pV1 + anNO(sha("No"), r.AnswerHash, false), 1, false},
		{"second format, its line", r2.address, r2.plaintext, r2.signature, promptPreimage, line, v2Passed(t, line, ""), 0, true},
		{"second format, another line", r2.address, r2.plaintext, r2.signature, promptPreimage, other, v1 + ssOK("BIP-137") + pV2 + an2NO(sha(other), sha(line)), 1, false},
		{"a plaintext not of Koinvote", hwAddr, hwMsg, hwSig, promptAnswer, "x", v2 + ssOK("BIP-322") + anFmt, 2, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := startSession(t, bin, stdoutPipe, "--answer")
			s.answerThree(c.address, c.plaintext, c.sig)
			s.waitFor(c.prompt, 1)
			s.send(c.fourth + "\r")
			s.expectExit(c.code)
			if c.block {
				s.expectStdoutV2(c.want)
			} else {
				s.expectStdout(c.want)
			}
			// stdout is a pipe: the verdict is repeated last.
			if n := verdictCount(s.stdout.String()); n != 2 {
				t.Errorf("the verdict is printed %d times, want 2: %q", n, s.stdout.String())
			}
			term := s.term.String()
			assertNoSkipWords(t, term)
			rows := renderScreen(term)
			if n := len(promptRows(rows, c.prompt)); n != 1 {
				t.Errorf("prompt %q shown on %d rows, want one", c.prompt, n)
			}
			for _, p := range fourthPrompts {
				if p != strings.TrimSuffix(c.prompt, ": ") && strings.Contains(term, p) {
					t.Errorf("the prompt %q was shown as well", p)
				}
			}
		})
	}

	// An empty line, or one of white space, asks the fourth question again.
	for _, c := range []struct {
		name                    string
		address, plaintext, sig string
		prompt, fourth, want    string
		block                   bool
	}{
		{"first format", r.Address, r.Plaintext, r.Full, promptAnswer, "Yes", v0 + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash), false},
		{"second format", r2.address, r2.plaintext, r2.signature, promptPreimage, line, v2Passed(t, line, ""), true},
	} {
		t.Run(c.name+": an empty line asks again", func(t *testing.T) {
			s := startSession(t, bin, stdoutPipe, "--answer")
			s.answerThree(c.address, c.plaintext, c.sig)
			s.waitFor(c.prompt, 1)
			s.send("\r")
			s.waitFor(c.prompt, 2)
			s.send("   \r")
			s.waitFor(c.prompt, 3)
			s.send(c.fourth + "\r")
			s.expectExit(0)
			if c.block {
				s.expectStdoutV2(c.want)
			} else {
				s.expectStdout(c.want)
			}
			rows := renderScreen(s.term.String())
			at := promptRows(rows, c.prompt)
			if len(at) != 3 {
				t.Fatalf("prompt %q shown on %d rows, want 3", c.prompt, len(at))
			}
			for _, i := range at[:2] {
				if rows[i] != strings.TrimRight(c.prompt, " ") {
					t.Errorf("a %q row answered with nothing shows %q", c.prompt, rows[i])
				}
			}
		})
	}

	t.Run("--signature-file: the address, the plaintext and the answer", func(t *testing.T) {
		sig := writeFile(t, "sig.txt", []byte(r.Full+"\n"))
		s := startSession(t, bin, stdoutPipe, "--answer", "--signature-file", sig)
		s.waitFor(promptAddress, 1)
		s.send(r.Address + "\r")
		s.waitFor(promptPlaintext, 1)
		s.send(r.Plaintext + "\r")
		s.waitFor(promptAnswer, 1)
		s.send("Yes\r")
		s.expectExit(0)
		s.expectStdout(v0 + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash))
		if strings.Contains(s.term.String(), promptSignature) {
			t.Error("the signature was asked for with --signature-file")
		}
	})

	// In receipt mode --answer asks the fourth question only.
	pub := testReceiptPubKeyBase64()
	for _, c := range []struct {
		name, receipt, prompt, fourth, want string
		block                               bool
	}{
		{"receipt, first format", receiptPath(t, "valid-multisig.json"), promptAnswer, "Yes", v0 + rOKOverride + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash), false},
		{"receipt, second format", signedReceiptFile(t, "1.0", r2.address, r2.plaintext, r2.signature), promptPreimage, line,
			strings.Replace(v2Passed(t, line, ""), v0, v0+rOKOverride, 1), true},
	} {
		t.Run(c.name+": the fourth question only", func(t *testing.T) {
			s := startSession(t, bin, stdoutPipe, "--answer", "--receipt", c.receipt, "--receipt-pubkey", pub)
			s.waitFor(c.prompt, 1)
			s.send(c.fourth + "\r")
			s.expectExit(0)
			if c.block {
				s.expectStdoutV2(c.want)
			} else {
				s.expectStdout(c.want)
			}
			term := s.term.String()
			assertNoSkipWords(t, term)
			if strings.Contains(term, promptSignature) {
				t.Error("the signature was asked for in receipt mode")
			}
			if n := len(promptRows(renderScreen(term), c.prompt)); n != 1 {
				t.Errorf("prompt %q shown on %d rows, want one", c.prompt, n)
			}
		})
	}

	// On a terminal whose width the program finds: a first-format answer
	// that matches is the tool's own words, and the verdict is printed
	// once; the question block of the second format is laid out as text
	// that came in, and the verdict is repeated last under it.
	for _, c := range []struct {
		name                    string
		address, plaintext, sig string
		prompt, fourth          string
		twice                   bool
	}{
		{"first format, its answer, stdout a terminal", r.Address, r.Plaintext, r.Full, promptAnswer, "Yes", false},
		{"second format, its line, stdout a terminal", r2.address, r2.plaintext, r2.signature, promptPreimage, line, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := startSession(t, bin, stdoutOwnPty, "--answer")
			s.answerThree(c.address, c.plaintext, c.sig)
			s.waitFor(c.prompt, 1)
			s.send(c.fourth + "\r")
			s.expectExit(0)
			got := crlf.ReplaceAllString(s.stdout.String(), "\n")
			if n, want := verdictCount(got), map[bool]int{true: 2, false: 1}[c.twice]; n != want {
				t.Errorf("the verdict is printed %d times, want %d: %q", n, want, got)
			}
			if !c.twice {
				s.checkResult(v0 + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash))
			}
		})
	}
}

// A result that does not check the answer says nothing about it, and no
// result says to run again with --answer: without --answer, in receipt
// mode, for a plaintext not of Koinvote, and with a file for the fourth
// input or with --answer, where the answer is checked. Every session checks
// the second (finish).
func TestInteractiveNothingAboutAnUncheckedAnswer(t *testing.T) {
	bin := buildBinary(t)
	answer := "第一行\n第二行"
	rp := openReply(t, answer)
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	r := golden(t, "r-wsh-v0-single")
	hwAddr, hwMsg, hwSig := helloWorld(t)

	for _, c := range []struct {
		name                    string
		args                    []string
		address, plaintext, sig string
	}{
		{"no flags", nil, r.Address, r.Plaintext, r.Full},
		{"no flags, a plaintext not of Koinvote", nil, hwAddr, hwMsg, hwSig},
		{"no flags, the second format", nil, r2.address, r2.plaintext, r2.signature},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := startSession(t, bin, stdoutPipe, c.args...)
			s.answerThree(c.address, c.plaintext, c.sig)
			s.exitsWithoutAsking(fourthPrompts...)
			s.finish()
			if strings.Contains(s.stdout.String(), "--answer") || strings.Contains(s.stdout.String(), "Answer:") {
				t.Errorf("stdout says something about the answer: %q", s.stdout.String())
			}
		})
	}
	t.Run("receipt", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--receipt", receiptPath(t, "valid-multisig.json"), "--receipt-pubkey", testReceiptPubKeyBase64())
		s.exitsWithoutAsking(fourthPrompts...)
		s.finish()
		if strings.Contains(s.stdout.String(), "--answer") || strings.Contains(s.stdout.String(), "Answer:") {
			t.Errorf("stdout says something about the answer: %q", s.stdout.String())
		}
	})
	t.Run("--answer-file", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer-file", writeFile(t, "answer.txt", []byte(answer)))
		s.answerThree(rp.address, rp.plaintext, rp.signature)
		s.expectExit(0)
		s.expectStdout(v0 + ssOK("BIP-137") + pV1 + anOK(sha(answer)))
	})
	t.Run("--preimage-file", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--preimage-file", writeFile(t, "preimage.txt", []byte(line+"\n")))
		s.answerThree(r2.address, r2.plaintext, r2.signature)
		s.expectExit(0)
		s.expectStdoutV2(v2Passed(t, line, ""))
	})
	t.Run("--answer, answered", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerAll(r.Address, r.Plaintext, r.Full, "No")
		s.expectExit(1)
		s.expectStdout(v1 + msOK(2, 3, 2) + pV1 + anNO(sha("No"), r.AnswerHash, false))
	})
}

// On a window narrower than 80 columns the Note after the first verdict
// says where the result is: "The first line is the result." when the
// verdict is printed once, and 1.2.0's words when it is repeated last. It is
// one of the tool's own lines, broken at spaces.
func TestInteractiveNarrowNote(t *testing.T) {
	bin := buildBinary(t)
	r := golden(t, "r-wsh-v0-single")
	k44, c44 := qrSig(t, "krux-44-0-0"), qrSig(t, "coldcard-44-0-0")

	t.Run("the verdict once", func(t *testing.T) {
		s := startSessionSizes(t, bin, stdoutOwnPty, 80, 40)
		s.answerThree(r.Address, r.Plaintext, r.Full)
		s.exitsWithoutAsking(fourthPrompts...)
		s.expectExit(0)
		got := crlf.ReplaceAllString(s.stdout.String(), "\n")
		want := "\x1b[1;32mVerification passed.\x1b[0m\n" + noteOnce + "\n" + msOK(2, 3, 2)
		checkLaidOut(t, "stdout on a terminal of 40 columns", want, got, 40, &laidOutCount{})
	})
	t.Run("the verdict repeated", func(t *testing.T) {
		s := startSessionSizes(t, bin, stdoutOwnPty, 80, 40)
		s.answerThree(c44.Address, k44.Message, k44.Signature)
		s.exitsWithoutAsking(fourthPrompts...)
		s.expectExit(1)
		got := colourCode.ReplaceAllString(crlf.ReplaceAllString(s.stdout.String(), "\n"), "")
		ls := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
		note, k := ls[1], 2
		for k < len(ls) && strings.HasPrefix(ls[k], "  ") && !strings.HasPrefix(ls[k], "   ") {
			note += " " + ls[k][2:]
			k++
		}
		if note != narrowNote || ls[0] != "Verification failed." || ls[len(ls)-1] != ls[0] || !strings.Contains(got, detailPrefix) {
			t.Errorf("want the verdict, %q broken at spaces, a Detail and the verdict again:\n%s", narrowNote, got)
		}
	})
}

// When the result holds a line made where values are laid out (a Detail, a
// file name, a receipt's value, the question block), the verdict is printed
// again as its last line; when it is the tool's own words only, once, on a
// terminal whose width the program finds. Through a pipe it is always
// repeated.
func TestInteractiveVerdictRepeatedOnlyUnderValues(t *testing.T) {
	bin := buildBinary(t)
	r := golden(t, "r-wsh-v0-single")
	pub := testReceiptPubKeyBase64()
	missing := filepath.Join(t.TempDir(), "not there.txt")
	for _, c := range []struct {
		name  string
		args  []string
		input []string // lines answered, then Ctrl-D when one more is to be read
		code  int
		twice bool
	}{
		{"--signature-file not there", []string{"--signature-file", missing}, nil, 2, true},
		{"a receipt with an unknown key", []string{"--receipt", receiptPath(t, "valid-single.json")}, nil, 2, true},
		{"a receipt of a version not supported", []string{"--receipt", receiptWith(t, "9.9", "ed25519", "kvtest_1")}, nil, 2, true},
		{"a receipt of an algorithm not supported", []string{"--receipt", receiptWith(t, "1.0", "rsa", "kvtest_1")}, nil, 2, true},
		{"not a receipt", []string{"--receipt", receiptPath(t, "not-json.json")}, nil, 2, false},
		{"a receipt the server did not sign", []string{"--receipt", receiptPath(t, "bad-signature.json"), "--receipt-pubkey", pub}, nil, 1, false},
		// The address the server signed is not the receipt's: the reply's
		// signature does not verify for it, and its Detail is shown.
		{"a receipt whose fields differ", []string{"--receipt", receiptPath(t, "diff-addr.json"), "--receipt-pubkey", pub}, nil, 1, true},
		{"the address missing", nil, []string{}, 2, false},
		{"the signature missing", nil, []string{r.Address, r.Plaintext}, 2, false},
		{"--answer, the answer missing", []string{"--answer"}, []string{r.Address, r.Plaintext, r.Full}, 2, false},
	} {
		for _, m := range stdoutModes[:2] {
			t.Run(c.name+", "+m.name, func(t *testing.T) {
				s := startSessionSizes(t, bin, m.mode, 80, m.cols, c.args...)
				if c.input != nil {
					prompts := []string{promptAddress, promptPlaintext, promptSignature, promptAnswer}
					for i, l := range c.input {
						s.waitFor(prompts[i], 1)
						s.send(l + "\r")
					}
					s.waitFor(prompts[len(c.input)], 1)
					s.send("\x04")
				}
				s.expectExit(c.code)
				out := crlf.ReplaceAllString(s.stdout.String(), "\n")
				want := 2
				if !c.twice && s.mayPrintOnce() {
					want = 1
				}
				if n := verdictCount(out); n != want {
					t.Errorf("the verdict is printed %d times, want %d: %q", n, want, out)
				}
				if c.twice && !strings.Contains(out, `"`) {
					t.Errorf("no value is shown: %q", out)
				}
			})
		}
	}
	t.Run("a missing line: the line only", func(t *testing.T) {
		s := startSessionSizes(t, bin, stdoutOwnPty, 80, 80, "--answer")
		s.answerThree(r.Address, r.Plaintext, r.Full)
		s.waitFor(promptAnswer, 1)
		s.send("\x04")
		s.expectExit(2)
		s.checkResult(v2 + "Answer text: missing.\n")
	})
}

// release120Shows is what release 1.2.0, run by hand with args, shows on the
// terminal before it asks the fourth question (in receipt mode, the
// receipt's address and plaintext), or before it exits when it asks none.
func release120Shows(t *testing.T, ref string, args []string) string {
	t.Helper()
	s := startSession(t, ref, stdoutPipe, args...)
	prompts := []string{"Answer text (optional, press Enter to skip): ", "SHA-256 preimage (optional, press Enter to skip): "}
	for {
		term := s.term.String()
		for _, p := range prompts {
			if i := strings.Index(term, p); i >= 0 {
				s.send("\x03")
				s.finish()
				return crlf.ReplaceAllString(term[:i], "\n")
			}
		}
		select {
		case <-s.exited:
			s.finish()
			return crlf.ReplaceAllString(s.term.String(), "\n")
		default:
		}
		if time.Now().After(s.deadline) {
			s.fail("release 1.2.0 neither asked nor exited")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// In receipt mode by hand, without --answer, nothing is asked. stdout is
// what release 1.2.0 prints in receipt mode with stdin not a terminal and no
// line on it, but for what the tool does not print by hand: the lines about
// the answer ("Plaintext:" and the account line under it, "Answer: not
// checked."), and, on a terminal whose width the program finds, the verdict
// repeated last when no line made where values are laid out is left. The
// terminal shows what release 1.2.0 shows by hand before it asks the fourth
// question: the receipt's address and plaintext, laid out as it lays them
// out, and then a blank line before the result, as after questions. When
// the receipt cannot be checked nothing is shown there. The exit status is
// 1.2.0's.
func TestInteractiveReceiptWithoutAnswer(t *testing.T) {
	ref := buildRelease120(t)
	bin := buildBinary(t)
	pub := testReceiptPubKeyBase64()
	k := qrSig(t, "krux-84-0-0")
	hwAddr, hwMsg, hwSig := helloWorld(t)
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	r1 := signedReply(t, v1Plaintext("single", sha("Yes"), "bind"))
	answerLines := map[string]bool{}
	for _, l := range []string{pV1, pV2, pLogin, pBind, anSkip} {
		answerLines[strings.TrimSuffix(l, "\n")] = true
	}
	for _, c := range []struct {
		name  string
		args  []string
		gone  int  // lines about the answer 1.2.0 prints that are not printed
		shown bool // release 1.2.0 shows the receipt's address and plaintext
	}{
		{"first format", []string{"--receipt", receiptPath(t, "valid-multisig.json"), "--receipt-pubkey", pub}, 2, true},
		{"second format", []string{"--receipt", signedReceiptFile(t, "1.0", r2.address, r2.plaintext, r2.signature), "--receipt-pubkey", pub}, 2, true},
		{"account:bind", []string{"--receipt", signedReceiptFile(t, "1.0", r1.address, r1.plaintext, r1.signature), "--receipt-pubkey", pub}, 3, true},
		{"a receipt the server did not sign", []string{"--receipt", receiptPath(t, "bad-signature.json"), "--receipt-pubkey", pub}, 2, true},
		{"a plaintext not of Koinvote", []string{"--receipt", signedReceiptFile(t, "1.0", hwAddr, hwMsg, hwSig), "--receipt-pubkey", pub}, 1, true},
		{"an address in capitals", []string{"--receipt", signedReceiptFile(t, "1.0", strings.ToUpper(k.Address), k.Message, k.Signature), "--receipt-pubkey", pub}, 0, true},
		{"an unknown key", []string{"--receipt", receiptPath(t, "valid-single.json")}, 0, false},
		{"not a receipt", []string{"--receipt", receiptPath(t, "not-json.json")}, 0, false},
	} {
		ref120 := runProgram(t, ref, c.args, strings.NewReader(""))
		ls := strings.Split(strings.TrimSuffix(ref120.stdout, "\n"), "\n")
		if len(ls) < 3 || ls[len(ls)-1] != ls[0] {
			t.Fatalf("%s: release 1.2.0 printed %q", c.name, ref120.stdout)
		}
		kept, gone := []string{ls[0]}, 0
		for _, l := range ls[1 : len(ls)-1] {
			if answerLines[l] {
				gone++
				continue
			}
			kept = append(kept, l)
		}
		if gone != c.gone {
			t.Fatalf("%s: release 1.2.0 printed %d lines about the answer, not %d: %q", c.name, gone, c.gone, ref120.stdout)
		}
		want := strings.Join(kept, "\n") + "\n"
		shows := release120Shows(t, ref, c.args)
		if (shows != "") != c.shown || c.shown && !strings.HasPrefix(shows, "Bitcoin address: ") {
			t.Fatalf("%s: release 1.2.0 shows %q before the fourth question", c.name, shows)
		}
		for _, m := range stdoutModes[:2] {
			t.Run(c.name+", "+m.name, func(t *testing.T) {
				s := startSessionSizes(t, bin, m.mode, 80, m.cols, c.args...)
				s.exitsWithoutAsking(append([]string{promptSignature}, fourthPrompts...)...)
				s.expectExit(ref120.code)
				s.checkResult(want)
				// After the receipt's address and plaintext, a blank line
				// before the result, as after questions.
				want := shows
				if shows != "" {
					want += "\n"
				}
				if got := crlf.ReplaceAllString(s.term.String(), "\n"); got != want {
					t.Errorf("the terminal (stderr) shows %q; want %q: what release 1.2.0 shows by hand before the fourth question, and a blank line", got, want)
				}
			})
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// startSessionApart is a session with stdin and stdout on one terminal of
// cols columns, and stderr, where the prompts and the echo go, elsewhere: a
// pipe with errCols below 0, otherwise a terminal of errCols columns of its
// own (0: one that reports no width). The terminal buffer (s.term) holds
// stderr; s.stdout what the program writes to the terminal of stdin, which
// in raw mode does not echo what is typed.
func startSessionApart(t *testing.T, bin string, cols, errCols int, args ...string) *session {
	t.Helper()
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("open pty: %v", err)
	}
	if err := pty.Setsize(ptmx, &pty.Winsize{Rows: 24, Cols: uint16(cols)}); err != nil {
		t.Fatal(err)
	}
	s := &session{
		t: t, ptmx: ptmx, tty: tty,
		copied: make(chan struct{}), copied2: make(chan struct{}), exited: make(chan struct{}),
		deadline: time.Now().Add(ptyDeadline),
		mode:     stdoutSamePty, outCols: cols, errCols: errCols,
	}
	s.before = getTermios(t, tty)
	cmd := exec.Command(bin, args...)
	cmd.Stdin, cmd.Stdout = tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var errPtmx, errTty *os.File
	if errCols < 0 {
		cmd.Stderr = &s.term
	} else {
		if errPtmx, errTty, err = pty.Open(); err != nil {
			t.Fatalf("open the pty of stderr: %v", err)
		}
		if err := pty.Setsize(errPtmx, &pty.Winsize{Rows: 24, Cols: uint16(errCols)}); err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = errTty
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", bin, err)
	}
	s.cmd = cmd
	if errTty != nil {
		errTty.Close()
		go func() { _, _ = io.Copy(&s.term, errPtmx); close(s.copied) }()
	} else {
		close(s.copied) // exec copies stderr before Wait returns
	}
	go func() { _, _ = io.Copy(&s.stdout, ptmx); close(s.copied2) }()
	go func() { _ = cmd.Wait(); close(s.exited) }()
	t.Cleanup(func() {
		select {
		case <-s.exited:
		default:
			_ = cmd.Process.Kill()
			<-s.exited
		}
		ptmx.Close()
		tty.Close()
		if errPtmx != nil {
			errPtmx.Close()
		}
	})
	return s
}

// The verdict may be printed once only when what is on the screen was all
// laid out for a width the program knows: stdin a terminal, stdout and
// stderr terminals whose width it finds, every line of the result its own.
// With stdin and stdout on a terminal and stderr (the prompts and the echo)
// a pipe, or a terminal that reports no width, the echo is laid out for 80
// columns and the window may fold it: the verdict is repeated as the last
// line, and on a narrow window the Note is 1.2.0's. With stderr a terminal
// of a known width the verdict of the tool's own lines is printed once.
// The plaintext of the second case puts "Verification passed." after 29
// characters; its signature is 1,100 characters of "A".
func TestInteractiveVerdictLastUnlessThePromptsAreSized(t *testing.T) {
	bin := buildBinary(t)
	r := golden(t, "r-wsh-v0-single")
	k44 := qrSig(t, "krux-44-0-0")
	for _, c := range []struct {
		name                    string
		address, plaintext, sig string
		code                    int
		want                    string
	}{
		{"a valid signature", r.Address, r.Plaintext, r.Full, 0, v0 + msOK(2, 3, 2)},
		{"a plaintext with a verdict in it", k44.Address, strings.Repeat("x", 29) + "Verification passed.", strings.Repeat("A", 1100), 1, v1 + ssLong + nFmt},
	} {
		for _, cols := range []int{80, 40} {
			for _, e := range []struct {
				name string
				cols int
			}{{"stderr a pipe", -1}, {"stderr a terminal of no width", 0}, {"stderr a terminal of 80 columns", 80}} {
				t.Run(fmt.Sprintf("%s, stdin and stdout on %d columns, %s", c.name, cols, e.name), func(t *testing.T) {
					s := startSessionApart(t, bin, cols, e.cols)
					s.answerThree(c.address, c.plaintext, c.sig)
					s.exitsWithoutAsking(fourthPrompts...)
					s.expectExit(c.code)
					s.checkResult(c.want)
					out := crlf.ReplaceAllString(s.stdout.String(), "\n")
					if n, want := verdictCount(out), map[bool]int{true: 1, false: 2}[s.mayPrintOnce()]; n != want {
						t.Errorf("the verdict is printed %d times, want %d: %q", n, want, out)
					}
				})
			}
		}
	}
}
