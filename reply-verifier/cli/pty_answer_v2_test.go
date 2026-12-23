//go:build darwin || linux

package cli_test

// The second plaintext format in interactive mode (answer v2 spec 2.1, 2.3;
// spec 4 items 5 and 7), on a pseudo-terminal as in pty_test.go.

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"koinvote/internal/pkg/replytext"
)

// answerV2 goes through the questions for a second-format plaintext: the
// fourth prompt is the preimage's. The session must have been started with
// --answer.
func (s *session) answerV2(r reply, fourth string) {
	s.t.Helper()
	s.waitFor(promptAddress, 1)
	s.send(r.address + "\r")
	s.waitFor(promptPlaintext, 1)
	s.send(r.plaintext + "\r")
	s.waitFor(promptSignature, 1)
	s.send(r.signature + "\r")
	s.waitFor(promptPreimage, 1)
	s.send(fourth + "\r")
}

func TestInteractiveAnswerV2(t *testing.T) {
	bin := buildBinary(t)
	f := loadV2Vectors(t)
	line := answerLine(t, sampleQuestion, "Yes")
	r := v2Reply(t, line, "")

	// Spec 2.1: the fourth question depends on the plaintext.
	t.Run("the preimage prompt for a second-format plaintext", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerV2(r, line)
		s.expectExit(0)
		s.expectStdoutV2(v2Passed(t, line, ""))
		term := s.term.String()
		if strings.Contains(term, "Answer text") {
			t.Error("the answer prompt was shown for a second-format plaintext")
		}
		if n := len(promptRows(renderScreen(term), promptPreimage)); n != 1 {
			t.Errorf("preimage prompt shown %d times, want once", n)
		}
		for _, result := range []string{"Verification", "Question, as signed", "Answer: matches"} {
			if strings.Contains(term, result) {
				t.Errorf("the terminal (stderr) shows %q; results go to stdout only", result)
			}
		}
	})
	t.Run("the answer prompt for a first-format plaintext with an account part", func(t *testing.T) {
		r1 := signedReply(t, v1Plaintext("single", sha("Yes"), "login"))
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerAll(r1.address, r1.plaintext, r1.signature, "Yes")
		s.expectExit(0)
		s.expectStdout(v0 + ssOK("BIP-137") + pV1 + pLogin + anOK(sha("Yes")))
		if strings.Contains(s.term.String(), promptPreimage) {
			t.Error("the preimage prompt was shown for a first-format plaintext")
		}
	})
	// With --answer the preimage is to be given: Enter on an empty line
	// asks for it again, and Ctrl-D ends the input as at the other
	// questions.
	t.Run("Enter on the preimage asks for it again", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerV2(r, "")
		s.waitFor(promptPreimage, 2)
		s.send(line + "\r")
		s.expectExit(0)
		s.expectStdoutV2(v2Passed(t, line, ""))
	})
	t.Run("Ctrl-D on the preimage ends the input", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.waitFor(promptAddress, 1)
		s.send(r.address + "\r" + r.plaintext + "\r" + r.signature + "\r")
		s.waitFor(promptPreimage, 1)
		s.send("\x04")
		s.expectExit(2)
		s.expectStdout(v2 + "SHA-256 preimage: missing.\n")
	})

	// Spec 2.3: the preimage is not held to 4,096 characters.
	t.Run("a preimage of more than 4,096 characters pasted in one write", func(t *testing.T) {
		v := f.Valid[0]
		for _, c := range f.Valid {
			if len(c.Preimage) > len(v.Preimage) {
				v = c
			}
		}
		if len(v.Preimage) <= 4096 {
			t.Fatalf("longest vector is %d characters", len(v.Preimage))
		}
		rv := v2Reply(t, v.Preimage, "")
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerV2(rv, v.Preimage)
		s.expectExit(0)
		s.expectStdoutV2(v2Passed(t, v.Preimage, ""))
	})
	t.Run("a preimage of 20,000 characters and 60,000 bytes", func(t *testing.T) {
		q := replytext.Question{Title: strings.Repeat("長", 20000-200), Type: replytext.TypeOpen}
		long := answerLine(t, q, "ok")
		rl := v2Reply(t, long, "")
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerV2(rl, long)
		s.expectExit(0)
		s.expectStdoutV2(v2Passed(t, long, ""))
	})
	t.Run("a preimage of more than 65,536 bytes", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerV2(r, line+strings.Repeat("x", 70000-len(line)))
		s.expectExit(2)
		// K is the number of bytes of the line typed, those past the limit
		// included (spec 2.3, 6.4). Whether the signature and Plaintext
		// lines are printed above it is not fixed; no Answer line is.
		assertPreimageTooLong(t, s.stdout.String(), 70000)
	})

	// Spec 2.3 and 6.4: 0x7F is the delete key on a terminal, so a line
	// holding U+007F does not reach the tool as it is; the result says to
	// use --preimage-file.
	t.Run("a preimage holding U+007F", func(t *testing.T) {
		v := validVector(t, f, "\u007f")
		rv := v2Reply(t, v.Preimage, "")
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerV2(rv, v.Preimage)
		s.expectExit(1)
		out := s.stdout.String()
		if !strings.HasPrefix(out, v1+ssOK("BIP-137")+pV2) || !strings.HasSuffix(out, an2Tip+an2FileTip+v1) ||
			!strings.Contains(out, "\nAnswer: does NOT match. The SHA-256 of the preimage is ") {
			t.Errorf("stdout %q; want AN2-NO and its two hints", out)
		}
	})

	t.Run("--preimage-file asks no fourth question", func(t *testing.T) {
		p := writeFile(t, "preimage.txt", []byte(line+"\n"))
		s := startSession(t, bin, stdoutPipe, "--preimage-file", p)
		s.waitFor(promptAddress, 1)
		s.send(r.address + "\r")
		s.waitFor(promptPlaintext, 1)
		s.send(r.plaintext + "\r")
		s.waitFor(promptSignature, 1)
		s.send(r.signature + "\r")
		s.expectExit(0)
		s.expectStdoutV2(v2Passed(t, line, ""))
		if strings.Contains(s.term.String(), promptPreimage) || strings.Contains(s.term.String(), "Answer text") {
			t.Error("a fourth prompt was shown with --preimage-file")
		}
	})

	// Spec 2.2: in receipt mode the one question is the one the receipt's
	// plaintext calls for.
	t.Run("--receipt with a second-format plaintext asks for the preimage", func(t *testing.T) {
		receipt := signedReceiptFile(t, "1.0", r.address, r.plaintext, r.signature)
		s := startSession(t, bin, stdoutPipe, "--answer", "--receipt", receipt, "--receipt-pubkey", testReceiptPubKeyBase64())
		s.waitFor(promptPreimage, 1)
		term := s.term.String()
		ia, ip, iq := summaryIndexes(t, term, r.address, r.plaintext, promptPreimage)
		if ia < 0 || ip < 0 || !(ia < ip && ip < iq) {
			t.Errorf("want the receipt's address, then its plaintext, then the preimage prompt; terminal %q", term)
		}
		s.send(line + "\r")
		s.expectExit(0)
		q, answer, _ := replytext.CheckCanonicalLine(line)
		s.expectStdoutV2(v0 + rOKOverride + ssOK("BIP-137") + pV2 + an2OK(sha(line)) + questionBlock(t, q, answer))
		if strings.Contains(s.term.String(), "Answer text") {
			t.Error("the answer prompt was shown for a second-format receipt")
		}
	})
	t.Run("--receipt with a first-format plaintext asks for the answer", func(t *testing.T) {
		r1 := signedReply(t, v1Plaintext("open", sha("an answer"), "bind"))
		receipt := signedReceiptFile(t, "1.0", r1.address, r1.plaintext, r1.signature)
		s := startSession(t, bin, stdoutPipe, "--answer", "--receipt", receipt, "--receipt-pubkey", testReceiptPubKeyBase64())
		s.waitFor(promptAnswer, 1)
		s.send("an answer\r")
		s.expectExit(0)
		s.expectStdout(v0 + rOKOverride + ssOK("BIP-137") + pV1 + pBind + anOK(sha("an answer")))
		if strings.Contains(s.term.String(), promptPreimage) {
			t.Error("the preimage prompt was shown for a first-format receipt")
		}
	})
}

// expectStdoutV2 is expectStdout for output with a question block, compared
// with each value joined back (expectV2).
func (s *session) expectStdoutV2(want string) {
	s.t.Helper()
	if !s.finished {
		s.t.Fatal("expectStdoutV2 before finish")
	}
	want = s.expected(want)
	got := s.stdout.String()
	if normDetail(unwrapped(got)) != normDetail(unwrapped(want)) {
		s.t.Errorf("stdout, values joined\n got: %q\nwant: %q", unwrapped(got), unwrapped(want))
	}
	checkWrapped(s.t, "stdout", got)
}

// assertPreimageTooLong checks the result of a preimage over 65,536 bytes
// typed: "Could not verify.", the line of spec 2.3 with K bytes, no Answer
// line, the verdict last.
func assertPreimageTooLong(t *testing.T, out string, k int) {
	t.Helper()
	want := fmt.Sprintf("SHA-256 preimage: too long (%d bytes were read). Save it in a text file and run again with --preimage-file <file>.\n", k)
	if !strings.HasPrefix(out, v2) || !strings.HasSuffix(out, want+v2) || strings.Contains(out, "\nAnswer:") {
		t.Errorf("stdout %q; want %q", out, want)
	}
}

// lineOfBytes is a line in the form for an open question, its title
// padded with "t": of exactly n bytes; or, with n 0, one whose title ends
// with a three-byte character on bytes at, at+1 and at+2 of the line
// (0-based); or, with at below 0, one of n bytes whose title ends with a
// three-byte character.
func lineOfBytes(t *testing.T, n, at int) string {
	t.Helper()
	q := replytext.Question{Type: replytext.TypeOpen}
	base := answerLine(t, q, "ok")
	off := strings.Index(base, `"title":"`) + len(`"title":"`)
	after := len(base) - off // the bytes after the title
	switch {
	case n == 0:
		n = at + 3 + after
	case at < 0:
		at = n - after - 3
	default:
		q.Title = strings.Repeat("t", n-len(base))
		at = -1
	}
	if at >= 0 {
		q.Title = strings.Repeat("t", at-off) + "長"
	}
	line := answerLine(t, q, "ok")
	if len(line) != n || (at >= 0 && line[at:at+3] != "長") {
		t.Fatalf("line of %d bytes, want %d", len(line), n)
	}
	return line
}

// Spec 6.2, 6.4: what is echoed on the terminal, and the preimage's limit
// in bytes.
func TestInteractiveEchoAndLimits(t *testing.T) {
	bin := buildBinary(t)

	// Spec 6.2: a pasted line is echoed one whole character at a time; a
	// hidden or unprintable character as "?". What is read is unchanged.
	t.Run("C1 controls and bidirectional controls are not echoed", func(t *testing.T) {
		// Pasted where the line holds all of it: each shows as "?".
		s := startSession(t, bin, stdoutPipe)
		s.waitFor(promptAddress, 1)
		s.send("Q \u009b2J\u009b8m \u009d0;x\u009c \u202e end")
		s.settle()
		term := s.term.String()
		assertCleanEcho(t, "the echo", term[strings.Index(term, promptAddress)+len(promptAddress):])
		if row, _ := rowOf(renderScreen(term), promptAddress); row != promptAddress+"Q ?2J?8m ?0;x? ? end" {
			t.Errorf("row %q, want %q", row, promptAddress+"Q ?2J?8m ?0;x? ? end")
		}
		s.send("\x03")
		s.finish()

		// In a preimage pasted whole, whatever of it is echoed; what is
		// read is unchanged.
		q := replytext.Question{
			Title: "Q \u009b2J\u009b8m \u009d0;x\u0007\u009c \u202e end",
			Type:  replytext.TypeSingle, Options: []string{"Yes", "No"},
		}
		line := answerLine(t, q, "Yes")
		r := v2Reply(t, line, "")
		s = startSession(t, bin, stdoutPipe, "--answer")
		s.answerV2(r, line)
		s.expectExit(0)
		s.expectStdoutV2(v2Passed(t, line, ""))
		term = s.term.String()
		assertCleanEcho(t, "the preimage's echo", term[strings.Index(term, promptPreimage)+len(promptPreimage):])
	})

	// Spec 6.4: the receipt's plaintext shown before the question is shown
	// with its control and formatting characters escaped.
	t.Run("the receipt's plaintext is not echoed as it is", func(t *testing.T) {
		k := qrSig(t, "krux-84-0-0")
		crafted := k.Message + " \x1b[2J\u009b1;31m\u202e"
		receipt := signedReceiptFile(t, "1.0", k.Address, crafted, k.Signature)
		s := startSession(t, bin, stdoutPipe, "--answer", "--receipt", receipt, "--receipt-pubkey", testReceiptPubKeyBase64())
		s.waitFor(promptAnswer, 1)
		term := s.term.String()
		assertCleanEcho(t, "the receipt's summary", term[:strings.Index(term, promptAnswer)])
		s.send("\x03")
		s.finish()
	})

	// Spec 6.4: a second-format plaintext with an account part, and a
	// receipt holding one, ask for the preimage.
	line := answerLine(t, sampleQuestion, "Yes")
	for _, account := range []string{"login", "bind"} {
		account := account
		r := v2Reply(t, line, account)
		t.Run("account:"+account+" asks for the preimage", func(t *testing.T) {
			s := startSession(t, bin, stdoutPipe, "--answer")
			s.answerV2(r, line)
			s.expectExit(0)
			s.expectStdoutV2(v2Passed(t, line, account))
		})
		t.Run("a receipt with account:"+account+" asks for the preimage", func(t *testing.T) {
			receipt := signedReceiptFile(t, "1.0", r.address, r.plaintext, r.signature)
			s := startSession(t, bin, stdoutPipe, "--answer", "--receipt", receipt, "--receipt-pubkey", testReceiptPubKeyBase64())
			s.waitFor(promptPreimage, 1)
			s.send(line + "\r")
			s.expectExit(0)
			want := strings.Replace(v2Passed(t, line, account), v0, v0+rOKOverride, 1)
			s.expectStdoutV2(want)
			if strings.Contains(s.term.String(), "Answer text") {
				t.Error("the answer prompt was shown")
			}
		})
	}

	// Spec 2.3 and 6.4: the limit is 65,536 bytes of the line, and K counts
	// every byte typed.
	for _, c := range []struct {
		name  string
		n, at int
		ok    bool
	}{
		{"65,535 bytes", 65535, 0, true},
		{"65,536 bytes", 65536, 0, true},
		{"65,536 bytes, three-byte characters in it", 65536, -1, true},
		{"65,537 bytes", 65537, 0, false},
		{"a three-byte character ending on the 65,536th byte, more after it", 0, 65533, false},
		{"a three-byte character across the 65,536th byte", 0, 65534, false},
		{"a three-byte character starting on the 65,536th byte", 0, 65535, false},
	} {
		c := c
		t.Run("a preimage of "+c.name, func(t *testing.T) {
			line := lineOfBytes(t, c.n, c.at)
			r := v2Reply(t, line, "")
			s := startSession(t, bin, stdoutPipe, "--answer")
			s.answerV2(r, line)
			if c.ok {
				s.expectExit(0)
				s.expectStdoutV2(v2Passed(t, line, ""))
				return
			}
			s.expectExit(2)
			assertPreimageTooLong(t, s.stdout.String(), len(line))
		})
	}
}

var lineControl = regexp.MustCompile("\x1b\\[[0-9]*[KGCD]")

// assertCleanEcho checks text the terminal was sent: valid UTF-8, no ESC,
// no BEL, no C1 control (as one byte or as U+0080 to U+009F) and no
// bidirectional control.
func assertCleanEcho(t *testing.T, name, text string) {
	t.Helper()
	// The sequences that redraw a line (spec 6.6 rule three: back to the
	// start, clear it) are the tool's own; nothing else may start with ESC.
	text = lineControl.ReplaceAllString(text, "")
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			t.Errorf("%s: byte %#x at %d is not UTF-8", name, text[i], i)
		case r == 0x1b, r == 0x07, r >= 0x80 && r <= 0x9f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x61c:
			t.Errorf("%s: U+%04X at %d", name, r, i)
		}
		i += size
	}
}
