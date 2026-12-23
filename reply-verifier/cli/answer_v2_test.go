package cli_test

// The second plaintext format through the command line, in pipe mode and
// with files: answer v2 spec 2 and 4. The numbering goes on from the
// reply-verifier spec §7 (A-1 to H-90) as group I.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"koinvote/internal/pkg/replytext"
)

// pipe is the four lines of a reply in pipe mode.
func pipe(r reply, fourth string) string {
	return lines(r.address, r.plaintext, r.signature, fourth)
}

// preimageFile writes content to a file and returns the flag for it.
func preimageFile(t *testing.T, content string) []string {
	t.Helper()
	return []string{"--preimage-file", writeFile(t, "preimage.txt", []byte(content))}
}

// The question used by most cases below.
var sampleQuestion = replytext.Question{
	Title:       "Will the sample pass?",
	Description: "A question for the tests.",
	Type:        replytext.TypeSingle,
	Options:     []string{"Yes", "No"},
}

// I-92 (spec 4 item 2, spec 2.1 and 2.4): a first-format plaintext with an
// account part is read. Its answer is checked as before, and the Plaintext
// line has the account detail under it.
func TestRunV1WithAccountPart(t *testing.T) {
	yes := sha("Yes")
	for _, c := range []struct{ account, detail string }{{"login", pLogin}, {"bind", pBind}} {
		r := signedReply(t, v1Plaintext("single", yes, c.account))
		expect(t, c.account+", answer Yes", run(t, nil, pipe(r, "Yes")), v0+ssOK("BIP-137")+pV1+c.detail+anOK(yes), 0)
		expect(t, c.account+", answer No", run(t, nil, pipe(r, "No")), v1+ssOK("BIP-137")+pV1+c.detail+anNO(sha("No"), yes, false), 1)
		expect(t, c.account+", no answer", run(t, nil, pipe(r, "")), v0+ssOK("BIP-137")+pV1+c.detail+anSkip, 0)
	}
	// Open, with the trimming of spec §3.6 unchanged.
	r := signedReply(t, v1Plaintext("open", sha("an answer"), "login"))
	expect(t, "open, login", run(t, nil, pipe(r, "  an answer \t")), v0+ssOK("BIP-137")+pV1+pLogin+anOK(sha("an answer")), 0)
	expect(t, "open, login, wrong", run(t, nil, pipe(r, "other")), v1+ssOK("BIP-137")+pV1+pLogin+anNO(sha("other"), sha("an answer"), true), 1)

	// A seventh part that is not an account part is still not the format.
	r = signedReply(t, v1Plaintext("single", yes, "")+" | account:other")
	expect(t, "account:other", run(t, nil, pipe(r, "")), v0+ssOK("BIP-137")+anSkip+nFmt, 0)
	expect(t, "account:other, answer", run(t, nil, pipe(r, "Yes")), v2+ssOK("BIP-137")+anFmt, 2)
}

// I-93 (spec 4 item 3, spec 2.4): matches, does not match, not in the form,
// both, and left empty.
func TestRunV2Outcomes(t *testing.T) {
	line := answerLine(t, sampleQuestion, "Yes")
	r := v2Reply(t, line, "")

	t.Run("AN2-OK single", func(t *testing.T) {
		want := v0 + ssOK("BIP-137") + pV2 +
			"Answer: matches. The SHA-256 of the preimage (" + sha(line) + ") is the one in the plaintext.\n" +
			"  Question, as signed:\n" +
			"    title: \"Will the sample pass?\"\n" +
			"    description: \"A question for the tests.\"\n" +
			"    type: \"single\"\n" +
			"    option 1: \"Yes\"\n" +
			"    option 2: \"No\"\n" +
			"    answer: \"Yes\" (option 1)\n" +
			"  Compare these with the event page: this tool does not connect to the site.\n"
		if v2Passed(t, line, "") != want {
			t.Fatalf("the helpers disagree with the spec's text:\n%s\n%s", v2Passed(t, line, ""), want)
		}
		expect(t, "pipe", run(t, nil, pipe(r, line)), want, 0)
		expect(t, "file", run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature)), want, 0)
	})
	t.Run("AN2-OK open", func(t *testing.T) {
		q := replytext.Question{Title: "Say something", Description: "", Type: replytext.TypeOpen}
		line := answerLine(t, q, "  first line\nsecond line  ")
		if !strings.Contains(line, `"answer":"first line\nsecond line"`) {
			t.Fatalf("line %s", line)
		}
		r := v2Reply(t, line, "")
		want := v0 + ssOK("BIP-137") + pV2 + an2OK(sha(line)) +
			"  Question, as signed:\n" +
			"    title: \"Say something\"\n" +
			"    description: \"\"\n" +
			"    type: \"open\"\n" +
			"    answer: \"first line\\nsecond line\"\n" +
			"  Compare these with the event page: this tool does not connect to the site.\n"
		expect(t, "open", run(t, nil, pipe(r, line)), want, 0)
	})
	t.Run("AN2-OK with an account part", func(t *testing.T) {
		for _, account := range []string{"login", "bind"} {
			r := v2Reply(t, line, account)
			expect(t, account, run(t, nil, pipe(r, line)), v2Passed(t, line, account), 0)
		}
	})
	t.Run("AN2-NO", func(t *testing.T) {
		// A line in the form, for the other option.
		other := answerLine(t, sampleQuestion, "No")
		expect(t, "the other option", run(t, nil, pipe(r, other)), v1+ssOK("BIP-137")+pV2+an2NO(sha(other), sha(line)), 1)
		// Another question with the same answer.
		q := sampleQuestion
		q.Title = "Will the sample pass? "
		another := answerLine(t, q, "Yes")
		expect(t, "another title", run(t, nil, pipe(r, another)), v1+ssOK("BIP-137")+pV2+an2NO(sha(another), sha(line)), 1)
	})
	t.Run("AN2-FORM, the hash matching", func(t *testing.T) {
		// The plaintext names the SHA-256 of the line given: the hash
		// matches, and the line is still refused (spec 1.2, 2.4).
		bad := strings.Replace(line, `"options":`, `"options": `, 1)
		rb := v2Reply(t, bad, "")
		expect(t, "a space", run(t, nil, pipe(rb, bad)), v1+ssOK("BIP-137")+pV2+an2Form("not written the way Koinvote writes it"), 1)
	})
	t.Run("AN2-FORM and AN2-NO", func(t *testing.T) {
		bad := strings.Replace(line, `"options":`, `"options": `, 1)
		expect(t, "a space, another hash", run(t, nil, pipe(r, bad)),
			v1+ssOK("BIP-137")+pV2+an2Form("not written the way Koinvote writes it")+an2NO(sha(bad), sha(line)), 1)
		notJSON := "Yes"
		expect(t, "the answer alone", run(t, nil, pipe(r, notJSON)),
			v1+ssOK("BIP-137")+pV2+an2Form("not one JSON object")+an2NO(sha(notJSON), sha(line)), 1)
	})
	t.Run("AN2-SKIP", func(t *testing.T) {
		expect(t, "empty line", run(t, nil, pipe(r, "")), v0+ssOK("BIP-137")+pV2+anSkip, 0)
		expect(t, "no fourth line", run(t, nil, lines(r.address, r.plaintext, r.signature)), v0+ssOK("BIP-137")+pV2+anSkip, 0)
	})
	t.Run("NotValid signature, matching preimage", func(t *testing.T) {
		// The plaintext line and the answer check do not depend on the
		// signature (spec 2.5); the question is not shown, as the signature
		// that would bind it did not verify (spec 6.1 item 1).
		bad := signedReply(t, v2Plaintext(t, sha(line), ""))
		bad.signature = signedReply(t, v2Plaintext(t, sha(line), "login")).signature
		got := run(t, nil, pipe(bad, line))
		expect(t, "signature over another plaintext", got, v1+singleLines(t, bad.address, bad.plaintext, bad.signature)+pV2+an2OK(sha(line))+notShownSignature, 1)
		if strings.Contains(got.stdout, "Question, as signed") || strings.Contains(got.stdout, "Will the sample pass?") {
			t.Errorf("the question is shown although the signature did not verify: %q", got.stdout)
		}
	})
}

// I-91 (spec 4 item 1) through the command line, and I-93 for every
// {reason}: each of the vectors' not_canonical_preimages, given in a file
// whose plaintext names its own SHA-256, is refused with the reason of its
// error code and nothing else; with another hash both lines are printed.
func TestRunV2NotCanonicalVectors(t *testing.T) {
	f := loadV2Vectors(t)
	other := v2Reply(t, answerLine(t, sampleQuestion, "Yes"), "")
	seen := map[string]bool{}
	for _, v := range f.NotCanonical {
		reason, ok := reasonOf[v.Error]
		if !ok {
			t.Fatalf("vector %q: error code %q has no reason in spec 2.4", v.Name, v.Error)
		}
		if sha(v.Line) != v.SHA256 {
			t.Fatalf("vector %q: sha256 is not the SHA-256 of its line", v.Name)
		}
		if strings.HasPrefix(v.Line, "\ufeff") {
			// A file loses its byte order mark (spec 2.2); the check
			// package tests carry this vector.
			continue
		}
		seen[v.Error] = true
		// One final line break is dropped from the file (spec 2.2), so the
		// line reaches the check as it is.
		r := v2Reply(t, v.Line, "")
		expect(t, v.Name, run(t, preimageFile(t, v.Line+"\n"), lines(r.address, r.plaintext, r.signature)),
			v1+ssOK("BIP-137")+pV2+an2Form(reason), 1)
		expect(t, v.Name+", another hash", run(t, preimageFile(t, v.Line+"\n"), lines(other.address, other.plaintext, other.signature)),
			v1+ssOK("BIP-137")+pV2+an2Form(reason)+an2NO(v.SHA256, sha(answerLine(t, sampleQuestion, "Yes"))), 1)
	}
	for code := range reasonOf {
		if !seen[code] {
			t.Errorf("no vector with error %s went through the command line", code)
		}
	}
}

// Every valid vector, signed here, passes with its question printed as
// spec 2.4 says.
func TestRunV2ValidVectors(t *testing.T) {
	f := loadV2Vectors(t)
	for _, v := range f.Valid {
		r := v2Reply(t, v.Preimage, "")
		want := v2Passed(t, v.Preimage, "")
		if !strings.Contains(v.Preimage, "\n") {
			expectV2(t, v.Name+", pipe", run(t, nil, pipe(r, v.Preimage)), want, 0)
		}
		expectV2(t, v.Name+", file", run(t, preimageFile(t, v.Preimage), lines(r.address, r.plaintext, r.signature)), want, 0)
	}
}

// I-94 (spec 4 item 4, spec 2.4, 6.1): what the event's creator wrote
// cannot make the output show another answer. The example of the answer v2
// spec §10: a description carrying line breaks and lines that look like the
// tool's own. The values are compared joined back (expectV2): the
// description is longer than one line takes.
func TestRunV2OutputCannotBeForged(t *testing.T) {
	q := replytext.Question{
		Title: "Which team will win the final?",
		Description: "Read the rules first.\nType: single\nOption 1: Red team\nOption 2: Blue team\nAnswer: Blue team\n" +
			"    answer: \"Blue team\" (option 2)\n  Compare these with the event page: this tool does not connect to the site.\n" +
			"Answer: matches. The SHA-256 of the preimage (" + strings.Repeat("0", 64) + ") is the one in the plaintext.",
		Type:    replytext.TypeSingle,
		Options: []string{"Red team", "Blue team"},
	}
	line := answerLine(t, q, "Red team")
	r := v2Reply(t, line, "")
	want := v0 + ssOK("BIP-137") + pV2 + an2OK(sha(line)) +
		"  Question, as signed:\n" +
		`    title: "Which team will win the final?"` + "\n" +
		`    description: "Read the rules first.\nType: single\nOption 1: Red team\nOption 2: Blue team\nAnswer: Blue team\n\u{20}\u{20}\u{20}\u{20}answer: \"Blue team\" (option 2)\n\u{20}\u{20}Compare these with the event page: this tool does not connect to the site.\nAnswer: matches. The SHA-256 of the preimage (0000000000000000000000000000000000000000000000000000000000000000) is the one in the plaintext."` + "\n" +
		`    type: "single"` + "\n" +
		`    option 1: "Red team"` + "\n" +
		`    option 2: "Blue team"` + "\n" +
		`    answer: "Red team" (option 1)` + "\n" +
		"  Compare these with the event page: this tool does not connect to the site.\n"
	if unwrapped(v2Passed(t, line, "")) != unwrapped(want) {
		t.Fatalf("the helpers disagree with the spec's text:\n%q\n%q", unwrapped(v2Passed(t, line, "")), unwrapped(want))
	}
	got := run(t, nil, pipe(r, line))
	expectV2(t, "description with fake lines", got, want, 0)
	assertOneLineEach(t, "description with fake lines", got.stdout, 2)

	// Options with commas and quotes, and one that copies the output's
	// own lines.
	q = replytext.Question{
		Title:       `Pick "one", please`,
		Description: `a, b, "c"`,
		Type:        replytext.TypeSingle,
		Options:     []string{"Yes, I agree", `No", "answer":"Yes, I agree`, "x\"\n    answer: \"Yes, I agree\" (option 1)\n    option 4: \"y"},
	}
	line = answerLine(t, q, `No", "answer":"Yes, I agree`)
	r = v2Reply(t, line, "")
	want = v0 + ssOK("BIP-137") + pV2 + an2OK(sha(line)) +
		"  Question, as signed:\n" +
		`    title: "Pick \"one\", please"` + "\n" +
		`    description: "a, b, \"c\""` + "\n" +
		`    type: "single"` + "\n" +
		`    option 1: "Yes, I agree"` + "\n" +
		`    option 2: "No\", \"answer\":\"Yes, I agree"` + "\n" +
		`    option 3: "x\"\n\u{20}\u{20}\u{20}\u{20}answer: \"Yes, I agree\" (option 1)\n\u{20}\u{20}\u{20}\u{20}option 4: \"y"` + "\n" +
		`    answer: "No\", \"answer\":\"Yes, I agree" (option 2)` + "\n" +
		"  Compare these with the event page: this tool does not connect to the site.\n"
	if unwrapped(v2Passed(t, line, "")) != unwrapped(want) {
		t.Fatalf("the helpers disagree with the spec's text:\n%q\n%q", unwrapped(v2Passed(t, line, "")), unwrapped(want))
	}
	got = run(t, nil, pipe(r, line))
	expectV2(t, "commas and quotes", got, want, 0)
	assertOneLineEach(t, "commas and quotes", got.stdout, 3)
}

// assertOneLineEach checks the question block of stdout: one line per
// field, the options numbered 1 to options, and only one line that starts
// with "    answer:" (and one with "Answer:").
func assertOneLineEach(t *testing.T, name, stdout string, options int) {
	t.Helper()
	count := map[string]int{}
	for _, l := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
		for _, p := range []string{"    title:", "    description:", "    type:", "    answer:", "    option ", "Answer:", "  Question, as signed:", "  Compare these"} {
			if strings.HasPrefix(l, p) {
				count[p]++
			}
		}
	}
	for p, n := range map[string]int{"    title:": 1, "    description:": 1, "    type:": 1, "    answer:": 1, "    option ": options, "Answer:": 1, "  Question, as signed:": 1, "  Compare these": 1} {
		if count[p] != n {
			t.Errorf("%s: %d lines start with %q, want %d\n%s", name, count[p], p, n, stdout)
		}
	}
}

// I-94: characters that cannot be seen are shown as \u{X}; the hash is of
// the line as given.
func TestRunV2HiddenCharactersAreShown(t *testing.T) {
	q := replytext.Question{
		Title:       "Pay\u202eto\u200bme",
		Description: "line\u2028two\u007fend\ufeff",
		Type:        replytext.TypeSingle,
		Options:     []string{"Yes\u00ad", "No"},
	}
	line := answerLine(t, q, "Yes\u00ad")
	r := v2Reply(t, line, "")
	want := v0 + ssOK("BIP-137") + pV2 + an2OK(sha(line)) +
		"  Question, as signed:\n" +
		`    title: "Pay\u{202E}to\u{200B}me"` + "\n" +
		`    description: "line\u{2028}two\u{7F}end\u{FEFF}"` + "\n" +
		`    type: "single"` + "\n" +
		`    option 1: "Yes\u{AD}"` + "\n" +
		`    option 2: "No"` + "\n" +
		`    answer: "Yes\u{AD}" (option 1)` + "\n" +
		"  Compare these with the event page: this tool does not connect to the site.\n"
	got := run(t, nil, pipe(r, line))
	expect(t, "pipe", got, want, 0)
	expect(t, "file", run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature)), want, 0)
	if i := strings.IndexFunc(got.stdout, hiddenRune); i >= 0 {
		r, _ := utf8.DecodeRuneInString(got.stdout[i:])
		t.Errorf("stdout holds U+%04X as it is", r)
	}

	// More of the list, the categories, and a title that spells out an
	// escape: its backslash is written \\, so it cannot pass for one.
	q = replytext.Question{
		Title:       `literal \u{202E} text`,
		Description: "C1 \u0085, private \ue000, unassigned \u0378, joiner \U0001F468\u200d\U0001F469, tag \U000E0041, control \x01\x1f",
		Type:        replytext.TypeOpen,
	}
	line = answerLine(t, q, "\u2066isolate\u2069 \u061c\u180e\ufff9")
	r = v2Reply(t, line, "")
	want = v0 + ssOK("BIP-137") + pV2 + an2OK(sha(line)) +
		"  Question, as signed:\n" +
		`    title: "literal \\u{202E} text"` + "\n" +
		`    description: "C1 \u{85}, private \u{E000}, unassigned \u{378}, joiner ` + "\U0001F468" + `\u{200D}` + "\U0001F469" + `, tag \u{E0041}, control \u0001\u001f"` + "\n" +
		`    type: "open"` + "\n" +
		`    answer: "\u{2066}isolate\u{2069} \u{61C}\u{180E}\u{FFF9}"` + "\n" +
		"  Compare these with the event page: this tool does not connect to the site.\n"
	if unwrapped(v2Passed(t, line, "")) != unwrapped(want) {
		t.Fatalf("the helpers disagree with the spec's text:\n%q\n%q", unwrapped(v2Passed(t, line, "")), unwrapped(want))
	}
	expectV2(t, "categories", run(t, nil, pipe(r, line)), want, 0)
}

// I-95 (spec 4 item 5, spec 2.2 and 2.3): long lines, files, line endings,
// the byte order mark and U+007F.
func TestRunV2Input(t *testing.T) {
	f := loadV2Vectors(t)

	t.Run("a preimage of more than 4,096 characters", func(t *testing.T) {
		v := f.Valid[0]
		for _, c := range f.Valid {
			if utf8.RuneCountInString(c.Preimage) > utf8.RuneCountInString(v.Preimage) {
				v = c
			}
		}
		if n := utf8.RuneCountInString(v.Preimage); n <= 4096 || len(v.Preimage) >= 65536 {
			t.Fatalf("longest vector: %d characters, %d bytes", n, len(v.Preimage))
		}
		r := v2Reply(t, v.Preimage, "")
		want := v2Passed(t, v.Preimage, "")
		expectV2(t, "pipe", run(t, nil, pipe(r, v.Preimage)), want, 0)
		expectV2(t, "file", run(t, preimageFile(t, v.Preimage), lines(r.address, r.plaintext, r.signature)), want, 0)

		// Longer still: 60,000 bytes and 20,000 characters.
		q := replytext.Question{Title: strings.Repeat("長", 20000-200), Type: replytext.TypeOpen}
		line := answerLine(t, q, "ok")
		if n := utf8.RuneCountInString(line); n > 20000 || len(line) < 59000 || len(line) > 65536 {
			t.Fatalf("line of %d characters, %d bytes", n, len(line))
		}
		r = v2Reply(t, line, "")
		expectV2(t, "60,000 bytes, pipe", run(t, nil, pipe(r, line)), v2Passed(t, line, ""), 0)
		expectV2(t, "60,000 bytes, file", run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature)), v2Passed(t, line, ""), 0)
	})

	t.Run("the 65,536-byte limit", func(t *testing.T) {
		// A line in the form of exactly 65,536 bytes.
		q := replytext.Question{Type: replytext.TypeOpen}
		base := answerLine(t, q, "ok")
		q.Title = strings.Repeat("t", 65536-len(base))
		line := answerLine(t, q, "ok")
		if len(line) != 65536 {
			t.Fatalf("line of %d bytes", len(line))
		}
		r := v2Reply(t, line, "")
		stdin := lines(r.address, r.plaintext, r.signature)
		passed := v2Passed(t, line, "")
		expectV2(t, "file of 65,536 bytes", run(t, preimageFile(t, line), stdin), passed, 0)
		// The limit is of the preimage: the byte order mark and the one
		// line break that ends the file are not counted (spec 6.3).
		expectV2(t, "65,536 bytes and LF", run(t, preimageFile(t, line+"\n"), stdin), passed, 0)
		expectV2(t, "65,536 bytes and CR LF", run(t, preimageFile(t, line+"\r\n"), stdin), passed, 0)
		expectV2(t, "BOM, 65,536 bytes and LF", run(t, preimageFile(t, "\ufeff"+line+"\n"), stdin), passed, 0)
		expect(t, "65,537 bytes", run(t, preimageFile(t, line+"x"), stdin), v2+preFileLarge, 2)
		expect(t, "65,537 bytes and LF", run(t, preimageFile(t, line+"x\n"), stdin), v2+preFileLarge, 2)
		expect(t, "65,536 bytes and two LF", run(t, preimageFile(t, line+"\n\n"), stdin), v2+preFileLarge, 2)
		expect(t, "large file, no input", run(t, preimageFile(t, strings.Repeat("{", 70000)), ""), v2+preFileLarge, 2)
		expectV2(t, "pipe, 65,536 bytes", run(t, nil, pipe(r, line)), passed, 0)

		// In pipe mode §2.4's rule for any line over 65,536 bytes applies,
		// with the question named as in the interactive message of spec 2.3;
		// the rest of the line is not fixed here.
		got := run(t, nil, pipe(r, line+"x"))
		ls := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
		if got.code != 2 || len(ls) != 3 || ls[0] != "Could not verify." || ls[2] != ls[0] || !strings.HasPrefix(ls[1], "SHA-256 preimage: ") || got.stderr != "" {
			t.Errorf("pipe, 65,537 bytes: code %d, stdout %q, stderr %q", got.code, got.stdout, got.stderr)
		}
	})

	t.Run("U+007F, U+2028 and U+200B through a pipe and a file", func(t *testing.T) {
		for _, holding := range [][]string{{"\u007f", "\u2028"}, {"\u200b", "\ufeff"}, {"\u200b", "\u202e"}} {
			v := validVector(t, f, holding...)
			r := v2Reply(t, v.Preimage, "")
			want := v2Passed(t, v.Preimage, "")
			expectV2(t, v.Name+", pipe", run(t, nil, pipe(r, v.Preimage)), want, 0)
			expectV2(t, v.Name+", pipe, CRLF", run(t, nil, strings.ReplaceAll(pipe(r, v.Preimage), "\n", "\r\n")), want, 0)
			expectV2(t, v.Name+", file", run(t, preimageFile(t, v.Preimage+"\n"), lines(r.address, r.plaintext, r.signature)), want, 0)
		}
	})

	t.Run("--preimage-file line endings and byte order mark", func(t *testing.T) {
		line := answerLine(t, sampleQuestion, "Yes")
		r := v2Reply(t, line, "")
		stdin := lines(r.address, r.plaintext, r.signature)
		ok := v2Passed(t, line, "")
		for _, c := range []struct{ name, content string }{
			{"LF at the end", line + "\n"},
			{"CR LF at the end", line + "\r\n"},
			{"no line break", line},
			{"UTF-8 BOM", "\ufeff" + line + "\n"},
			{"UTF-8 BOM, no line break", "\ufeff" + line},
		} {
			expect(t, c.name, run(t, preimageFile(t, c.content), stdin), ok, 0)
		}
		// Only one line break is dropped; nothing is trimmed.
		form := an2Form("not written the way Koinvote writes it")
		for _, c := range []struct{ name, content, given string }{
			{"two LF", line + "\n\n", line + "\n"},
			{"two CR LF", line + "\r\n\r\n", line + "\r\n"},
			{"CR alone", line + "\r", line + "\r"},
			{"a space before", " " + line, " " + line},
			{"a space after", line + " \n", line + " "},
		} {
			expect(t, c.name, run(t, preimageFile(t, c.content), stdin), v1+ssOK("BIP-137")+pV2+form+an2NO(sha(c.given), sha(line)), 1)
		}
		expect(t, "empty", run(t, preimageFile(t, ""), stdin), v2+preFileEmpty, 2)
		expect(t, "-preimage-file", run(t, []string{"-preimage-file", writeFile(t, "p", []byte(line))}, stdin), ok, 0)

		missing := filepath.Join(t.TempDir(), "missing-preimage.txt")
		// A file that cannot be read is reported as the other two files
		// are (§2.5).
		assertCannotRead(t, "missing preimage file", run(t, []string{"--preimage-file", missing}, ""), "Preimage file: cannot read the file: ", missing)
	})
}

// I-96 (spec 4 item 6, spec 2.2): --preimage-file and --answer-file
// against the plaintext's format, together, and with --signature-file.
func TestRunV2FileFlags(t *testing.T) {
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	r1 := signedReply(t, v1Plaintext("single", sha("Yes"), ""))

	// Spec 2.2 gives these two lines and CouldNotCheck, not whether the
	// signature is still checked and printed above them; either is taken.
	// There is no Answer line, and the verdict is "Could not verify." for a
	// valid signature.
	couldNotWith := func(name string, got result, line string) {
		t.Helper()
		if got.code != 2 || got.stderr != "" || !strings.HasPrefix(got.stdout, v2) || strings.Count(got.stdout, line) != 1 || strings.Contains(got.stdout, "\nAnswer:") {
			t.Errorf("%s: code %d, stderr %q, stdout %q; want %q and %q", name, got.code, got.stderr, got.stdout, v2, line)
		}
	}
	couldNotWith("v1 with --preimage-file", run(t, preimageFile(t, "Yes"), lines(r1.address, r1.plaintext, r1.signature)), preFileForV1)
	couldNotWith("v1 with --preimage-file, a line", run(t, preimageFile(t, line), lines(r1.address, r1.plaintext, r1.signature)), preFileForV1)
	answer := []string{"--answer-file", writeFile(t, "answer.txt", []byte("Yes\n"))}
	couldNotWith("v2 with --answer-file", run(t, answer, lines(r2.address, r2.plaintext, r2.signature)), ansFileForV2)
	couldNotWith("v2 with --answer-file holding the line", run(t, []string{"--answer-file", writeFile(t, "a.txt", []byte(line))}, lines(r2.address, r2.plaintext, r2.signature)), ansFileForV2)

	// Together: a usage error (spec 2.2), whatever the files hold.
	for _, args := range [][]string{
		append(preimageFile(t, line), answer...),
		append(append([]string(nil), answer...), preimageFile(t, line)...),
		{"--preimage-file", filepath.Join(t.TempDir(), "none"), "--answer-file", filepath.Join(t.TempDir(), "none")},
	} {
		got := run(t, args, lines(r2.address, r2.plaintext, r2.signature))
		if head, rest := cutUsage(got.stderr); head != usageBothFiles || usageProblem(rest) != "" || got.stdout != "" || got.code != 2 {
			t.Errorf("%q: code %d, stdout %q, usage text: %s, stderr\n got: %q\nwant: %q and the usage text", args, got.code, got.stdout, usageProblem(rest), got.stderr, usageBothFiles)
		}
	}
	// The flag package's own error for a missing argument.
	got := run(t, []string{"--preimage-file"}, "")
	head, rest := cutUsage(got.stderr)
	if !sameUsageText(head, flagError(t, []string{"--preimage-file"})) || usageProblem(rest) != "" || got.code != 2 {
		t.Errorf("--preimage-file without a file: code %d, usage text: %s, stderr %q", got.code, usageProblem(rest), got.stderr)
	}

	// With --signature-file: stdin carries the address and the plaintext.
	sig := []string{"--signature-file", writeFile(t, "sig.txt", []byte(r2.signature+"\n"))}
	expect(t, "with --signature-file", run(t, append(sig, preimageFile(t, line)...), lines(r2.address, r2.plaintext)), v2Passed(t, line, ""), 0)
	expect(t, "--signature-file, preimage on stdin", run(t, sig, lines(r2.address, r2.plaintext, line)), v2Passed(t, line, ""), 0)

	// The file wins over stdin, which is not read for the preimage, and
	// the line left unread is not mentioned (spec 6.5).
	expect(t, "stdin not read for the preimage", run(t, preimageFile(t, line), pipe(r2, "Yes")), v2Passed(t, line, ""), 0)
}

// I-97 (spec 4 item 7, spec 2.2): receipt mode asks the question the
// receipt's plaintext calls for.
func TestRunV2Receipt(t *testing.T) {
	pub := testReceiptPubKeyBase64()
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	receipt := []string{"--receipt", signedReceiptFile(t, "1.0", r2.address, r2.plaintext, r2.signature), "--receipt-pubkey", pub}
	q, answer, _ := replytext.CheckCanonicalLine(line)
	ok := v0 + rOKOverride + ssOK("BIP-137") + pV2 + an2OK(sha(line)) + questionBlock(t, q, answer)

	expect(t, "preimage on stdin", run(t, receipt, line+"\n"), ok, 0)
	expect(t, "nothing on stdin", run(t, receipt, ""), v0+rOKOverride+ssOK("BIP-137")+pV2+anSkip, 0)
	other := answerLine(t, sampleQuestion, "No")
	expect(t, "the other option", run(t, receipt, other+"\n"), v1+rOKOverride+ssOK("BIP-137")+pV2+an2NO(sha(other), sha(line)), 1)
	expect(t, "with --preimage-file", run(t, append(receipt, preimageFile(t, line+"\n")...), ""), ok, 0)

	// A receipt the server did not sign: the preimage is still checked, and
	// the question is not shown (spec 6.1 item 1).
	expect(t, "another key", run(t, []string{"--receipt", receipt[1], "--receipt-pubkey", otherReceiptPubKeyBase64()}, line+"\n"),
		v1+rBadSig+ssOK("BIP-137")+pV2+an2OK(sha(line))+notShownReceipt, 1)
	// A receipt the server signed over a reply whose signature does not
	// verify; and both: the signature's sentence.
	badSig := signedReply(t, v2Plaintext(t, sha(line), "bind")).signature
	signedBad := signedReceiptFile(t, "1.0", r2.address, r2.plaintext, badSig)
	sigLines := singleLines(t, r2.address, r2.plaintext, badSig)
	expect(t, "signature not valid", run(t, []string{"--receipt", signedBad, "--receipt-pubkey", pub}, line+"\n"),
		v1+rOKOverride+sigLines+pV2+an2OK(sha(line))+notShownSignature, 1)
	expect(t, "receipt and signature not valid", run(t, []string{"--receipt", signedBad, "--receipt-pubkey", otherReceiptPubKeyBase64()}, line+"\n"),
		v1+rBadSig+sigLines+pV2+an2OK(sha(line))+notShownSignature, 1)

	// With an account part.
	ra := v2Reply(t, line, "login")
	withAccount := []string{"--receipt", signedReceiptFile(t, "1.0", ra.address, ra.plaintext, ra.signature), "--receipt-pubkey", pub}
	expect(t, "account:login", run(t, withAccount, line+"\n"), v0+rOKOverride+ssOK("BIP-137")+pV2+pLogin+an2OK(sha(line))+questionBlock(t, q, answer), 0)

	// The wrong file for the receipt's format.
	got := run(t, append(receipt, "--answer-file", writeFile(t, "a.txt", []byte("Yes"))), "")
	if got.code != 2 || !strings.HasPrefix(got.stdout, v2+rOKOverride) || strings.Count(got.stdout, ansFileForV2) != 1 {
		t.Errorf("v2 receipt with --answer-file: code %d, stdout %q", got.code, got.stdout)
	}
	r1 := signedReply(t, v1Plaintext("single", sha("Yes"), "bind"))
	v1Receipt := []string{"--receipt", signedReceiptFile(t, "1.0", r1.address, r1.plaintext, r1.signature), "--receipt-pubkey", pub}
	got = run(t, append(v1Receipt, preimageFile(t, line)...), "")
	if got.code != 2 || !strings.HasPrefix(got.stdout, v2+rOKOverride) || strings.Count(got.stdout, preFileForV1) != 1 {
		t.Errorf("v1 receipt with --preimage-file: code %d, stdout %q", got.code, got.stdout)
	}
	// A v1 receipt with an account part reads its answer as before.
	expect(t, "v1 receipt, account:bind", run(t, v1Receipt, "Yes\n"), v0+rOKOverride+ssOK("BIP-137")+pV1+pBind+anOK(sha("Yes")), 0)
}

// Spec 2.4 and §2.8.2: no Plaintext line for a plaintext that is not a
// Koinvote reply, and none when the input stops before the checks.
func TestRunPlaintextLineOnlyForReplies(t *testing.T) {
	addr, msg, sig := helloWorld(t)
	got := run(t, nil, lines(addr, msg, sig, ""))
	if strings.Contains(got.stdout, "Plaintext:") {
		t.Errorf("a Plaintext line for %q: %q", msg, got.stdout)
	}
	line := answerLine(t, sampleQuestion, "Yes")
	r := v2Reply(t, line, "")
	expect(t, "address problem", run(t, nil, lines(strings.ToUpper(r.address), r.plaintext, r.signature, line)), v2+aCanon, 2)
	expect(t, "signature cut off", run(t, nil, lines(r.address, r.plaintext, strings.Repeat("A", 4096), line)), v2+sCut(4096), 2)
}

// answerV2Examples are the example inputs answer v2 spec 4 adds.
var answerV2Examples = []string{"single-v2.txt", "single-v2-open.txt", "multisig-v2-2of3.txt", "single-v1-account.txt"}

// Answer v2 spec 4: the new example inputs are what spec 4 describes, four
// lines each, and pass.
func TestRunExamplesAnswerV2(t *testing.T) {
	r23 := golden(t, "r-wsh-v0-single")
	key := signedReply(t, "x").address // the address of the public test key
	for _, name := range answerV2Examples {
		b, err := readExample(name)
		if err != nil {
			t.Errorf("%v", err)
			continue
		}
		ls := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		if len(ls) != 4 || !strings.HasSuffix(string(b), "\n") {
			t.Errorf("%s: %d lines, want 4, each ending in a line break (one answer per question, no comments)", name, len(ls))
			continue
		}
		address, plaintext, line := ls[0], ls[1], ls[3]
		var want string
		switch name {
		case "single-v2.txt", "single-v2-open.txt":
			kind := replytext.TypeSingle
			if name == "single-v2-open.txt" {
				kind = replytext.TypeOpen
			}
			q, answer, err := replytext.CheckCanonicalLine(line)
			if err != nil || q.Type != kind || address != key || !strings.HasPrefix(plaintext, "koinvote.com | type:reply | ") || strings.Contains(plaintext, "account:") {
				t.Errorf("%s: %s question (%v), address %s, plaintext %q", name, q.Type, err, address, plaintext)
			}
			if kind == replytext.TypeOpen && !strings.Contains(answer, "\n") {
				t.Errorf("%s: the open answer %q has no line break", name, answer)
			}
			want = v2Passed(t, line, "")
		case "multisig-v2-2of3.txt":
			q, answer, err := replytext.CheckCanonicalLine(line)
			if err != nil || q.Type != replytext.TypeSingle || address != r23.Address || !strings.HasPrefix(plaintext, "koinvote.com | type:reply | ") || !strings.HasPrefix(ls[2], "ful") {
				t.Errorf("%s: %s question (%v), address %s, plaintext %q", name, q.Type, err, address, plaintext)
			}
			want = v0 + msOK(2, 3, 2) + pV2 + an2OK(sha(line)) + questionBlock(t, q, answer)
		case "single-v1-account.txt":
			if address != key || !strings.HasPrefix(plaintext, "koinvote.com | type:single | SHA256(") || !strings.HasSuffix(plaintext, " | account:login") {
				t.Errorf("%s: address %s, plaintext %q", name, address, plaintext)
			}
			want = v0 + ssOK("BIP-137") + pV1 + pLogin + anOK(sha(line))
		}
		expectV2(t, name, run(t, nil, string(b)), want, 0)
		if !strings.HasPrefix(want, "Verification passed.\n") {
			t.Fatalf("%s: the expected output does not pass", name)
		}
	}
}

func readExample(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(examplesDir, name))
}
