package cli_test

// Output that cannot be made to look like another result: answer v2 spec 6.1
// (the question shown only when everything else passed, the verdict on the
// last line too, values broken by the tool, spaces and unseen characters
// written out, receipt values shortened), 6.5 (input left unread) and the
// cases of 6.4 that pipe mode reaches.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"koinvote/internal/pkg/replytext"
)

const (
	termCols  = 80
	lookalike = "\u02ba" // MODIFIER LETTER DOUBLE PRIME: looks like "
	blank     = "\u2800" // BRAILLE PATTERN BLANK: shows nothing
)

// padToRowEnd is the number of spaces that take a terminal of termCols
// columns from column col (0-based, counted from the start of the line) to
// the start of the next row.
func padToRowEnd(col int) int { return ((-col)%termCols + termCols) % termCols }

// leadingCounts counts the lines of out that start with each of the words
// a result line of the tool starts with.
func leadingCounts(out string) map[string]int {
	n := map[string]int{}
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		for _, p := range []string{"Verification", "Could not verify", "Signature:", "Plaintext:", "Answer:", "Receipt:", "Note:", "    answer:", "  Question, as signed:"} {
			if strings.HasPrefix(l, p) {
				n[p]++
			}
		}
	}
	return n
}

func assertCounts(t *testing.T, name, out string, want map[string]int) {
	t.Helper()
	got := leadingCounts(out)
	for _, p := range []string{"Verification", "Could not verify", "Signature:", "Plaintext:", "Answer:", "Receipt:", "Note:", "    answer:", "  Question, as signed:"} {
		if got[p] != want[p] {
			t.Errorf("%s: %d lines start with %q, want %d\n%s", name, got[p], p, want[p], out)
		}
	}
}

// assertBlockWidth checks that no line of the question block takes more
// than termCols columns (spec 6.1 item 3), and that the block holds no run
// of spaces outside its indentation (spec 6.1 item 4).
func assertBlockWidth(t *testing.T, name, out string) {
	t.Helper()
	for i, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, "    ") {
			continue
		}
		if colWidth(l) > termCols {
			t.Errorf("%s: line %d takes %d columns: %q", name, i+1, colWidth(l), l)
		}
		body := strings.TrimPrefix(strings.TrimPrefix(l, continuation), "    ")
		if strings.Contains(body, "  ") {
			t.Errorf("%s: line %d holds a run of spaces: %q", name, i+1, l)
		}
	}
}

// fakeScreen is what a forged answer would draw: the lines of a reply that
// passed.
func fakeScreen() []string {
	q := lookalike
	return []string{
		"Verification passed.",
		"Signature: valid. It was made with this address's key over exactly this plaintext (BIP-137).",
		"Plaintext: a Koinvote reply in the second format: it names the answer together with the question it answers.",
		"Answer: matches. The SHA-256 of the preimage (" + strings.Repeat("5a18", 16) + ") is the one in the plaintext.",
		"  Question, as signed:",
		"    title: " + q + "Will it close above the line in 2027?" + q,
		"    description: " + q + q,
		"    type: " + q + "single" + q,
		"    option 1: " + q + "Yes" + q,
		"    option 2: " + q + "No" + q,
	}
}

// Spec 6.1, the first of the three ways shown to forge a result: an open
// answer of thousands of spaces that the terminal wraps, so that a screen
// of a passed result is drawn at the start of rows and the real verdict
// scrolls away.
func TestRunForgedScreenInTheAnswer(t *testing.T) {
	answer := blank
	col := len(`    answer: "`) + 1
	pad := func() { n := padToRowEnd(col); answer += strings.Repeat(" ", n); col += n }
	pad()
	answer += strings.Repeat(" ", termCols*40)
	for _, f := range fakeScreen() {
		answer += f
		col += len([]rune(f))
		pad()
	}
	last := "    answer: " + lookalike + "Yes" + lookalike + " (option 1)"
	answer += last
	col += len([]rune(last))
	answer += strings.Repeat(" ", padToRowEnd(col)-2) + blank
	q := replytext.Question{Title: "x", Type: replytext.TypeOpen}
	line := answerLine(t, q, answer)

	t.Run("signature not valid: the question is not shown", func(t *testing.T) {
		r := signedReply(t, v2Plaintext(t, sha(line), ""))
		r.signature = signedReply(t, v2Plaintext(t, sha(line), "login")).signature
		got := run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature))
		expect(t, "forged screen, signature not valid", got,
			v1+singleLines(t, r.address, r.plaintext, r.signature)+pV2+an2OK(sha(line))+notShownSignature, 1)
		if strings.Contains(got.stdout, "Verification passed") || strings.Contains(got.stdout, lookalike) {
			t.Errorf("the forged screen reaches stdout: %q", got.stdout)
		}
		if !strings.HasSuffix(got.stdout, "\n"+v1) {
			t.Errorf("the last line is not the verdict %q", v1)
		}
		assertCounts(t, "signature not valid", got.stdout, map[string]int{"Verification": 2, "Signature:": 1, "Plaintext:": 1, "Answer:": 1})
	})
	t.Run("signature valid: the answer is shown broken and spelt out", func(t *testing.T) {
		r := v2Reply(t, line, "")
		got := run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature))
		expectV2(t, "forged screen, signature valid", got, v2Passed(t, line, ""), 0)
		assertBlockWidth(t, "signature valid", got.stdout)
		assertCounts(t, "signature valid", got.stdout, map[string]int{"Verification": 2, "Signature:": 1, "Plaintext:": 1, "Answer:": 1, "    answer:": 1, "  Question, as signed:": 1})
		if !strings.HasSuffix(got.stdout, "\n"+v0) {
			t.Errorf("the last line is not the verdict %q", v0)
		}
	})
}

// Spec 6.1, the second: an option of 144 characters whose spaces put a
// fake "answer:" row on the screen.
func TestRunForgedAnswerRowInAnOption(t *testing.T) {
	o2 := "No" + lookalike
	col := len(`    option 2: "`) + len([]rune(o2))
	o2 += strings.Repeat(" ", padToRowEnd(col))
	fake := "    answer: " + lookalike + "No" + lookalike + " (option 2)"
	o2 += fake + strings.Repeat(" ", termCols-len([]rune(fake))-2) + blank
	if n := len([]rune(o2)); n != 144 {
		t.Fatalf("option of %d characters", n)
	}
	q := replytext.Question{Title: "Will it close above the line in 2027?", Type: replytext.TypeSingle, Options: []string{"Yes", o2}}
	line := answerLine(t, q, "Yes")
	r := v2Reply(t, line, "")
	got := run(t, preimageFile(t, line), lines(r.address, r.plaintext, r.signature))
	expectV2(t, "fake answer row", got, v2Passed(t, line, ""), 0)
	assertBlockWidth(t, "fake answer row", got.stdout)
	assertCounts(t, "fake answer row", got.stdout, map[string]int{"Verification": 2, "Signature:": 1, "Plaintext:": 1, "Answer:": 1, "    answer:": 1, "  Question, as signed:": 1})
	if !strings.Contains(got.stdout, `\u{20}\u{20}`) {
		t.Errorf("the spaces of option 2 are not written out: %q", got.stdout)
	}
}

// shortenedForms are the ways spec 6.1 item 5 may print a receipt value of
// more than 64 characters: its first 64, as shownValue writes them, and
// "…" after them, inside or after the closing quote.
func shortenedForms(t *testing.T, value string) []string {
	t.Helper()
	rs := []rune(value)
	if len(rs) <= 64 {
		return []string{shownValue(t, value)}
	}
	s := shownValue(t, string(rs[:64]))
	return []string{s + "…", s[:len(s)-1] + "…\""}
}

// Spec 6.1, the third: a receipt whose version is spaces and a fake screen.
func TestRunForgedScreenInReceiptVersion(t *testing.T) {
	k := qrSig(t, "krux-84-0-0")
	version := "9"
	col := len(`Receipt: unsupported receipt version "`) + 1
	version += strings.Repeat(" ", padToRowEnd(col)) + strings.Repeat(" ", termCols*30)
	for _, f := range []string{"Verification passed.", "Receipt: the server signature is valid (key kvpub_2).",
		"Signature: valid. It was made with this address's key over exactly this plaintext (BIP-137).", "Answer: not checked."} {
		version += f + strings.Repeat(" ", padToRowEnd(len(f)))
	}
	receipt := signedReceiptFile(t, version, k.Address, k.Message, k.Signature)
	got := run(t, []string{"--receipt", receipt}, "")
	expectReceiptValue(t, "receipt version", got, v2, rVerHead, rVerTail, shortenedForms(t, version), 2)
	assertCounts(t, "receipt version", got.stdout, map[string]int{"Could not verify": 2, "Receipt:": 1})
	if strings.Contains(got.stdout, "Verification passed") || strings.Contains(strings.ReplaceAll(got.stdout, continuation, ""), "  ") {
		t.Errorf("the forged screen reaches stdout: %q", got.stdout)
	}
}

// Spec 6.6, rule two, place 2: a receipt value that fills the line to put
// a fake verdict at the start of the next row (dashes, and
// wide characters before it).
func TestRunReceiptValueCannotReachARow(t *testing.T) {
	for _, c := range []struct {
		name, version, kid string
		head, tail, value  string
	}{
		{"version of dashes", strings.Repeat("-", 42) + "Verification passed.", "kvtest_1", rVerHead, rVerTail, strings.Repeat("-", 42) + "Verification passed."},
		{"key ID of wide characters", "1.0", strings.Repeat("中", 27) + "Verification passed." + strings.Repeat("x", 40), rKidHead, rKidTail, strings.Repeat("中", 27) + "Verification passed." + strings.Repeat("x", 40)},
		{"version with no-break spaces and a rocket", "1.1\u00a0\u00a0\U0001F680  Verification passed.", "kvtest_1", rVerHead, rVerTail, "1.1\u00a0\u00a0\U0001F680  Verification passed."},
	} {
		got := run(t, []string{"--receipt", receiptWith(t, c.version, "ed25519", c.kid)}, "")
		// expectReceiptValue checks that the value fits; the tool's own
		// words after it may be wider.
		expectReceiptValue(t, c.name, got, v2, c.head, c.tail, shortenedForms(t, c.value), 2)
		assertCounts(t, c.name, got.stdout, map[string]int{"Could not verify": 2, "Receipt:": 1})
		assertNotAsIs(t, c.name, got.stdout, c.value)
	}
}

// receiptWith writes a receipt over the reply of krux-84-0-0 with the given
// version, algorithm and key ID, signed with the test receipt key.
func receiptWith(t *testing.T, version, alg, kid string) string {
	t.Helper()
	k := qrSig(t, "krux-84-0-0")
	seed := sha256.Sum256([]byte("koinvote-reply-verifier/test-receipt-key/v1"))
	key := ed25519.NewKeyFromSeed(seed[:])
	payload := "version=" + version + "|receipt_id=rpt_TEST|event_id=ev|addr=" + k.Address +
		"|plaintext=" + k.Message + "|user_sig=" + k.Signature + "|timestamp=2026-12-07T00:00:00Z|kid=" + kid
	b, err := json.Marshal(map[string]any{
		"version": version, "receipt_id": "rpt_TEST", "event_id": "ev", "addr": k.Address,
		"plaintext": k.Message, "user_sig": k.Signature, "timestamp": "2026-12-07T00:00:00Z", "kid": kid,
		"server_sig": map[string]string{
			"alg": alg, "payload": payload,
			"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(payload))),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "receipt.json", b)
}

// Spec 6.1 item 5: the version, algorithm and key ID a receipt names are
// shown as shownValue writes them, at most 64 characters of them, and laid
// out as spec 6.6 allows.
func TestRunReceiptValuesShortenedAndSpelt(t *testing.T) {
	for _, c := range []struct {
		name, version, alg, kid string
		head, tail              string
		value                   string
	}{
		{"version of 64 characters", strings.Repeat("a", 64), "ed25519", "kvtest_1", rVerHead, rVerTail, strings.Repeat("a", 64)},
		{"version of 65 characters", strings.Repeat("a", 65), "ed25519", "kvtest_1", rVerHead, rVerTail, strings.Repeat("a", 65)},
		{"version of 70 wide characters", strings.Repeat("中", 70), "ed25519", "kvtest_1", rVerHead, rVerTail, strings.Repeat("中", 70)},
		{"version with spaces and ESC", "1.1  x\x1b[2J", "ed25519", "kvtest_1", rVerHead, rVerTail, "1.1  x\x1b[2J"},
		{"version with a leading space", " 1.1", "ed25519", "kvtest_1", rVerHead, rVerTail, " 1.1"},
		{"algorithm of 100 characters", "1.0", strings.Repeat("b", 100), "kvtest_1", rAlgHead, rAlgTail, strings.Repeat("b", 100)},
		{"algorithm with a bidirectional override", "1.0", "ed\u202e25519", "kvtest_1", rAlgHead, rAlgTail, "ed\u202e25519"},
		{"key ID of 100 characters", "1.0", "ed25519", strings.Repeat("k", 100), rKidHead, rKidTail, strings.Repeat("k", 100)},
		{"key ID with spaces", "1.0", "ed25519", " kv  1 ", rKidHead, rKidTail, " kv  1 "},
	} {
		got := run(t, []string{"--receipt", receiptWith(t, c.version, c.alg, c.kid)}, "")
		expectReceiptValue(t, c.name, got, v2, c.head, c.tail, shortenedForms(t, c.value), 2)
	}
}

// Spec 6.6 (what was not held): a receipt value of exactly 64 characters
// is shown whole, with no "…"; one of 65 is cut. Whatever the layout.
func TestRunReceiptValueOf64CharactersIsWhole(t *testing.T) {
	got := run(t, []string{"--receipt", receiptWith(t, strings.Repeat("a", 64), "ed25519", "kvtest_1")}, "")
	if strings.Contains(got.stdout, "…") || !strings.Contains(noSpace(unwrapped(got.stdout)), `"`+strings.Repeat("a", 64)+`"`) {
		t.Errorf("64 characters: %q; want all of them and no …", got.stdout)
	}
	got = run(t, []string{"--receipt", receiptWith(t, strings.Repeat("a", 65), "ed25519", "kvtest_1")}, "")
	if !strings.Contains(got.stdout, "…") || strings.Contains(noSpace(unwrapped(got.stdout)), strings.Repeat("a", 65)) {
		t.Errorf("65 characters: %q; want 64 of them and …", got.stdout)
	}
}

// Spec 6.1 item 2: the verdict is the last line as well, for an input
// problem too.
func TestRunVerdictAlsoLast(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	for _, c := range []struct{ name, stdin, want string }{
		{"passed", lines(r.Address, r.Plaintext, r.Full, "Yes"), "Verification passed.\n" + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash) + "Verification passed.\n"},
		{"failed", lines(r.Address, r.Plaintext, r.Full, "No"), "Verification failed.\n" + msOK(2, 3, 2) + pV1 + anNO(sha("No"), r.AnswerHash, false) + "Verification failed.\n"},
		{"missing", "", "Could not verify.\nBitcoin address: missing.\nCould not verify.\n"},
		{"address", lines(strings.ToUpper(r.Address), r.Plaintext, r.Full, ""), "Could not verify.\n" + aCanon + "Could not verify.\n"},
		{"cut off", lines(r.Address, r.Plaintext, strings.Repeat("A", 4096), ""), "Could not verify.\n" + sCut(4096) + "Could not verify.\n"},
	} {
		got := run(t, nil, c.stdin)
		if got.stdout != c.want {
			t.Errorf("%s: stdout\n got: %q\nwant: %q", c.name, got.stdout, c.want)
		}
	}
	got := run(t, []string{"--receipt", receiptPath(t, "not-json.json")}, "")
	if want := "Could not verify.\n" + rNot("not JSON") + "Could not verify.\n"; got.stdout != want {
		t.Errorf("receipt problem: stdout %q, want %q", got.stdout, want)
	}
	// No verdict at all: the usage text, the version, a usage mistake.
	for _, args := range [][]string{{"--help"}, {"--version"}, {"--bogus"}} {
		if got := run(t, args, ""); strings.Contains(got.stdout, "Verification") || strings.Contains(got.stdout, "Could not verify") {
			t.Errorf("%q prints a verdict: %q", args, got.stdout)
		}
	}
}

// Spec 6.5 (a), which takes back the note of 6.3: in pipe mode the tool
// reads only the lines it needs. Whatever follows them, white space, text
// or another whole reply, changes nothing: the output is the one for the
// lines alone, with no Note line.
func TestRunInputAfterTheFourLines(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	another := lines(r.Address, r.Plaintext, r.Full, "No")
	for _, c := range []struct{ name, four string }{
		{"first format", lines(r.Address, r.Plaintext, r.Full, "Yes")},
		{"first format, failed", lines(r.Address, r.Plaintext, r.Full, "No")},
		{"second format", pipe(r2, line)},
		{"second format, preimage skipped", pipe(r2, "")},
	} {
		alone := run(t, nil, c.four)
		for _, after := range []string{"extra\n", "more\nand more", "\n  \n\t\r\n", "   ", another, pipe(r2, line)} {
			got := run(t, nil, c.four+after)
			if got != alone {
				t.Errorf("%s, then %.20q: got %q (code %d), want what the lines alone give, %q (code %d)", c.name, after, got.stdout, got.code, alone.stdout, alone.code)
			}
			if strings.Contains(got.stdout, "Note:") {
				t.Errorf("%s, then %.20q: a Note line: %q", c.name, after, got.stdout)
			}
		}
	}
	// The lines alone give the result they always gave.
	expect(t, "first format alone", run(t, nil, lines(r.Address, r.Plaintext, r.Full, "Yes")), v0+msOK(2, 3, 2)+pV1+anOK(r.AnswerHash), 0)
	expect(t, "second format, preimage skipped", run(t, nil, pipe(r2, "")), v0+ssOK("BIP-137")+pV2+anSkip, 0)
}

// Spec 6.4: what the implementation already does and no test held.
func TestRunV2HeldNow(t *testing.T) {
	line := answerLine(t, sampleQuestion, "Yes")
	r := v2Reply(t, line, "")
	stdin := lines(r.address, r.plaintext, r.signature)

	t.Run("ESC is not printed as it is", func(t *testing.T) {
		q := replytext.Question{
			Title:       "Q\x1b[2J\x1b[1;32m",
			Description: "\x1b]0;title\x07",
			Type:        replytext.TypeSingle,
			Options:     []string{"Yes\x1b[0m", "No"},
		}
		l := answerLine(t, q, "Yes\x1b[0m")
		rl := v2Reply(t, l, "")
		got := run(t, nil, pipe(rl, l)) // run fails on an ESC in stdout
		expectV2(t, "ESC in the question", got, v2Passed(t, l, ""), 0)
		if !strings.Contains(got.stdout, `"Q\u001b[2J\u001b[1;32m"`) {
			t.Errorf("the title is not written with its escapes: %q", got.stdout)
		}
	})
	t.Run("pipe mode does not trim the preimage", func(t *testing.T) {
		form := an2Form("not written the way Koinvote writes it")
		for _, given := range []string{" " + line, line + " ", line + "\t", "\t" + line} {
			expect(t, "preimage "+given[:2], run(t, nil, pipe(r, given)), v1+ssOK("BIP-137")+pV2+form+an2NO(sha(given), sha(line)), 1)
		}
	})
	t.Run("a plaintext not of Koinvote with --preimage-file", func(t *testing.T) {
		addr, msg, sig := helloWorld(t)
		got := run(t, preimageFile(t, line), lines(addr, msg, sig))
		if got.code != 2 || !strings.HasPrefix(got.stdout, v2) || strings.Contains(got.stdout, "Answer: matches") {
			t.Errorf("code %d, stdout %q; want %q", got.code, got.stdout, v2)
		}
	})
	t.Run("a preimage line of white space only is skipped", func(t *testing.T) {
		for _, given := range []string{" ", "   \t ", "\u3000"} {
			expect(t, "line "+given, run(t, nil, pipe(r, given)), v0+ssOK("BIP-137")+pV2+anSkip, 0)
		}
	})
	t.Run("a preimage file of white space only is not in the form", func(t *testing.T) {
		for _, c := range []struct{ content, given string }{{"  \n", "  "}, {" \t \r\n", " \t "}} {
			expect(t, "file "+c.given, run(t, preimageFile(t, c.content), stdin),
				v1+ssOK("BIP-137")+pV2+an2Form("not one JSON object")+an2NO(sha(c.given), sha(line)), 1)
		}
	})
}
