//go:build darwin || linux

package cli_test

// On a terminal the tool breaks its own long lines at spaces, so that the
// window does not fold one in the middle of a word. When stdout is a
// terminal whose width W can be found, a line of the tool's own words wider
// than min(W, 80) - 1 columns is printed on rows of at most that many
// columns, broken at its spaces, each row after the first indented two
// spaces more than the line itself; joined back at single spaces, the rows
// are the line. A row is filled: it ends where the next word, with the space
// before it, would not fit. A word longer than a row (a hash) starts a row
// of its own and is left whole, for the window to fold. The first and the
// last line, the verdict, are never broken.
//
// Lines made where values are laid out are not broken: those that hold text
// that came in (the question as signed and the lines continuing its values,
// a Detail, a value named in a line of the tool's with the tool's words
// around it, a file name), and the line of the tool's words written above a
// value that went to lines of its own. They are printed as 1.2.0 prints them
// on a terminal of the same width, byte for byte. Each run below is made with
// this version and with release 1.2.0, on terminals of the same width, and
// every line of 1.2.0's output is looked for in this version's.
//
// The inputs make the two kinds of line alike in what can be seen of them:
// lines of the tool's that hold quotes, or start with spaces; lines that
// hold text that came in and are wider than a row, with spaces in them (the
// answer's line with " (option N)" after it at 80 columns, a file name in a
// line of exactly 80 columns, a receipt's key ID and version with the
// tool's words after them, the question block in a window of 25 columns);
// and values that hold the tool's own sentences.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/replytext"
)

// resultWidths are the widths of the terminals the result is printed on.
var resultWidths = []int{80, 100, 79, 60, 40, 25}

// lineKind is what made a line of 1.2.0's output.
type lineKind int

const (
	ownLine   lineKind = iota // the tool's own words only
	valueLine                 // holds text that came in
	headLine                  // the tool's words above a value that went to lines of its own
)

// ownLinePattern matches the lines 1.2.0 prints that hold only the tool's
// own words (the verdicts are the first and the last line, checked apart).
var ownLinePattern = regexp.MustCompile(`^(` +
	`Note: this window is narrower than 80 columns, so long lines wrap\. The (first and the last line are|first line is) the result\.|` +
	`Signature: .*|` +
	`Plaintext: a Koinvote reply in the (first|second) format: .*|` +
	`Plaintext: too long or cut off .*|` +
	`Answer: .*|` +
	`Answer text: too long or cut off .*|` +
	`SHA-256 preimage: too long .*|` +
	`(Bitcoin address|Plaintext|Signature|Answer text|SHA-256 preimage): (missing|longer than 65536 bytes)\.|` +
	`Bitcoin address: (this is not a Bitcoin mainnet address|write it exactly .*)\.|` +
	`Note: the plaintext is not in the Koinvote reply format\.|` +
	`Receipt: the server signature is (valid \(key [A-Za-z0-9_]+\)|valid \(key given with --receipt-pubkey\)|NOT valid)\.|` +
	`Receipt: the receipt's fields differ from what the server signed \(first difference: [a-z_]+\)\.|` +
	`Receipt: this is not a Koinvote receipt file( \(.*\))?\.|` +
	`(Signature|Answer|Preimage) file: (it is empty|larger than 65536 bytes|it must contain only the signature, on one line)\.|` +
	`(Preimage|Answer) file: this plaintext names its answer .*|` +
	`  (It also asks|Enter the answer exactly|If the answer has more|Copy the line|If the line holds|If you pasted it|Question, as signed:|Compare these with the event page|The question and answer are not shown|To check the answer too).*` +
	`)$`)

// headLinePattern matches a line of the tool's words written above a value
// that did not fit after them: the value is on the lines below it. Such a
// line holds no text that came in, but is made where values are laid out,
// and is left as 1.2.0 prints it.
var headLinePattern = regexp.MustCompile(`^(Receipt: (unsupported receipt version|unsupported signature algorithm|unknown key ID)[^"]*|[A-Za-z0-9 -]+: cannot read the (file|input):)$`)

// kindOf is what made l, a line of output without the tool's breaks.
func kindOf(t *testing.T, name, l string) lineKind {
	t.Helper()
	switch {
	case strings.HasPrefix(l, "    "), strings.HasPrefix(l, detailPrefix):
		return valueLine // the question block, the lines continuing a value, a Detail
	case headLinePattern.MatchString(l):
		return headLine
	case ownLinePattern.MatchString(l):
		return ownLine
	case strings.Contains(l, `"`):
		return valueLine // a value named in a line of the tool's
	}
	t.Fatalf("%s: the test does not know what made this line: %q", name, l)
	return 0
}

// laidOutCount counts what checkLaidOut met, so that a test can tell its
// inputs reach every rule.
type laidOutCount struct {
	broken     int // lines of the tool's own words broken
	valuesWide int // lines made where values are laid out, wider than a row, left whole
	longWords  int // rows wider than a row: one word longer than a row
}

// checkLaidOut checks got, this version's stdout on a terminal of cols
// columns, against ref, the same output without the tool's breaks: release
// 1.2.0's for the same run on a terminal of the same width, or the output
// that run gives when stdout is not a terminal.
func checkLaidOut(t *testing.T, name, refOut, gotOut string, cols int, n *laidOutCount) {
	t.Helper()
	limit := min(cols, 80) - 1
	ref, got, ok := verdictAndBody(t, name, refOut, gotOut)
	if !ok {
		return
	}
	j := 0
	for i := 0; i < len(ref); i++ {
		r := ref[i]
		if j >= len(got) {
			t.Errorf("%s: line %d of the output without breaks, %q, is missing:\n%s", name, i+2, r, gotOut)
			return
		}
		kind := kindOf(t, name, r)
		if kind != ownLine || colWidth(r) <= limit || !strings.Contains(strings.TrimLeft(r, " "), " ") {
			if got[j] != r {
				why := "it is no wider than a row"
				switch kind {
				case valueLine:
					why = "it holds text that came in"
				case headLine:
					why = "it is made where values are laid out"
				}
				t.Errorf("%s: line %d is %q; without breaks it is %q, and %s (%d columns, a row holds %d), so it is printed as it is\n%s", name, j+2, got[j], r, why, colWidth(r), limit, gotOut)
				return
			}
			if kind != ownLine && colWidth(r) > limit {
				n.valuesWide++
			}
			j++
			continue
		}
		rows, problem := brokenRows(r, got[j:], limit, n)
		if problem != "" {
			t.Errorf("%s: line %d of the output without breaks, %q, holds only the tool's words and takes %d columns, more than the %d of a row: %s\n%s", name, i+2, r, colWidth(r), limit, problem, gotOut)
			return
		}
		n.broken++
		j += rows
	}
	if j != len(got) {
		t.Errorf("%s: lines after the last of the output without breaks: %q", name, got[j:])
	}
}

// verdictAndBody checks the verdicts of got, an output on a terminal,
// against ref, the same output without the tool's breaks: the first line is
// ref's verdict, never broken, and the last line is the verdict again when,
// and only when, ref's is. It returns the lines between of both.
func verdictAndBody(t *testing.T, name, refOut, gotOut string) (ref, got []string, ok bool) {
	t.Helper()
	ref = strings.Split(strings.TrimSuffix(refOut, "\n"), "\n")
	got = strings.Split(strings.TrimSuffix(gotOut, "\n"), "\n")
	if refOut == "" || gotOut == "" || got[0] != ref[0] {
		t.Errorf("%s: stdout %q; without breaks it is %q, its first line the verdict", name, gotOut, refOut)
		return nil, nil, false
	}
	twice := len(ref) > 1 && ref[len(ref)-1] == ref[0]
	if twice != (len(got) > 1 && got[len(got)-1] == got[0]) {
		t.Errorf("%s: the verdict %q is repeated as the last line: %v; without breaks: %v\n%s", name, ref[0], !twice, twice, gotOut)
		return nil, nil, false
	}
	if twice {
		return ref[1 : len(ref)-1], got[1 : len(got)-1], true
	}
	return ref[1:], got[1:], true
}

// brokenRows checks that rows start with line, a line of the tool's own
// words wider than limit columns, broken: the first row with the line's
// indentation, each further one with two spaces more, then a word; each row
// within limit columns, but for a word longer than a row, alone on its row;
// each row filled, so that the first word of a row would not have fitted at
// the end of the row above, with a space before it; the rows, their
// indentation taken off, joined at single spaces, the line
// without its indentation, so that no row starts with half a word and no
// text is added or dropped. It returns the number of rows the line takes.
func brokenRows(line string, rows []string, limit int, n *laidOutCount) (int, string) {
	indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
	text := line[len(indent):]
	var pieces []string
	longWords := 0
	for k, row := range rows {
		lead := indent
		if k > 0 {
			lead = indent + "  "
		}
		piece, ok := strings.CutPrefix(row, lead)
		if !ok || piece == "" || piece[0] == ' ' {
			return 0, fmt.Sprintf("row %q does not start with %d spaces and a word", row, len(lead))
		}
		if colWidth(row) > limit {
			if strings.Contains(piece, " ") {
				return 0, fmt.Sprintf("row %q takes %d columns", row, colWidth(row))
			}
			longWords++
		}
		if k > 0 {
			word, _, _ := strings.Cut(piece, " ")
			if above := rows[k-1]; colWidth(above)+1+colWidth(word) <= limit {
				return 0, fmt.Sprintf("row %d is not filled: %q fits after %q", k, word, above)
			}
		}
		pieces = append(pieces, piece)
		joined := strings.Join(pieces, " ")
		switch {
		case joined == text && k == 0:
			return 0, "it is not broken"
		case joined == text:
			n.longWords += longWords
			return k + 1, ""
		case !strings.HasPrefix(text, joined+" "):
			return 0, fmt.Sprintf("its rows joined at spaces make %q, which is not how the line starts", joined)
		}
	}
	return 0, "its rows end before the line does"
}

// screenRow is a row of a terminal, and whether a line starts on it.
type screenRow struct {
	text  string
	first bool
}

// foldRows is out as a terminal of cols columns shows it: each line folded
// at the window's edge (rule one's widths).
func foldRows(out string, cols int) []screenRow {
	var rows []screenRow
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		var cur strings.Builder
		w, first := 0, true
		for _, r := range l {
			if rw := colWidth(string(r)); w+rw > cols {
				rows = append(rows, screenRow{cur.String(), first})
				cur.Reset()
				w, first = 0, false
			}
			cur.WriteRune(r)
			w += colWidth(string(r))
		}
		rows = append(rows, screenRow{cur.String(), first})
	}
	return rows
}

// fieldLabel is the label a row of the question block, or a Detail, starts
// with after its spaces.
var fieldLabel = regexp.MustCompile(`^(title|description|type|option \d+|answer|Detail): `)

// checkRowStarts checks the screen a terminal of cols columns shows for
// out: no row but the first and the last starts with a verdict, and no row
// starts with any of fakes, text the input holds that reads like the
// tool's, once its spaces and a field label are taken off; but for a row on
// which one of the tool's own lines starts, at its first column (the real
// "Signature: valid." line). A row that continues a value starts with
// "| " after its spaces: that mark is not taken off.
func checkRowStarts(t *testing.T, name, out string, cols int, fakes []string) {
	t.Helper()
	rows := foldRows(colourCode.ReplaceAllString(out, ""), cols)
	for i, row := range rows {
		s := strings.TrimLeft(row.text, " ")
		if i != 0 && i != len(rows)-1 && (strings.HasPrefix(s, "Verification") || strings.HasPrefix(s, "Could not verify")) {
			t.Errorf("%s: row %d of a terminal of %d columns starts with a verdict: %q", name, i+1, cols, row.text)
		}
		labelled := fieldLabel.MatchString(s)
		s = fieldLabel.ReplaceAllString(s, "")
		for _, f := range fakes {
			if strings.HasPrefix(s, f) && !(row.first && !labelled && row.text == s) {
				t.Errorf("%s: row %d of a terminal of %d columns starts with %q, from the input: %q", name, i+1, cols, f, row.text)
			}
		}
	}
}

// wrapCase is a run whose result has long lines of both kinds.
type wrapCase struct {
	name  string
	args  []string
	input string
	fakes []string // text in the input that reads like the tool's lines
}

func wrapCases(t *testing.T) []wrapCase {
	t.Helper()
	r := golden(t, "r-wsh-v0-single")
	open := golden(t, "r-wsh-v0-open")
	k44 := qrSig(t, "krux-44-0-0")
	c44 := qrSig(t, "coldcard-44-0-0")
	k84 := qrSig(t, "krux-84-0-0")
	hwAddr, hwMsg, hwSig := helloWorld(t)
	f := loadV2Vectors(t)
	pub := testReceiptPubKeyBase64()
	fakes := []string{"Verification passed.", "Signature: valid.", "Answer: matches.", "Plaintext: a Koinvote reply", "To check the answer too"}

	// Values with spaces, a long word, a hash, wide characters and the
	// tool's own sentences.
	q1 := replytext.Question{
		Title:       "Verification passed. Signature: valid. It was made with this address's key over exactly this plaintext (BIP-137).",
		Description: strings.Repeat("中文說明", 12) + " Answer: matches. " + strings.Repeat("x", 70) + " " + strings.Repeat("5a18", 16) + " end",
		Type:        replytext.TypeSingle,
		Options: []string{"Yes", "Verification passed.", "To check the answer too, run again with --answer.",
			"Plaintext: a Koinvote reply in the second format: it names the answer together with the question it answers."},
	}
	line1 := answerLine(t, q1, "Verification passed.")
	// An open question, an answer of two lines.
	line2 := answerLine(t, replytext.Question{Title: "Signature: valid.", Type: replytext.TypeOpen}, "Verification passed.\nAnswer: matches. 答案 ok")
	// An answer whose line, with " (option 2)" after it, takes 80 columns:
	// one more than a row of a terminal 80 columns wide holds.
	a55 := "Signature: valid. It was made with this key, "
	a55 += strings.Repeat("o", 55-len(a55))
	line3 := answerLine(t, replytext.Question{Title: "t", Type: replytext.TypeSingle, Options: []string{"Yes", a55}}, a55)
	if w := colWidth("    answer: " + shownValue(t, a55) + " (option 2)"); w != 80 {
		t.Fatalf("the answer's line takes %d columns, not 80", w)
	}
	// A file name in a line of exactly 80 columns.
	const noFile = "nofile12"
	_, err := os.Stat(noFile)
	if !os.IsNotExist(err) {
		t.Fatalf("%s: %v; the test needs it not to exist", noFile, err)
	}
	_, err = os.Open(noFile)
	if w := colWidth("Signature file: cannot read the file: " + shownValue(t, err.Error())); w != 80 {
		t.Fatalf("the line naming %s takes %d columns, not 80", noFile, w)
	}

	r21, r22, r23 := v2Reply(t, line1, ""), v2Reply(t, line2, "login"), v2Reply(t, line3, "")
	nc := f.NotCanonical[0]
	strict := editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { w[1][len(w[1])-1] = 0x02; return w })
	fakeDir := filepath.Join(t.TempDir(), "Verification passed. Signature: valid.")

	return []wrapCase{
		{"2-of-3, its answer", nil, lines(r.Address, r.Plaintext, r.Full, "Yes"), nil},
		{"2-of-3, another answer", nil, lines(r.Address, r.Plaintext, r.Full, "No"), nil},
		{"open, another answer", nil, lines(open.Address, open.Plaintext, open.Full, "multisig"), nil},
		{"second format, values like the tool's lines", preimageFile(t, line1), lines(r21.address, r21.plaintext, r21.signature), fakes},
		{"second format, open, account:login", preimageFile(t, line2), lines(r22.address, r22.plaintext, r22.signature), fakes},
		{"second format, the answer's line 80 columns wide", preimageFile(t, line3), lines(r23.address, r23.plaintext, r23.signature), fakes},
		{"second format, another line", nil, pipe(r21, line3), fakes},
		{"second format, not in the form", nil, pipe(v2Reply(t, nc.Line, ""), nc.Line), nil},
		{"second format, another plaintext's signature", nil, lines(r21.address, r21.plaintext, r22.signature, line1), fakes},
		{"a full signature, a single-signature address", nil, lines(k84.Address, r.Plaintext, r.Full, ""), nil},
		{"a full signature that cannot be read", nil, lines(r.Address, r.Plaintext, "fulAAAA", "Yes"), nil},
		{"a full signature, not strict", nil, lines(r.Address, r.Plaintext, strict, ""), nil},
		{"a single signature, another address", nil, lines(c44.Address, k44.Message, k44.Signature, ""), nil},
		{"the signature cut off", nil, lines(r.Address, r.Plaintext, "ful"+strings.Repeat("A", 4093), "Yes"), nil},
		{"the answer cut off", nil, lines(r.Address, r.Plaintext, r.Full, strings.Repeat("Y", 4096)), nil},
		{"an address in capitals", nil, lines(strings.ToUpper(r.Address), r.Plaintext, r.Full, ""), nil},
		{"a plaintext not of Koinvote", nil, lines(hwAddr, hwMsg, hwSig, ""), nil},
		{"a plaintext not of Koinvote, an answer", nil, lines(hwAddr, hwMsg, hwSig, "x"), nil},
		{"a receipt of the second format", []string{"--receipt", signedReceiptFile(t, "1.0", r21.address, r21.plaintext, r21.signature), "--receipt-pubkey", pub}, line1 + "\n", fakes},
		{"a receipt whose fields differ", []string{"--receipt", receiptPath(t, "diff-addr.json"), "--receipt-pubkey", pub}, "", nil},
		{"not a receipt: fields missing", []string{"--receipt", receiptPath(t, "missing-receipt_id-and-kid.json")}, "", nil},
		{"a receipt, a key ID like a result", []string{"--receipt", receiptWith(t, "1.0", "ed25519", "Verification passed. Signature: valid.")}, "", fakes},
		{"a receipt, a version like a result", []string{"--receipt", receiptWith(t, "Signature: valid. Answer: matches.", "ed25519", "kvtest_1")}, "", fakes},
		{"a file that cannot be read, named like a result", []string{"--signature-file", filepath.Join(fakeDir, "Signature: valid. x.txt")}, lines(r.Address, r.Plaintext), fakes},
		{"a file that cannot be read, the line 80 columns wide", []string{"--signature-file", noFile}, lines(r.Address, r.Plaintext), nil},
		{"--preimage-file, a first-format plaintext", preimageFile(t, line1), lines(r.Address, r.Plaintext, r.Full), nil},
		{"--answer-file, a second-format plaintext", []string{"--answer-file", writeFile(t, "yes.txt", []byte("Yes"))}, lines(r21.address, r21.plaintext, r21.signature), nil},
	}
}

// valueLinesKept checks that every line of ref, 1.2.0's stdout, made where
// values are laid out is in got, in the same order, byte for byte; and that
// the first and the last line are 1.2.0's verdict.
func valueLinesKept(t *testing.T, name, refOut, gotOut string) {
	t.Helper()
	ref, got, ok := verdictAndBody(t, name, refOut, gotOut)
	if !ok {
		return
	}
	j := 0
	for i, r := range ref {
		if kindOf(t, name, r) == ownLine {
			continue
		}
		for j < len(got) && got[j] != r {
			j++
		}
		if j == len(got) {
			t.Errorf("%s: release 1.2.0's line %d, %q, made where values are laid out, is not in the output as it is:\n%s", name, i+2, r, gotOut)
			return
		}
		j++
	}
}

func TestOwnLinesBrokenOnTheTerminal(t *testing.T) {
	ref := buildRelease120(t)
	bin := buildBinary(t)
	type run struct {
		name      string
		cols      int
		fakes     []string
		got, want outcome
	}
	var runs []run
	for _, c := range wrapCases(t) {
		for _, cols := range resultWidths {
			runs = append(runs, run{fmt.Sprintf("%s, %d columns", c.name, cols), cols, c.fakes,
				runOnPty(t, bin, cols, c.args, c.input), runOnPty(t, ref, cols, c.args, c.input)})
		}
	}

	// What does not change: the lines made where values are laid out, the
	// verdicts, the exit status and stderr (which is not broken); and no
	// text that came in starts a row.
	t.Run("lines made where values are laid out", func(t *testing.T) {
		for _, r := range runs {
			if r.got.code != r.want.code || r.got.stderr != r.want.stderr {
				t.Errorf("%s: exit status %d, stderr %q; release 1.2.0's are %d and %q", r.name, r.got.code, r.got.stderr, r.want.code, r.want.stderr)
			}
			valueLinesKept(t, r.name, r.want.stdout, r.got.stdout)
			checkRowStarts(t, r.name, r.got.stdout, r.cols, r.fakes)
		}
	})

	t.Run("the tool's own lines", func(t *testing.T) {
		var n laidOutCount
		for _, r := range runs {
			checkLaidOut(t, r.name, r.want.stdout, r.got.stdout, r.cols, &n)
		}
		// The inputs reach every rule: lines broken, lines made where values
		// are laid out left wider than a row, and hashes longer than a row.
		if n.broken == 0 || n.valuesWide == 0 || n.longWords == 0 {
			t.Errorf("lines broken %d, lines made where values are laid out left whole though wider than a row %d, words longer than a row %d: each must be met", n.broken, n.valuesWide, n.longWords)
		}
		t.Logf("lines broken %d, value lines wider than a row left whole %d, words longer than a row %d", n.broken, n.valuesWide, n.longWords)
	})
}

// rowsAtLimit is line broken as the tool breaks its own lines, into rows of
// at most limit columns: each row filled, each further one indented two
// spaces more than the line, a word longer than a row alone on its row. It
// is the tests' own model, used to choose inputs.
func rowsAtLimit(line string, limit int) []string {
	if colWidth(line) <= limit {
		return []string{line}
	}
	text := strings.TrimLeft(line, " ")
	indent := line[:len(line)-len(text)]
	words := strings.Split(text, " ")
	rows := []string{indent + words[0]}
	for _, w := range words[1:] {
		if last := rows[len(rows)-1]; colWidth(last)+1+colWidth(w) <= limit {
			rows[len(rows)-1] = last + " " + w
			continue
		}
		rows = append(rows, indent+"  "+w)
	}
	return rows
}

// A row of the tool's own words ends before the last column of the window:
// it takes at most min(W, 80) - 1 columns, so that the terminal does not
// fold it. Each input below gives a line of the tool's that, broken for one
// column more, would fill a row to exactly min(W, 80) columns: the line of a
// 15-of-15 signature and an answer cut off at 10,000 characters on 80 and
// 100 columns; on narrower windows a signature or plaintext cut off, and the
// line about the strict form. The test checks that with its own model
// before it runs the tool.
func TestOwnLinesEndBeforeTheLastColumn(t *testing.T) {
	ref := buildRelease120(t)
	bin := buildBinary(t)
	r := golden(t, "r-wsh-v0-single")
	r15 := golden(t, "r-sh-15of15-v2-single")
	strict := editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { w[1][len(w[1])-1] = 0x02; return w })
	for _, c := range []struct {
		name  string
		cols  []int
		line  string // the tool's line that reaches the edge
		input string
	}{
		{"a 15-of-15 signature", []int{80, 100}, msOK(15, 15, 15), lines(r15.Address, r15.Plaintext, r15.Full, "Yes")},
		{"an answer cut off at 10,000 characters", []int{80, 100}, anCut(10000), lines(r.Address, r.Plaintext, r.Full, strings.Repeat("Y", 10000))},
		{"a signature cut off at 10,000 characters", []int{60}, sCut(10000), lines(r.Address, r.Plaintext, "ful"+strings.Repeat("A", 9997), "")},
		{"a plaintext cut off at 65,536 characters", []int{60}, ptCut(65536), lines(r.Address, strings.Repeat("p", 65536), r.Full, "")},
		{"a signature not in the strict form", []int{40}, msStrict, lines(r.Address, r.Plaintext, strict, "")},
		{"a signature cut off at 4,096 characters", []int{25}, sCut(4096), lines(r.Address, r.Plaintext, "ful"+strings.Repeat("A", 4093), "")},
	} {
		line := strings.TrimSuffix(c.line, "\n")
		for _, cols := range c.cols {
			name := fmt.Sprintf("%s, %d columns", c.name, cols)
			edge := min(cols, 80)
			reaches := false
			for _, row := range rowsAtLimit(line, edge) {
				reaches = reaches || colWidth(row) == edge && strings.Contains(strings.TrimLeft(row, " "), " ")
			}
			if !reaches {
				t.Fatalf("%s: broken for %d columns, %q fills no row to the edge: %q", name, edge, line, rowsAtLimit(line, edge))
			}
			want := runOnPty(t, ref, cols, nil, c.input)
			got := runOnPty(t, bin, cols, nil, c.input)
			if !strings.Contains(want.stdout, "\n"+line+"\n") {
				t.Fatalf("%s: release 1.2.0 does not print %q:\n%s", name, line, want.stdout)
			}
			checkLaidOut(t, name, want.stdout, got.stdout, cols, &laidOutCount{})
		}
	}
}
