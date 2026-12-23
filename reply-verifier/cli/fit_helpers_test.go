package cli_test

// Helpers for answer v2 spec 6.6: every text that came in (a file, stdin, a
// paste, the command line) reaches the terminal one way only, as shownValue
// writes it and wrapShown breaks it, so no line that holds it is wider than
// 80 columns counted by rule one (printable ASCII 1, anything else 2), and
// a terminal of 80 columns or more never folds it to the start of a row.

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// noSpace is s without white space, for comparing texts that may be broken
// over lines in more than one way.
func noSpace(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// detailPrefix starts the Detail line under a signature that is not valid.
const detailPrefix = "  Detail: "

// normDetail rewrites each Detail line of out, and the continuation lines
// under it, as one line holding the error text itself: its quotes and
// escapes taken off, as shownValue would put them on. Spec 6.6 rule two
// sends a Detail that holds text that came in through shownValue and
// wrapShown; whether one that holds none goes the same way is left to the
// tool. Outputs are compared after this; the lines themselves are checked
// for width by the tests that make the Detail hold such text.
func normDetail(out string) string {
	ls := strings.Split(out, "\n")
	var res []string
	for i := 0; i < len(ls); i++ {
		if !strings.HasPrefix(ls[i], detailPrefix) {
			res = append(res, ls[i])
			continue
		}
		text := ls[i][len(detailPrefix):]
		for i+1 < len(ls) && strings.HasPrefix(ls[i+1], continuation) {
			i++
			text += ls[i][len(continuation):]
		}
		if len(text) >= 2 && strings.HasPrefix(text, `"`) && strings.HasSuffix(text, `"`) {
			text = unshown(text)
		}
		res = append(res, detailPrefix+text)
	}
	return strings.Join(res, "\n")
}

// unshown takes the quotes and the escapes shownValue writes off a value.
// It is for comparing outputs only.
func unshown(shown string) string {
	inner := shown[1 : len(shown)-1]
	var b strings.Builder
	for i := 0; i < len(inner); {
		switch {
		case strings.HasPrefix(inner[i:], `\u{`) && strings.IndexByte(inner[i:], '}') > 0:
			j := strings.IndexByte(inner[i:], '}')
			if n, err := strconv.ParseUint(inner[i+3:i+j], 16, 32); err == nil {
				b.WriteRune(rune(n))
			}
			i += j + 1
		case strings.HasPrefix(inner[i:], `\u`) && len(inner)-i >= 6:
			if n, err := strconv.ParseUint(inner[i+2:i+6], 16, 32); err == nil {
				b.WriteRune(rune(n))
			}
			i += 6
		case inner[i] == '\\' && i+1 < len(inner):
			switch inner[i+1] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			default:
				b.WriteByte(inner[i+1])
			}
			i += 2
		default:
			_, size := utf8.DecodeRuneInString(inner[i:])
			b.WriteString(inner[i : i+size])
			i += size
		}
	}
	return b.String()
}

// toolLine matches the lines the tool prints that hold no text that came
// in: their width is the tool's own wording, and some are wider than 80.
var toolLine = regexp.MustCompile(`^(` +
	`Verification passed\.|Verification failed\.|Could not verify\.|` +
	`Signature: .*|Plaintext: a Koinvote reply in the (first|second) format: .*|Answer: .*|` +
	`Receipt: the server signature is (valid \(key [A-Za-z0-9_]+\)|valid \(key given with --receipt-pubkey\)|NOT valid)\.|` +
	`Receipt: the receipt's fields differ .*|Receipt: this is not a Koinvote receipt file .*|` +
	// The head of a line naming a receipt value, with no value on it:
	// expectReceiptValue checks where the value is.
	`Receipt: (unsupported receipt version|unsupported signature algorithm|unknown key ID)[^"]*|` +
	// The same for a file or the input that cannot be read.
	`[A-Za-z0-9 -]+: cannot read the (file|input):|` +
	`  (Enter the answer|If the answer has|Copy the line|If the line holds|If you pasted it|It also asks|The question and answer are not shown|Compare these with the event page).*|` +
	`Note: the plaintext is not in the Koinvote reply format\.|` +
	`(Bitcoin address|Plaintext|Signature|Answer text|SHA-256 preimage): (missing|longer than|too long|this is not|write it exactly).*` +
	`)$`)

// assertLinesFit checks that every line of out that is not one of the
// tool's own (toolLine) takes at most 80 columns by rule one.
func assertLinesFit(t *testing.T, name, out string) {
	t.Helper()
	for i, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if !toolLine.MatchString(l) && colWidth(l) > 80 {
			t.Errorf("%s: line %d takes %d columns: %q", name, i+1, colWidth(l), l)
		}
	}
}

// assertNotAsIs checks that none of raw, text that came in, is in out as it
// is.
func assertNotAsIs(t *testing.T, name, out string, raw ...string) {
	t.Helper()
	for _, r := range raw {
		if strings.Contains(out, r) {
			t.Errorf("%s: the text that came in, %q, is in the output as it is", name, r)
		}
	}
}

// receiptValueOK reports whether out is the verdict, a receipt line naming
// a value (head, one of the forms of the value, tail) and the verdict, laid
// out as spec 6.6 allows: on one line when the value ends within 80 columns;
// otherwise the value on continuation lines of its own, each within 80
// columns, the line above it holding none of it. The tail may follow the
// value, or the head on its line.
func receiptValueOK(out, verdictLine, head, tail string, forms []string) bool {
	ls := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(ls) < 3 || ls[0] != strings.TrimSuffix(verdictLine, "\n") || ls[len(ls)-1] != ls[0] {
		return false
	}
	body := ls[1 : len(ls)-1]
	for _, x := range forms {
		if len(body) == 1 {
			if body[0] == head+x+tail && colWidth(head+x) <= 80 {
				return true
			}
			continue
		}
		if !strings.HasPrefix(body[0], strings.TrimRight(head, " ")) || strings.Contains(body[0], `"`) {
			continue
		}
		fit := true
		for _, l := range body[1:] {
			if strings.HasPrefix(l, continuation) && colWidth(l) > 80 && !strings.HasSuffix(noSpace(l), noSpace(tail)) {
				fit = false
			}
		}
		joined := noSpace(strings.ReplaceAll(strings.Join(body, "\n"), "\n"+continuation, ""))
		if fit && (joined == noSpace(head+x+tail) || joined == noSpace(strings.TrimRight(head, " ")+tail+x)) {
			return true
		}
	}
	return false
}

func expectReceiptValue(t *testing.T, name string, got result, verdictLine, head, tail string, forms []string, code int) {
	t.Helper()
	if !receiptValueOK(got.stdout, verdictLine, head, tail, forms) {
		t.Errorf("%s: stdout\n got: %q\nwant %q, a value of %q, %q, as spec 6.6 lays it out", name, got.stdout, head, forms, tail)
	}
	if got.code != code {
		t.Errorf("%s: exit code %d, want %d", name, got.code, code)
	}
}

// The receipt lines that name a value of the receipt (spec 2.8.3), around
// the value.
const (
	rVerHead = "Receipt: unsupported receipt version "
	rVerTail = "; update this tool (git pull) and build it again."
	rAlgHead = "Receipt: unsupported signature algorithm "
	rAlgTail = "."
	rKidHead = "Receipt: unknown key ID "
	rKidTail = ". Copy that key from the Koinvote verification page and run again with --receipt-pubkey <key>."
)

// --- a screen, for what the terminal shows ------------------------------------

// screen is the text a terminal shows after it was sent data: rows of
// cells, each a character drawn in its columns by rule one (printable
// ASCII 1, anything else 2), with no folding at any width, so that a row
// wider than 80 columns shows as such. It follows CR, LF, BS, and the CSI
// sequences that move along a row or clear it (K, G, C, D, and A and B for
// rows); other escape sequences are dropped.
type screen struct {
	rows [][]rune // 0 marks the second column of a wide character
	r, c int
	cols int // with cols > 0, a character that does not fit goes to the next row
}

func renderScreen(data string) []string { return renderScreenAt(data, 0) }

// renderScreenAt is renderScreen on a terminal of cols columns that folds:
// a character that would go past the last column goes to the start of the
// next row, as a terminal draws it (the cursor may rest on the last column
// without folding).
func renderScreenAt(data string, cols int) []string {
	s := &screen{rows: [][]rune{nil}, cols: cols}
	for i := 0; i < len(data); {
		b := data[i]
		switch {
		case b == '\r':
			s.c = 0
			i++
		case b == '\n':
			s.r++
			for len(s.rows) <= s.r {
				s.rows = append(s.rows, nil)
			}
			i++
		case b == '\b':
			if s.c > 0 {
				s.c--
			}
			i++
		case b == 0x1b:
			i += s.escape(data[i:])
		case b < 0x20 || b == 0x7f:
			i++
		default:
			r, size := utf8.DecodeRuneInString(data[i:])
			s.put(r)
			i += size
		}
	}
	out := make([]string, len(s.rows))
	for k, row := range s.rows {
		var b strings.Builder
		for _, r := range row {
			if r != 0 {
				b.WriteRune(r)
			}
		}
		out[k] = strings.TrimRight(b.String(), " ")
	}
	return out
}

func (s *screen) row() []rune { return s.rows[s.r] }

func (s *screen) set(c int, r rune) {
	row := s.rows[s.r]
	for len(row) <= c {
		row = append(row, ' ')
	}
	// Writing over half of a wide character blanks the other half.
	if row[c] == 0 && c > 0 {
		row[c-1] = ' '
	}
	if c+1 < len(row) && row[c+1] == 0 && row[c] != 0 {
		row[c+1] = ' '
	}
	row[c] = r
	s.rows[s.r] = row
}

func (s *screen) put(r rune) {
	w := 2
	if r >= 0x20 && r <= 0x7e {
		w = 1
	}
	if s.cols > 0 && s.c+w > s.cols {
		s.r++
		s.c = 0
		for len(s.rows) <= s.r {
			s.rows = append(s.rows, nil)
		}
	}
	if w == 1 {
		s.set(s.c, r)
		s.c++
		return
	}
	s.set(s.c, r)
	s.set(s.c+1, 0)
	s.c += 2
}

// escape handles the sequence at the start of d and returns its length.
func (s *screen) escape(d string) int {
	if len(d) < 2 || d[1] != '[' {
		if len(d) >= 2 {
			return 2
		}
		return 1
	}
	j := 2
	for j < len(d) && (d[j] >= '0' && d[j] <= '9' || d[j] == ';' || d[j] == '?') {
		j++
	}
	if j >= len(d) {
		return len(d)
	}
	n, err := strconv.Atoi(strings.TrimPrefix(d[2:j], "?"))
	if err != nil {
		n = 0
	}
	row := s.row()
	switch d[j] {
	case 'K':
		switch n {
		case 0:
			if s.c < len(row) {
				s.rows[s.r] = row[:s.c]
			}
		case 1:
			for k := 0; k <= s.c && k < len(row); k++ {
				row[k] = ' '
			}
		case 2:
			s.rows[s.r] = nil
		}
	case 'G':
		s.c = max(n, 1) - 1
	case 'C':
		s.c += max(n, 1)
	case 'D':
		s.c = max(0, s.c-max(n, 1))
	case 'A':
		s.r = max(0, s.r-max(n, 1))
	case 'B':
		s.r += max(n, 1)
		for len(s.rows) <= s.r {
			s.rows = append(s.rows, nil)
		}
	}
	return j + 1
}

// assertScreenFits checks a screen: no row wider than 80 columns, and no
// row that starts with a word the tool's result lines start with (checked
// while the tool still waits for input, before it printed any result).
func assertScreenFits(t *testing.T, name string, rows []string, noResultYet bool) {
	t.Helper()
	for i, l := range rows {
		if colWidth(l) > 80 {
			t.Errorf("%s: row %d of the screen takes %d columns: %q", name, i+1, colWidth(l), l)
		}
		if noResultYet {
			for _, w := range []string{"Verification", "Could not verify", "Signature: valid", "Receipt: the server", "Answer: matches"} {
				if strings.HasPrefix(strings.TrimLeft(l, " "), w) {
					t.Errorf("%s: before any result, row %d of the screen starts with %q: %q", name, i+1, w, l)
				}
			}
		}
	}
}

// sameUsageText reports whether got, the first part of stderr after a
// mistake on the command line, says what want says: the same words, the
// text from the command line in it perhaps shown as shownValue writes it
// and broken over lines (spec 6.6), whole or in part.
func sameUsageText(got, want string) bool {
	g := strings.TrimSpace(unwrapped(got))
	if len(g) >= 2 && strings.HasPrefix(g, `"`) && strings.HasSuffix(g, `"`) {
		g = unshown(g)
	}
	strip := func(s string) string { return strings.ReplaceAll(noSpace(s), `"`, "") }
	return strip(g) == strip(want) || strip(unshownInside(g)) == strip(want)
}

// unshownInside takes the escapes off a value shown inside a line, from its
// first quote to its last.
func unshownInside(s string) string {
	i, j := strings.IndexByte(s, '"'), strings.LastIndexByte(s, '"')
	if i < 0 || j <= i {
		return s
	}
	return s[:i] + unshown(s[i:j+1]) + s[j+1:]
}

// assertNotFolded checks that a terminal of cols columns folds no row of
// what data draws: the rows drawn folding are the rows drawn without.
func assertNotFolded(t *testing.T, name, data string, cols int) {
	t.Helper()
	flat, folded := renderScreen(data), renderScreenAt(data, cols)
	if strings.Join(flat, "\n") != strings.Join(folded, "\n") {
		t.Errorf("%s: a terminal of %d columns folds a row:\n%s", name, cols, strings.Join(folded, "\n"))
	}
}
