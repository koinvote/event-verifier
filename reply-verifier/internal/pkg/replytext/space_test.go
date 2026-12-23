package replytext_test

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"koinvote/internal/pkg/replytext"
)

// specSpace is the table of spec 3.4, written out: the white space taken off
// both ends of an open answer. It is the same set as v1's strings.TrimSpace,
// so an open answer hashes the same text in v1 and v2.
var specSpace = []rune{
	0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020, 0x0085, 0x00A0, 0x1680,
	0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A,
	0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
}

// IsSpace is the spec's fixed table, not a call into Go's Unicode tables: a
// later Go with a different idea of white space must not change a hash. This
// test pins the table to the spec.
func TestIsSpaceIsExactlyTheSpecsTable(t *testing.T) {
	if len(specSpace) != 25 {
		t.Fatalf("the spec's table has 25 code points, this one %d", len(specSpace))
	}
	want := map[rune]bool{}
	for _, r := range specSpace {
		want[r] = true
	}
	failures := 0
	for r := rune(0); r <= unicode.MaxRune && failures < 30; r++ {
		if got := replytext.IsSpace(r); got != want[r] {
			t.Errorf("IsSpace(%U) = %v, want %v", r, got, want[r])
			failures++
		}
	}
	for _, r := range []rune{-1, unicode.MaxRune + 1, 1 << 30, utf8.RuneError} {
		if replytext.IsSpace(r) {
			t.Errorf("IsSpace(%d) = true", r)
		}
	}
}

// And this one turns red, rather than a hash quietly changing, if Go's
// unicode.IsSpace ever stops agreeing with the table (spec 3.4). If it does,
// the table stays: it is what signed replies were hashed with.
func TestIsSpaceAgreesWithGoAtEveryCodePoint(t *testing.T) {
	failures := 0
	for r := rune(0); r <= unicode.MaxRune && failures < 30; r++ {
		if got, want := replytext.IsSpace(r), unicode.IsSpace(r); got != want {
			t.Errorf("IsSpace(%U) = %v, unicode.IsSpace = %v", r, got, want)
			failures++
		}
	}
}

func TestTrimSpaceIsGosTrimSpace(t *testing.T) {
	all := string(specSpace)
	inputs := []string{
		"", " ", "a", " a ", "\t\n\v\f\r a \r\n", "a b", "  a  b  ", all, all + "x" + all, all + "x y" + all,
		"\u00a0x\u00a0", "\u3000中文\u3000", "\u2028\u2029x\u2029\u2028", "\u1680x", "x\u205f", "\u202fx\u202f",
		"\ufeffx\ufeff", "\u200bx\u200b", "\u180ex\u180e", "\u0085x\u0085", " \ufeff ", "\ufeff",
		"\x1c\x1d\x1e\x1fx\x1f", "\x00x\x00", "\u00adx", "\u2060x\u2060", " \U0001F680 ", "\r\n\r\n",
	}
	for _, s := range inputs {
		if got, want := replytext.TrimSpace(s), strings.TrimSpace(s); got != want {
			t.Errorf("TrimSpace(%q) = %q, strings.TrimSpace = %q", s, got, want)
		}
	}
}

// The traps of spec 3.4. JavaScript's trim() takes off U+FEFF and leaves
// U+0085; Python's str.strip() also takes off U+001C to U+001F. Neither is
// the rule here.
func TestTrimSpaceTakesOffOnlyTheSpecsWhiteSpaceAndOnlyAtTheEnds(t *testing.T) {
	cases := []struct{ in, want string }{
		{"\ufeffA\ufeff", "\ufeffA\ufeff"},
		{"\u200bA\u200b", "\u200bA\u200b"},
		{"\u180eA\u180e", "\u180eA\u180e"},
		{"\ufeff", "\ufeff"},
		{" \ufeff ", "\ufeff"},
		{"\u0085A\u0085", "A"},
		{"\u0085", ""},
		{"\x1c\x1d\x1e\x1fA", "\x1c\x1d\x1e\x1fA"},
		{"\x00 A \x00", "\x00 A \x00"},
		{" a \t\n b ", "a \t\n b"},
		{"\u3000a\u3000b\u3000", "a\u3000b"},
		{"\r\na\r\nb\r\n", "a\r\nb"},
		{"", ""},
		{string(specSpace), ""},
		{string(specSpace) + "x" + string(specSpace), "x"},
	}
	for _, c := range cases {
		if got := replytext.TrimSpace(c.in); got != c.want {
			t.Errorf("TrimSpace(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// An open answer is hashed without its outer white space and nothing else
// changed (spec 3.4); a single-choice answer is never trimmed.
func TestAnOpenAnswerIsTrimmedAndAChoiceIsNot(t *testing.T) {
	for _, given := range []string{" x ", "\u0085x\u3000", "\ufeffx", "a\n b", "\u2029 x \u2029", "\x1fx"} {
		answer, err := replytext.CanonicalAnswer(open(), given)
		if err != nil || answer != strings.TrimSpace(given) {
			t.Errorf("open %q: got %q, %v; want %q", given, answer, err, strings.TrimSpace(given))
		}
	}
	for _, option := range []string{" A", "A ", "\u3000A\u3000", "\ufeffA"} {
		answer, err := replytext.CanonicalAnswer(single(option, "B"), option)
		if err != nil || answer != option {
			t.Errorf("single %q: got %q, %v; want it unchanged", option, answer, err)
		}
	}
}
