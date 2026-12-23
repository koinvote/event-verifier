package cli

// How the question's values are shown: answer v2 spec 6.1 items 3 and 4.
// The column counts these tests expect come from wantWidth below, written
// here apart from the tool's displayWidth.

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// wantWidth counts columns for these tests, by spec 6.6 rule one: a
// printable ASCII character (U+0020 to U+007E) takes 1, any other 2.
func wantWidth(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			n++
		} else {
			n += 2
		}
	}
	return n
}

// Spec 6.6 rule one: no table; what is not printable ASCII counts as 2, so
// no terminal draws a line wider than it is counted.
func TestDisplayWidth(t *testing.T) {
	for _, c := range []struct {
		s string
		w int
	}{
		{"", 0},
		{"abc", 3},
		{" ", 1},
		{"~", 1},
		{`"Yes"`, 5},
		{"\t", 2},
		{"\x7f", 2},
		{"\u00e9", 2},  // Latin-1
		{"\u00a0", 2},  // no-break space
		{"e\u0301", 3}, // a combining mark counts too
		{"中文", 4},
		{"かな", 4},
		{"한국", 4},
		{"ＡＢ", 4},
		{"\U0001F680", 2}, // rocket
		{"\u2705", 2},     // check mark
		{"\ufe58", 2},     // small em dash
		{"\u4dc0", 2},     // hexagram
		{"\U00017000", 2}, // Tangut
		{"\U0001D159", 2}, // musical symbol null notehead
		{"\u02ba", 2},     // looks like a quote
		{"ｱ", 2},          // halfwidth katakana
		{`\u{202E}`, 8},
		{"a中b", 4},
	} {
		if wantWidth(c.s) != c.w {
			t.Fatalf("test table: wantWidth(%q) = %d, not %d", c.s, wantWidth(c.s), c.w)
		}
		if got := displayWidth(c.s); got != c.w {
			t.Errorf("displayWidth(%q) = %d, want %d", c.s, got, c.w)
		}
	}
}

const cont = "        | "

func TestWrapShown(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }
	zh := func(n int) string { return strings.Repeat("中", n) }
	for _, c := range []struct {
		name, prefix, shown string
		want                []string
	}{
		{"empty", "    description: ", `""`, []string{`    description: ""`}},
		{"short", "    title: ", `"Yes"`, []string{`    title: "Yes"`}},
		{"exactly 60", "    title: ", `"` + a(58) + `"`, []string{`    title: "` + a(58) + `"`}},
		// Spec 6.6: a line may hold 60 columns and the closing quote, which
		// never stands on a line of its own.
		{"60 and the closing quote", "    title: ", `"` + a(59) + `"`, []string{`    title: "` + a(59) + `"`}},
		{"62", "    title: ", `"` + a(60) + `"`, []string{`    title: "` + a(59), cont + `a"`}},
		{"two full lines and the closing quote", "    title: ", `"` + a(119) + `"`, []string{`    title: "` + a(59), cont + a(60) + `"`}},
		{"ASCII, three lines", "    option 10: ", `"` + a(128) + `"`, []string{`    option 10: "` + a(59), cont + a(60), cont + a(9) + `"`}},
		// A character that is not ASCII takes 2 columns (rule one): one
		// that would end on column 61 goes to the next line.
		{"CJK", "    answer: ", `"` + zh(40) + `"`, []string{`    answer: "` + zh(29), cont + zh(11) + `"`}},
		{"CJK, 59 and the closing quote", "    answer: ", `"` + zh(29) + `"`, []string{`    answer: "` + zh(29) + `"`}},
		{"mixed", "    title: ", `"` + strings.Repeat("a中", 30) + `"`, []string{`    title: "` + strings.Repeat("a中", 19) + "a", cont + "中" + strings.Repeat("a中", 10) + `"`}},
		{"a quote that is not one", "    title: ", `"` + strings.Repeat("\u02ba", 30) + `"`, []string{`    title: "` + strings.Repeat("\u02ba", 29), cont + "\u02ba\""}},
		{"rockets", "    option 2: ", `"N` + strings.Repeat("\U0001F680", 32) + `"`, []string{`    option 2: "N` + strings.Repeat("\U0001F680", 29), cont + strings.Repeat("\U0001F680", 3) + `"`}},
	} {
		got := wrapShown(c.prefix, c.shown)
		if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", c.want) {
			t.Errorf("%s: wrapShown(%q, %q)\n got: %q\nwant: %q", c.name, c.prefix, c.shown, got, c.want)
		}
	}
}

// Spec 6.6 (what was not held): no escape is cut, of any length, short
// ones included. Values of printable ASCII only, so the width rule does not
// change these.
func TestWrapShownKeepsEscapesWhole(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }
	for _, c := range []struct {
		name, prefix, shown string
		want                []string
	}{
		// One that would cross column 60 starts the next line; one that
		// ends on column 60 stays.
		{"\\u{X} across column 60", "    title: ", `"` + a(55) + `\u{202E}` + a(10) + `"`, []string{`    title: "` + a(55), cont + `\u{202E}` + a(10) + `"`}},
		{"\\u{X} ending on column 60", "    title: ", `"` + a(51) + `\u{202E}` + a(10) + `"`, []string{`    title: "` + a(51) + `\u{202E}`, cont + a(10) + `"`}},
		{"\\u{X} of 10 characters", "    title: ", `"` + a(55) + `\u{10FFFF}` + `x"`, []string{`    title: "` + a(55), cont + `\u{10FFFF}x"`}},
		{"\\u{E0100}", "    title: ", `"` + a(54) + `\u{E0100}` + `"`, []string{`    title: "` + a(54), cont + `\u{E0100}"`}},
		{"\\u00xx", "    title: ", `"` + a(57) + `\u0001` + a(5) + `"`, []string{`    title: "` + a(57), cont + `\u0001` + a(5) + `"`}},
		{"\\u00xx, the backslash on column 60", "    title: ", `"` + a(58) + `\u0001` + `"`, []string{`    title: "` + a(58), cont + `\u0001"`}},
		{"\\n", "    title: ", `"` + a(59) + `\nb"`, []string{`    title: "` + a(59), cont + `\nb"`}},
		// The backslash would fit on the line; the escape still goes whole.
		{"\\n, the backslash on column 60", "    title: ", `"` + a(58) + `\nb"`, []string{`    title: "` + a(58), cont + `\nb"`}},
		{"\\\"", "    title: ", `"` + a(59) + `\"b"`, []string{`    title: "` + a(59), cont + `\"b"`}},
		// The backslash would fit on the line; the escape still goes whole.
		{"\\\", the backslash on column 60", "    title: ", `"` + a(58) + `\"b"`, []string{`    title: "` + a(58), cont + `\"b"`}},
		{"\\\\", "    title: ", `"` + a(59) + `\\b"`, []string{`    title: "` + a(59), cont + `\\b"`}},
		// The backslash would fit on the line; the escape still goes whole.
		{"\\\\, the backslash on column 60", "    title: ", `"` + a(58) + `\\b"`, []string{`    title: "` + a(58), cont + `\\b"`}},
		{"\\\" before the closing quote", "    title: ", `"` + a(59) + `\""`, []string{`    title: "` + a(59), cont + `\""`}},
		{"escapes only", "    answer: ", `"` + strings.Repeat(`\u{20}`, 12) + `"`, []string{`    answer: "` + strings.Repeat(`\u{20}`, 9), cont + strings.Repeat(`\u{20}`, 3) + `"`}},
	} {
		got := wrapShown(c.prefix, c.shown)
		if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", c.want) {
			t.Errorf("%s: wrapShown(%q, %q)\n got: %q\nwant: %q", c.name, c.prefix, c.shown, got, c.want)
		}
	}
}

// unitsOf splits a value as shownValue writes it into what is never cut:
// \u{X}, \u followed by four hex digits, a backslash and the character after
// it, or one character.
func unitsOf(shown string) []string {
	var out []string
	for i := 0; i < len(shown); {
		n := 0
		switch {
		case strings.HasPrefix(shown[i:], `\u{`) && strings.IndexByte(shown[i:], '}') > 0:
			n = strings.IndexByte(shown[i:], '}') + 1
		case strings.HasPrefix(shown[i:], `\u`) && len(shown)-i >= 6 && !strings.HasPrefix(shown[i:], `\u{`):
			n = 6
		case shown[i] == '\\' && i+1 < len(shown):
			_, size := utf8.DecodeRuneInString(shown[i+1:])
			n = 1 + size
		default:
			_, n = utf8.DecodeRuneInString(shown[i:])
		}
		out = append(out, shown[i:i+n])
		i += n
	}
	return out
}

// Every value of every length up to 200, built of ASCII, other characters
// and escapes: the pieces join back to the value; each takes at most 60
// columns, the last 60 and the closing quote; no piece is the closing quote
// alone; a piece is cut only between two units, and only when the next unit
// does not fit.
func TestWrapShownProperties(t *testing.T) {
	units := []string{"a", "中", `\u{20}`, "b", `\u{2800}`, "\u02ba", `\"`, `\\`, `\u0007`, `\n`, "c", "\U0001F680", `\u{10FFFF}`}
	for n := 0; n < 200; n++ {
		var b strings.Builder
		b.WriteByte('"')
		for i := 0; i < n; i++ {
			b.WriteString(units[(i*7+n)%len(units)])
		}
		b.WriteByte('"')
		shown := b.String()
		got := wrapShown("    x: ", shown)
		if len(got) == 0 || !strings.HasPrefix(got[0], "    x: ") {
			t.Errorf("n=%d: %q", n, got)
			continue
		}
		pieces := []string{strings.TrimPrefix(got[0], "    x: ")}
		for _, l := range got[1:] {
			if !strings.HasPrefix(l, cont) {
				t.Errorf("n=%d: line %q does not start with %q", n, l, cont)
			}
			pieces = append(pieces, strings.TrimPrefix(l, cont))
		}
		if strings.Join(pieces, "") != shown {
			t.Errorf("n=%d: pieces %q do not join to %q", n, pieces, shown)
			continue
		}
		if wantWidth(shown) <= 61 && len(pieces) != 1 {
			t.Errorf("n=%d: %d columns broken over %d lines", n, wantWidth(shown), len(pieces))
		}
		// The places a piece may end: between two units.
		ends := map[int]bool{}
		at := 0
		us := unitsOf(shown)
		for _, u := range us {
			at += len(u)
			ends[at] = true
		}
		at = 0
		for i, p := range pieces {
			last := i == len(pieces)-1
			w := wantWidth(p)
			pu := unitsOf(p)
			if p == "" || w > 61 || w == 61 && !(last && pu[len(pu)-1] == `"`) {
				t.Errorf("n=%d: piece %q of %d columns", n, p, w)
			}
			if p == `"` && i > 0 {
				t.Errorf("n=%d: the closing quote alone on a line", n)
			}
			at += len(p)
			if last {
				break
			}
			if !ends[at] {
				t.Errorf("n=%d: an escape or a character cut after %q", n, p)
				continue
			}
			nextUnit := unitsOf(pieces[i+1])[0]
			if w+wantWidth(nextUnit) <= 60 {
				t.Errorf("n=%d: %q could take %q after it", n, p, nextUnit)
			}
		}
	}
}

func TestShownValueSpaces(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"a b", `"a b"`},
		{"a b c", `"a b c"`},
		{" a", `"\u{20}a"`},
		{"a ", `"a\u{20}"`},
		{" ", `"\u{20}"`},
		{"  ", `"\u{20}\u{20}"`},
		{"a  b", `"a\u{20}\u{20}b"`},
		{"a   b", `"a\u{20}\u{20}\u{20}b"`},
		{" a b ", `"\u{20}a b\u{20}"`},
		{"中 文", `"中 文"`},
	} {
		if got := shownValue(c.in); got != c.want {
			t.Errorf("shownValue(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

// Spec 6.1 item 4: the other spaces, U+2800, the default ignorable and
// variation selector characters are written \u{X} wherever they are.
func TestShownValueHiddenClasses(t *testing.T) {
	for _, r := range []rune{
		// Zs but U+0020.
		0xa0, 0x1680, 0x2000, 0x2005, 0x200a, 0x202f, 0x205f, 0x3000,
		0x2800,
		// Other_Default_Ignorable_Code_Point and Variation_Selector.
		0x34f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180c, 0x180d, 0x180f,
		0x3164, 0xffa0, 0xfe00, 0xfe0f, 0xe0100, 0xe01ef,
		// Spec 2.4, still.
		0x7f, 0x85, 0x9f, 0xad, 0x61c, 0x180e, 0x200b, 0x200f, 0x2028, 0x202e,
		0x2060, 0x2069, 0xfeff, 0xfff9, 0xfffb, 0xe000, 0xfffe, 0x378,
		// Spec 6.6: two that show as a blank space.
		0x1d159, 0xfffc,
	} {
		want := fmt.Sprintf(`"a\u{%X}b"`, r)
		if got := shownValue("a" + string(r) + "b"); got != want {
			t.Errorf("U+%04X: shownValue = %s, want %s", r, got, want)
		}
		want = fmt.Sprintf(`"\u{%X}"`, r)
		if got := shownValue(string(r)); got != want {
			t.Errorf("U+%04X alone: shownValue = %s, want %s", r, got, want)
		}
	}
	// An emoji with its variation selector.
	if got, want := shownValue("\u2764\ufe0f"), `"❤\u{FE0F}"`; got != want {
		t.Errorf("shownValue = %s, want %s", got, want)
	}
}

// Spec 6.1 item 4: a combining mark that starts a value is written \u{X};
// elsewhere it stays. Quotes that look like " are not touched.
func TestShownValueLeadingMark(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"\u0301a", `"\u{301}a"`},        // Mn
		{"\u0903x", `"\u{903}x"`},        // Mc
		{"\u20dd", `"\u{20DD}"`},         // Me
		{"e\u0301", "\"e\u0301\""},       // after a letter: as it is
		{"\u02baYes\u02ba", "\"ʺYesʺ\""}, // U+02BA looks like a quote; not touched
		{"\u201cYes\u201d", "\"“Yes”\""},
	} {
		if got := shownValue(c.in); got != c.want {
			t.Errorf("shownValue(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The control characters U+0000 to U+001F and U+007F to U+009F never
// appear as they are, at the start, in the middle or at the end.
func TestShownValueControlsNeverRaw(t *testing.T) {
	for r := rune(0); r <= 0x9f; r++ {
		if r >= 0x20 && r < 0x7f {
			continue
		}
		for _, v := range []string{string(r), "a" + string(r) + "b", "ab" + string(r), string(r) + string(r)} {
			if got := shownValue(v); strings.ContainsRune(got, r) {
				t.Errorf("U+%04X: shownValue(%q) = %q holds it as it is", r, v, got)
			}
		}
	}
}

// visibleForTest reports whether r can be shown as it is: a graphic
// character that is not a space, a combining mark, nor one of the
// characters spec 2.4 and 6.1 item 4 write \u{X}.
func visibleForTest(r rune) bool {
	switch {
	case r == '"', r == '\\':
		return false
	case r >= 0x7f && r <= 0x9f, r == 0xad, r == 0x61c, r == 0x180e,
		r >= 0x200b && r <= 0x200f, r >= 0x2028 && r <= 0x202e,
		r >= 0x2060 && r <= 0x2069, r == 0xfeff, r >= 0xfff9 && r <= 0xfffb, r == 0x2800,
		r == 0x1d159, r == 0xfffc:
		return false
	case unicode.In(r, unicode.Zs, unicode.Mn, unicode.Me, unicode.Mc, unicode.Cf, unicode.Co, unicode.Cn,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
		return false
	}
	return unicode.IsGraphic(r)
}

// Every code point, alone and between two letters: what is shown holds
// only visible characters, escapes, and U+0020 between two characters that
// are not spaces.
func TestShownValueEveryCodePoint(t *testing.T) {
	bad := 0
	for r := rune(0); r <= unicode.MaxRune && bad < 20; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue // not text
		}
		for _, v := range []string{string(r), "a" + string(r) + "b"} {
			got := shownValue(v)
			inner := got[1 : len(got)-1]
			raw := strings.ReplaceAll(inner, `\\`, "")
			for _, e := range []string{`\"`, `\b`, `\t`, `\n`, `\f`, `\r`} {
				raw = strings.ReplaceAll(raw, e, "")
			}
			var b strings.Builder
			for i := 0; i < len(raw); {
				switch {
				case strings.HasPrefix(raw[i:], `\u{`) && strings.IndexByte(raw[i:], '}') > 0:
					i += strings.IndexByte(raw[i:], '}') + 1
				case strings.HasPrefix(raw[i:], `\u00`) && i+6 <= len(raw):
					i += 6
				default:
					c, size := utf8.DecodeRuneInString(raw[i:])
					b.WriteRune(c)
					i += size
				}
			}
			for i, c := range []rune(b.String()) {
				ok := visibleForTest(c) || c == 'a' || c == 'b'
				// In the middle a mark stays on the letter before it, and
				// a lone U+0020 stays.
				if len(v) > 1 && c == r && (unicode.In(r, unicode.Mn, unicode.Me, unicode.Mc) && !unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) || r == ' ') && i == 1 {
					ok = true
				}
				if !ok {
					t.Errorf("U+%04X: shownValue(%q) = %q shows U+%04X as it is", r, v, got, c)
					bad++
				}
			}
		}
	}
}
