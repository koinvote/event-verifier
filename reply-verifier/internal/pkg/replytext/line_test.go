package replytext_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"koinvote/internal/pkg/replytext"
)

// lineOf is the line of spec 3.1 put together from parts that are already
// written as spec 3.2 asks (without their quotes).
func lineOf(title, description, typ string, options []string, answer string) string {
	return `{"v":"koinvote-answer-v2","title":"` + title + `","description":"` + description +
		`","type":"` + typ + `","options":[` + quoteAll(options) + `],"answer":"` + answer + `"}`
}

func quoteAll(written []string) string {
	quoted := make([]string, len(written))
	for i, s := range written {
		quoted[i] = `"` + s + `"`
	}
	return strings.Join(quoted, ",")
}

func mustLine(t *testing.T, q replytext.Question, given string) string {
	t.Helper()
	line, err := replytext.AnswerLine(q, given)
	if err != nil {
		t.Fatalf("AnswerLine(%#v, %q): %v", q, given, err)
	}
	return line
}

// Six fields in a fixed order, nothing between the punctuation, no line
// break at the end (spec 3.1).
func TestTheLineIsSixFieldsInOrderWithNothingBetween(t *testing.T) {
	q := replytext.Question{Title: "T", Description: "D", Type: replytext.TypeSingle, Options: []string{"A", "B"}}
	want := `{"v":"koinvote-answer-v2","title":"T","description":"D","type":"single","options":["A","B"],"answer":"B"}`
	if got := mustLine(t, q, "B"); got != want {
		t.Errorf("single:\ngot  %q\nwant %q", got, want)
	}
	for _, options := range [][]string{nil, {}} {
		q := replytext.Question{Title: "T", Type: replytext.TypeOpen, Options: options}
		want := `{"v":"koinvote-answer-v2","title":"T","description":"","type":"open","options":[],"answer":"x y"}`
		if got := mustLine(t, q, "  x y\n"); got != want {
			t.Errorf("open, options %#v:\ngot  %q\nwant %q", options, got, want)
		}
	}
}

// Every valid vector, read as JSON token by token: the keys come in the
// order of spec 3.1, every value is a string or an array of strings, and
// outside the strings there is only punctuation.
func TestEveryLineHasTheFieldsInOrderAndOnlyPunctuationOutsideStrings(t *testing.T) {
	for _, c := range loadVectors(t).Valid {
		line, err := replytext.AnswerLine(c.Question.question(), c.Given)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if strings.HasSuffix(line, "\n") || strings.HasPrefix(line, " ") || strings.HasSuffix(line, " ") {
			t.Errorf("%s: the line has white space around it: %q", c.Name, line)
		}
		if outside := outsideStrings(line); outside != `{:,:,:,:,:[`+strings.Repeat(",", max(len(c.Question.Options)-1, 0))+`],:}` {
			t.Errorf("%s: outside the strings the line has %q", c.Name, outside)
		}
		fields := decodeLine(t, line)
		want := []string{"v", "title", "description", "type", "options", "answer"}
		if len(fields.keys) != len(want) || strings.Join(fields.keys, ",") != strings.Join(want, ",") {
			t.Errorf("%s: the keys are %q", c.Name, fields.keys)
		}
	}
}

// outsideStrings is what the line has outside its JSON strings, quotes left
// out. Inside a string, a backslash escapes the next byte.
func outsideStrings(line string) string {
	var b strings.Builder
	inString, escaped := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case c == '"':
			inString = !inString
		case !inString:
			b.WriteByte(c)
		}
	}
	return b.String()
}

type decodedLine struct {
	keys        []string
	v           string
	title       string
	description string
	typ         string
	options     []string
	answer      string
}

// decodeLine reads the line with encoding/json, which is fine for reading:
// what it gets wrong is writing (see the tests below).
func decodeLine(t testing.TB, line string) decodedLine {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	var d decodedLine
	expect := func(want json.Delim) {
		tok, err := dec.Token()
		if err != nil || tok != want {
			t.Fatalf("%q: got %v %v, want %v", line, tok, err, want)
		}
	}
	str := func() string {
		tok, err := dec.Token()
		s, ok := tok.(string)
		if err != nil || !ok {
			t.Fatalf("%q: got %#v %v, want a string", line, tok, err)
		}
		return s
	}
	expect('{')
	for dec.More() {
		key := str()
		d.keys = append(d.keys, key)
		switch key {
		case "options":
			expect('[')
			d.options = []string{}
			for dec.More() {
				d.options = append(d.options, str())
			}
			expect(']')
		case "v":
			d.v = str()
		case "title":
			d.title = str()
		case "description":
			d.description = str()
		case "type":
			d.typ = str()
		case "answer":
			d.answer = str()
		default:
			t.Fatalf("%q: unknown key %q", line, key)
		}
	}
	expect('}')
	if _, err := dec.Token(); err == nil {
		t.Fatalf("%q: something follows the object", line)
	}
	return d
}

// controlEscape is spec 3.2 for U+0000 to U+001F: five short forms, the rest
// \u and four lower-case hex digits.
func controlEscape(r rune) string {
	switch r {
	case '\b':
		return `\b`
	case '\t':
		return `\t`
	case '\n':
		return `\n`
	case '\f':
		return `\f`
	case '\r':
		return `\r`
	}
	return fmt.Sprintf(`\u%04x`, r)
}

// placesOf puts the text s into each place a string goes in a line, and
// gives the line expected when s is written as w there.
func placesOf(s, w string) []struct {
	name  string
	q     replytext.Question
	given string
	want  string
} {
	return []struct {
		name  string
		q     replytext.Question
		given string
		want  string
	}{
		{"title", replytext.Question{Title: "a" + s + "b", Type: replytext.TypeSingle, Options: []string{"A"}}, "A",
			lineOf("a"+w+"b", "", "single", []string{"A"}, "A")},
		{"description", replytext.Question{Title: "T", Description: s, Type: replytext.TypeSingle, Options: []string{"A"}}, "A",
			lineOf("T", w, "single", []string{"A"}, "A")},
		{"option and answer", replytext.Question{Title: "T", Type: replytext.TypeSingle, Options: []string{"A", "x" + s}}, "x" + s,
			lineOf("T", "", "single", []string{"A", "x" + w}, "x"+w)},
		{"open answer", replytext.Question{Title: "T", Type: replytext.TypeOpen}, "x" + s + "y",
			lineOf("T", "", "open", nil, "x"+w+"y")},
	}
}

func TestControlCharactersAreWrittenAsSpec32Says(t *testing.T) {
	for r := rune(0); r <= 0x1f; r++ {
		for _, p := range placesOf(string(r), controlEscape(r)) {
			if got := mustLine(t, p.q, p.given); got != p.want {
				t.Errorf("%U in the %s:\ngot  %q\nwant %q", r, p.name, got, p.want)
			}
		}
	}
	// Spot checks of the table itself, so a mistake in controlEscape does
	// not carry into the expected lines unnoticed.
	for r, want := range map[rune]string{0x00: `\u0000`, 0x08: `\b`, 0x0b: `\u000b`, 0x1a: `\u001a`, 0x1f: `\u001f`} {
		if got := controlEscape(r); got != want {
			t.Errorf("controlEscape(%U) = %s, want %s", r, got, want)
		}
	}
}

func TestQuoteAndBackslashAreEscaped(t *testing.T) {
	for _, c := range []struct{ s, w string }{
		{`"`, `\"`},
		{`\`, `\\`},
		{`a"b\c`, `a\"b\\c`},
		{`\"`, `\\\"`},
		{`","answer":"`, `\",\"answer\":\"`},
		{`\u0041`, `\\u0041`},
	} {
		for _, p := range placesOf(c.s, c.w) {
			if got := mustLine(t, p.q, p.given); got != p.want {
				t.Errorf("%q in the %s:\ngot  %q\nwant %q", c.s, p.name, got, p.want)
			}
		}
	}
}

// Everything else is written as itself, in UTF-8: the HTML characters, the
// last ASCII control, the C1 controls, the line and paragraph separators, the
// byte order mark, the non-characters at the end of the BMP and a character
// outside it. This is JSON.stringify's way and not encoding/json's.
func TestEveryOtherCharacterIsWrittenAsItself(t *testing.T) {
	for _, s := range []string{"/", "<", ">", "&", "'", "\u007f", "\u0080", "\u009f", "\u00e9", "\u2028", "\u2029",
		"\u200b", "\u202e", "\ufeff", "\ufffe", "\uffff", "\ufffd", "中", "\U0001F680", "\U0010FFFF", "</script>"} {
		for _, p := range placesOf(s, s) {
			if got := mustLine(t, p.q, p.given); got != p.want {
				t.Errorf("%q in the %s:\ngot  %q\nwant %q", s, p.name, got, p.want)
			}
		}
	}
}

// Every ASCII character from the space to U+007F is written as itself, all
// but the quote and the backslash: none of them has an escape in spec 3.2,
// whatever another encoder does with <, >, &, =, / or U+007F.
func TestEveryPrintableASCIICharacterButQuoteAndBackslashIsWrittenAsItself(t *testing.T) {
	for c := byte(0x20); c <= 0x7f; c++ {
		if c == '"' || c == '\\' {
			continue
		}
		s := "a" + string(rune(c)) + "b"
		q := replytext.Question{Title: s, Description: s, Type: replytext.TypeSingle, Options: []string{s, "x"}}
		want := `{"v":"koinvote-answer-v2","title":"` + s + `","description":"` + s +
			`","type":"single","options":["` + s + `","x"],"answer":"` + s + `"}`
		if got := mustLine(t, q, s); got != want {
			t.Errorf("U+%04X:\ngot  %q\nwant %q", c, got, want)
		}
	}
}

// jsonLine is the line as encoding/json would write it, the fields in the
// order of spec 3.1.
type jsonLine struct {
	V           string   `json:"v"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Options     []string `json:"options"`
	Answer      string   `json:"answer"`
}

func validVectorNamed(t *testing.T, name string) validVector {
	t.Helper()
	for _, c := range loadVectors(t).Valid {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no valid vector is named %q", name)
	return validVector{}
}

// Spec 3.5: the line cannot be written with encoding/json. json.Marshal
// writes < > & as \u003c \u003e \u0026 and U+2028, U+2029 as \u2028, \u2029;
// an Encoder with SetEscapeHTML(false) still escapes U+2028 and U+2029; a nil
// slice becomes null; a string that is not UTF-8 is quietly written with
// U+FFFD. These assertions are here so that a change to encoding/json shows
// up in a test. If one of them starts failing after a Go upgrade, Go has
// changed how it writes JSON: keep the hand-written function, check the
// vectors still pass, and correct the assertion; do not switch to
// encoding/json on the strength of it, because the other differences (nil
// options, invalid UTF-8) remain and a signed reply cannot be re-signed.
func TestEncodingJSONDoesNotWriteTheLine(t *testing.T) {
	for _, name := range []string{"< > & and / stay as they are", "U+007F, U+2028 and U+2029 stay as they are"} {
		c := validVectorNamed(t, name)
		l := jsonLine{replytext.AnswerVersion, c.Question.Title, c.Question.Description, c.Question.Type, c.Question.Options, c.Answer}
		marshalled, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		if string(marshalled) == c.Preimage {
			t.Errorf("%s: json.Marshal now writes the line", name)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(l); err != nil {
			t.Fatal(err)
		}
		encoded := strings.TrimSuffix(buf.String(), "\n")
		if strings.Contains(c.Preimage, "\u2028") && encoded == c.Preimage {
			t.Errorf("%s: an Encoder with SetEscapeHTML(false) now writes the line", name)
		}
	}

	openLine, err := json.Marshal(jsonLine{V: replytext.AnswerVersion, Type: "open", Answer: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(openLine), `"options":null`) {
		t.Errorf("json.Marshal writes nil options as %s", openLine)
	}
	invalid, err := json.Marshal("\xff")
	if err != nil || string(invalid) != `"\ufffd"` {
		t.Errorf(`json.Marshal("\xff") = %s, %v`, invalid, err)
	}
}
