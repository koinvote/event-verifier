package replytext_test

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"koinvote/internal/pkg/replytext"
)

// CheckCanonicalLine (spec 7 step 2): a line is accepted
// only when it is the one way AnswerLine writes some valid question and
// answer.

type notCanonicalVector struct {
	Name   string `json:"name"`
	Line   string `json:"line"`
	SHA256 string `json:"sha256"`
	Error  string `json:"error"`
}

func loadNotCanonical(tb testing.TB) []notCanonicalVector {
	tb.Helper()
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		tb.Fatal(err)
	}
	var file struct {
		NotCanonical []notCanonicalVector `json:"not_canonical_preimages"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		tb.Fatal(err)
	}
	if len(file.NotCanonical) != 42 {
		tb.Fatalf("read %d not-canonical lines, want 42", len(file.NotCanonical))
	}
	return file.NotCanonical
}

// A line as AnswerLine writes it, the base of the variations below.
const canonicalBase = `{"v":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`

// Every valid vector's preimage is accepted, giving back the vector's
// question and answer (the answer as hashed, so an open one trimmed).
func TestCheckCanonicalLineAcceptsEveryValidPreimage(t *testing.T) {
	for _, c := range loadVectors(t).Valid {
		q, answer, err := replytext.CheckCanonicalLine(c.Preimage)
		if err != nil {
			t.Errorf("%s: refused: %v", c.Name, err)
			continue
		}
		want := c.Question.question()
		if q.Title != want.Title || q.Description != want.Description || q.Type != want.Type || !slices.Equal(q.Options, want.Options) {
			t.Errorf("%s: question %#v, want %#v", c.Name, q, want)
		}
		if answer != c.Answer {
			t.Errorf("%s: answer %q, want %q", c.Name, answer, c.Answer)
		}
		if line, err := replytext.AnswerLine(q, answer); err != nil || line != c.Preimage {
			t.Errorf("%s: what it gives back writes %q, %v", c.Name, line, err)
		}
	}
}

// Every not-canonical line of the vectors is refused as not canonical. A
// line that is written as AnswerLine writes but breaks spec 3.3 has a hash
// like any other line, and is refused all the same, for its spec 3.3
// reason.
func TestCheckCanonicalLineRefusesEveryNotCanonicalVector(t *testing.T) {
	if _, _, err := replytext.CheckCanonicalLine(canonicalBase); err != nil {
		t.Fatalf("the control line is refused: %v", err)
	}
	for _, c := range loadNotCanonical(t) {
		q, answer, err := replytext.CheckCanonicalLine(c.Line)
		if !errors.Is(err, replytext.ErrNotCanonical) {
			t.Errorf("%s: %q: error %v, want ErrNotCanonical", c.Name, c.Line, err)
			continue
		}
		if q.Title != "" || q.Description != "" || q.Type != "" || q.Options != nil || answer != "" {
			t.Errorf("%s: refused but gave back %#v, %q", c.Name, q, answer)
		}
		if reason, ok := errorsByCode[c.Error]; ok {
			checkReason(t, c.Name, err, reason)
		}
		if _, rule := errorsByCode[c.Error]; (rule && c.Error != "NOT_UNICODE") || c.Error == "ANSWER_NOT_TRIMMED" {
			if sha256Hex(c.Line) != c.SHA256 {
				t.Errorf("%s: the line hashes to %s, the vector says %s", c.Name, sha256Hex(c.Line), c.SHA256)
			}
		}
	}
}

// Each way a line can be other than AnswerLine's, made from the control
// line, at least once each.
func TestCheckCanonicalLineRefusesEachKindOfDifference(t *testing.T) {
	cases := map[string]string{
		"a repeated key":           `{"v":"koinvote-answer-v2","title":"T","title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a key in another case":    `{"v":"koinvote-answer-v2","Title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a null":                   `{"v":"koinvote-answer-v2","title":null,"description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"null options":             `{"v":"koinvote-answer-v2","title":"T","description":"","type":"open","options":null,"answer":"x"}`,
		"a number":                 `{"v":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A","B"],"answer":1}`,
		"a boolean":                `{"v":"koinvote-answer-v2","title":true,"description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a nested array":           `{"v":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A",["B"]],"answer":"A"}`,
		"a nested object":          `{"v":"koinvote-answer-v2","title":{"t":"T"},"description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a second value":           canonicalBase + canonicalBase,
		"a second value, spaced":   canonicalBase + " {}",
		"an array around it":       "[" + canonicalBase + "]",
		"a leading BOM":            "\ufeff" + canonicalBase,
		"a final line break":       canonicalBase + "\n",
		"a final CR LF":            canonicalBase + "\r\n",
		"a surrogate escape":       `{"v":"koinvote-answer-v2","title":"\ud800","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a surrogate pair escape":  `{"v":"koinvote-answer-v2","title":"\ud83d\ude80","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"fields in another order":  `{"v":"koinvote-answer-v2","description":"","title":"T","type":"single","options":["A","B"],"answer":"A"}`,
		"the answer first":         `{"answer":"A","v":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A","B"]}`,
		"one field more":           `{"v":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A","B"],"answer":"A","note":""}`,
		"one field fewer":          `{"v":"koinvote-answer-v2","title":"T","type":"single","options":["A","B"],"answer":"A"}`,
		"no v":                     `{"title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"another version":          `{"v":"koinvote-answer-v1","title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a space after a colon":    `{"v":"koinvote-answer-v2","title": "T","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a space after a comma":    `{"v":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A", "B"],"answer":"A"}`,
		"a leading space":          " " + canonicalBase,
		"a trailing space":         canonicalBase + " ",
		"a tab inside":             `{"v":"koinvote-answer-v2",` + "\t" + `"title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"an escaped A":             `{"v":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A","B"],"answer":"\u0041"}`,
		"an escaped key":           `{"\u0076":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"an escaped slash":         `{"v":"koinvote-answer-v2","title":"a\/b","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"an upper-case escape":     `{"v":"koinvote-answer-v2","title":"a\u000Bb","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a long form of \\n":       `{"v":"koinvote-answer-v2","title":"a\u000ab","description":"","type":"single","options":["A","B"],"answer":"A"}`,
		"a raw line break":         "{\"v\":\"koinvote-answer-v2\",\"title\":\"a\nb\",\"description\":\"\",\"type\":\"single\",\"options\":[\"A\",\"B\"],\"answer\":\"A\"}",
		"not UTF-8":                "{\"v\":\"koinvote-answer-v2\",\"title\":\"\xff\",\"description\":\"\",\"type\":\"single\",\"options\":[\"A\",\"B\"],\"answer\":\"A\"}",
		"cut short":                canonicalBase[:len(canonicalBase)-1],
		"empty":                    "",
		"the answer not trimmed":   `{"v":"koinvote-answer-v2","title":"T","description":"","type":"open","options":[],"answer":" x"}`,
		"the answer not an option": `{"v":"koinvote-answer-v2","title":"T","description":"","type":"single","options":["A","B"],"answer":"C"}`,
	}
	for name, line := range cases {
		if line == canonicalBase {
			t.Fatalf("%s: the case is the control line", name)
		}
		q, answer, err := replytext.CheckCanonicalLine(line)
		if !errors.Is(err, replytext.ErrNotCanonical) {
			t.Errorf("%s: %q: %#v, %q, %v; want ErrNotCanonical", name, line, q, answer, err)
		}
	}
	if !strings.Contains(cases["an escaped A"], `\u0041`) {
		t.Fatal("the escaped A case lost its escape")
	}
}

// For any input, CheckCanonicalLine does not panic; whatever it refuses it
// refuses for exactly one reason; and whatever it accepts AnswerLine writes
// back byte for byte from what it gave.
func FuzzCheckCanonicalLine(f *testing.F) {
	for _, c := range loadVectors(f).Valid {
		f.Add(c.Preimage)
	}
	for _, c := range loadNotCanonical(f) {
		f.Add(c.Line)
	}
	f.Add(canonicalBase)
	f.Fuzz(func(t *testing.T, line string) {
		q, answer, err := replytext.CheckCanonicalLine(line)
		if err != nil {
			if !errors.Is(err, replytext.ErrNotCanonical) {
				t.Fatalf("%q: refused with %v, which is not ErrNotCanonical", line, err)
			}
			if got := lineReasonsOf(err); len(got) != 1 {
				t.Fatalf("%q: refused with %v, which names %d reasons %v; want exactly one", line, err, len(got), got)
			}
			return
		}
		got, err := replytext.AnswerLine(q, answer)
		if err != nil || got != line {
			t.Fatalf("%q accepted as %#v, %q, which writes %q, %v", line, q, answer, got, err)
		}
	})
}

// A surrogate escape that does not stand for a character, wherever it is,
// is not valid Unicode (spec 3.3): a lone low half, a high half followed by
// anything but a low half, two high halves. Each is refused as not
// canonical and for not being Unicode, never read as U+FFFD.
func TestCheckCanonicalLineRefusesEveryBrokenSurrogateEscape(t *testing.T) {
	line := func(title, option, answer string) string {
		return `{"v":"koinvote-answer-v2","title":"` + title + `","description":"","type":"single","options":["` + option + `","B"],"answer":"` + answer + `"}`
	}
	cases := map[string]string{
		"a lone low half":                         line(`\udc00`, "A", "A"),
		"the last low half":                       line(`\udfff`, "A", "A"),
		"a lone low half in upper case":           line(`\uDC00`, "A", "A"),
		"a high half then an escaped letter":      line(`\ud800\u0041`, "A", "A"),
		"a high half then a letter":               line(`\ud800A`, "A", "A"),
		"two high halves":                         line(`\ud800\ud800`, "A", "A"),
		"a high half in upper case":               line(`\uD800`, "A", "A"),
		"a high half at the end of the title":     line(`T\udbff`, "A", "A"),
		"a low half then a high half":             line(`\udc00\ud800`, "A", "A"),
		"a lone low half in an option":            line("T", `A\udc00`, `A\udc00`),
		"a high half then a letter in the answer": line("T", "A", `\ud800A`),
	}
	for name, l := range cases {
		q, answer, err := replytext.CheckCanonicalLine(l)
		if !errors.Is(err, replytext.ErrNotCanonical) || !errors.Is(err, replytext.ErrNotUnicode) {
			t.Errorf("%s: %q: %#v, %q, %v; want ErrNotCanonical and ErrNotUnicode", name, l, q, answer, err)
		}
	}
}
