package replytext_test

import (
	"fmt"
	"strings"
	"testing"

	"koinvote/internal/pkg/replytext"
)

func single(options ...string) replytext.Question {
	return replytext.Question{Title: "T", Type: replytext.TypeSingle, Options: options}
}

func open(options ...string) replytext.Question {
	return replytext.Question{Title: "T", Type: replytext.TypeOpen, Options: options}
}

func numbered(n int) []string {
	options := make([]string, n)
	for i := range options {
		options[i] = fmt.Sprintf("o%d", i)
	}
	return options
}

type refusal struct {
	name  string
	q     replytext.Question
	given string
	want  error
	// questionWant is what CheckQuestion says of q alone: want, unless only
	// the answer is wrong (then nil).
	questionWant error
}

func checkRefusals(t *testing.T, cases []refusal) {
	t.Helper()
	for _, c := range cases {
		line, err := replytext.AnswerLine(c.q, c.given)
		checkReason(t, c.name+": AnswerLine", err, c.want)
		if line != "" {
			t.Errorf("%s: AnswerLine also returned %q", c.name, line)
		}
		hash, err := replytext.AnswerHash(c.q, c.given)
		checkReason(t, c.name+": AnswerHash", err, c.want)
		if hash != "" {
			t.Errorf("%s: AnswerHash also returned %q", c.name, hash)
		}
		answer, err := replytext.CanonicalAnswer(c.q, c.given)
		checkReason(t, c.name+": CanonicalAnswer", err, c.want)
		if answer != "" {
			t.Errorf("%s: CanonicalAnswer also returned %q", c.name, answer)
		}
		err = replytext.CheckQuestion(c.q)
		if c.questionWant == nil {
			if err != nil {
				t.Errorf("%s: CheckQuestion = %v, want nil", c.name, err)
			}
		} else {
			checkReason(t, c.name+": CheckQuestion", err, c.questionWant)
		}
	}
}

// Spec 3.3 fixes the order of the checks, because a rejection names its
// reason: Unicode, then the type, then for a single-choice question the
// number of options, an empty option, a repeated option and the answer; for
// an open one, options given and then an empty answer. Each case below breaks
// several rules and must be refused for the first of them.
func TestTheFirstRuleBrokenIsTheReason(t *testing.T) {
	eleven := numbered(11)
	elevenWithEmptyAndRepeat := append(numbered(9), "", "o1")
	cases := []refusal{
		{name: "unknown type and repeated options", q: replytext.Question{Type: "single_choice", Options: []string{"A", "A"}}, given: "Z", want: replytext.ErrType, questionWant: replytext.ErrType},
		{name: "empty type and eleven options", q: replytext.Question{Type: "", Options: eleven}, given: "Z", want: replytext.ErrType, questionWant: replytext.ErrType},
		{name: "unknown type and an empty option", q: replytext.Question{Type: "multiple", Options: []string{""}}, given: "", want: replytext.ErrType, questionWant: replytext.ErrType},
		{name: "open-looking type with options", q: replytext.Question{Type: "opened", Options: []string{"A"}}, given: " ", want: replytext.ErrType, questionWant: replytext.ErrType},

		{name: "no options and an answer not among them", q: single(), given: "Z", want: replytext.ErrOptionsCount, questionWant: replytext.ErrOptionsCount},
		{name: "nil options and an empty answer", q: replytext.Question{Type: replytext.TypeSingle}, given: "", want: replytext.ErrOptionsCount, questionWant: replytext.ErrOptionsCount},
		{name: "eleven options, the answer among them", q: single(eleven...), given: "o1", want: replytext.ErrOptionsCount, questionWant: replytext.ErrOptionsCount},
		{name: "eleven options with an empty and a repeated one", q: single(elevenWithEmptyAndRepeat...), given: "Z", want: replytext.ErrOptionsCount, questionWant: replytext.ErrOptionsCount},

		{name: "an empty option first, then a repeat", q: single("", "A", "A"), given: "Z", want: replytext.ErrOptionEmpty, questionWant: replytext.ErrOptionEmpty},
		// The empty option comes after the repeat: every option is checked
		// for being empty before any two are compared.
		{name: "a repeat first, then an empty option", q: single("A", "A", ""), given: "Z", want: replytext.ErrOptionEmpty, questionWant: replytext.ErrOptionEmpty},
		{name: "two empty options", q: single("", ""), given: "", want: replytext.ErrOptionEmpty, questionWant: replytext.ErrOptionEmpty},

		{name: "a repeated option and an answer not among them", q: single("A", "B", "A"), given: "Z", want: replytext.ErrOptionsNotDistinct, questionWant: replytext.ErrOptionsNotDistinct},
		{name: "a repeated option answered", q: single("A", "B", "A"), given: "A", want: replytext.ErrOptionsNotDistinct, questionWant: replytext.ErrOptionsNotDistinct},
		{name: "a repeated option that is not first", q: single("A", "B", "C", "B"), given: "C", want: replytext.ErrOptionsNotDistinct, questionWant: replytext.ErrOptionsNotDistinct},

		{name: "single: an empty answer", q: single("A", "B"), given: "", want: replytext.ErrAnswerNotAnOption},
		{name: "single: the answer with white space around it", q: single("A", "B"), given: " A", want: replytext.ErrAnswerNotAnOption},
		{name: "single: two options joined", q: single("A", "B"), given: "AB", want: replytext.ErrAnswerNotAnOption},

		{name: "open with options and an empty answer", q: open("A"), given: "", want: replytext.ErrOpenHasOptions, questionWant: replytext.ErrOpenHasOptions},
		{name: "open with options and a white-space answer", q: open("A"), given: " \t", want: replytext.ErrOpenHasOptions, questionWant: replytext.ErrOpenHasOptions},
		{name: "open with one empty option", q: open(""), given: "x", want: replytext.ErrOpenHasOptions, questionWant: replytext.ErrOpenHasOptions},
		{name: "open with eleven options", q: open(eleven...), given: "x", want: replytext.ErrOpenHasOptions, questionWant: replytext.ErrOpenHasOptions},

		{name: "open: an empty answer, nil options", q: open(), given: "", want: replytext.ErrAnswerEmpty},
		{name: "open: an empty answer, empty options", q: open([]string{}...), given: "\u3000\u2028\r\n", want: replytext.ErrAnswerEmpty},
	}
	checkRefusals(t, cases)
}

// The type is compared byte for byte, like everything else: no case folding,
// no trimming, and the database's name of a kind is not the line's.
func TestTheTypeIsExactlySingleOrOpen(t *testing.T) {
	var cases []refusal
	for _, typ := range []string{"Single", "SINGLE", " single", "single ", "Open", "open\n", "single_choice", "open_ended", "reply", "\u017fingle"} {
		cases = append(cases, refusal{name: fmt.Sprintf("type %q", typ), q: replytext.Question{Type: typ, Options: []string{"A"}}, given: "A", want: replytext.ErrType, questionWant: replytext.ErrType})
	}
	checkRefusals(t, cases)
}

func TestOneToTenOptionsAreAccepted(t *testing.T) {
	for n := 1; n <= 10; n++ {
		options := numbered(n)
		q := single(options...)
		if err := replytext.CheckQuestion(q); err != nil {
			t.Errorf("%d options: CheckQuestion = %v", n, err)
		}
		for _, given := range options {
			if answer, err := replytext.CanonicalAnswer(q, given); err != nil || answer != given {
				t.Errorf("%d options, answer %q: got %q, %v", n, given, answer, err)
			}
		}
	}
}

// invalidUTF8 are byte strings that are not UTF-8: a byte that never starts
// a character, a multi-byte sequence cut short, a surrogate written in UTF-8
// (what a lone JavaScript surrogate becomes when written naively), an
// overlong encoding and a code point above U+10FFFF.
var invalidUTF8 = []string{"\xff", "\xe4\xbd", "\xed\xa0\x80", "\xc0\xaf", "\xf4\x90\x80\x80"}

// Spec 3.3: a string that is not valid Unicode is refused before anything
// else, never replaced with U+FFFD and hashed. The vectors are JSON and
// cannot hold such a string, so these cases are written here.
func TestAStringThatIsNotUTF8IsRefusedInEveryField(t *testing.T) {
	var cases []refusal
	for _, bad := range invalidUTF8 {
		name := func(field string) string { return fmt.Sprintf("%q in %s", bad, field) }
		withTitle := single("A", "B")
		withTitle.Title = "T" + bad
		withDescription := single("A", "B")
		withDescription.Description = bad + "D"
		cases = append(cases,
			refusal{name: name("the title"), q: withTitle, given: "A", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
			refusal{name: name("the description"), q: withDescription, given: "A", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
			refusal{name: name("the type"), q: replytext.Question{Title: "T", Type: "single" + bad, Options: []string{"A"}}, given: "A", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
			refusal{name: name("an option not answered"), q: single("A", "B"+bad), given: "A", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
			refusal{name: name("the option answered"), q: single("A", bad), given: bad, want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
			refusal{name: name("a single-choice answer"), q: single("A", "B"), given: "A" + bad, want: replytext.ErrNotUnicode},
			refusal{name: name("an open answer"), q: open(), given: "x" + bad + "y", want: replytext.ErrNotUnicode},
			refusal{name: name("the white space around an open answer"), q: open(), given: " " + bad + " x", want: replytext.ErrNotUnicode},
			refusal{name: name("an open answer that is nothing else"), q: open(), given: bad, want: replytext.ErrNotUnicode},
			refusal{name: name("an option of an open question"), q: open(bad), given: "x", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
		)
	}
	checkRefusals(t, cases)
}

// Unicode is checked first, so a string that is not UTF-8 is the reason even
// where every other rule is broken too. CheckQuestion does not see the
// answer, so where only the answer is not UTF-8 it names the question's own
// first fault.
func TestAStringThatIsNotUTF8ComesBeforeEveryOtherReason(t *testing.T) {
	bad := "\xed\xa0\x80"
	cases := []refusal{
		{name: "and an unknown type", q: replytext.Question{Title: bad, Type: "nope", Options: []string{"A", "A"}}, given: "Z", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
		{name: "in the answer, and an unknown type", q: replytext.Question{Type: "nope"}, given: bad, want: replytext.ErrNotUnicode, questionWant: replytext.ErrType},
		{name: "in the answer, and no options", q: single(), given: bad, want: replytext.ErrNotUnicode, questionWant: replytext.ErrOptionsCount},
		{name: "in the description, and eleven options", q: replytext.Question{Description: bad, Type: replytext.TypeSingle, Options: numbered(11)}, given: "o1", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
		{name: "in the answer, and an empty option", q: single("A", ""), given: bad, want: replytext.ErrNotUnicode, questionWant: replytext.ErrOptionEmpty},
		{name: "in the last option, and an empty one before it", q: single("", "A", bad), given: "A", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
		{name: "in the answer, and a repeated option", q: single("A", "A"), given: bad, want: replytext.ErrNotUnicode, questionWant: replytext.ErrOptionsNotDistinct},
		{name: "in the answer, and an open question with options", q: open("A"), given: bad, want: replytext.ErrNotUnicode, questionWant: replytext.ErrOpenHasOptions},
		{name: "in the title, and an empty open answer", q: replytext.Question{Title: bad, Type: replytext.TypeOpen}, given: "", want: replytext.ErrNotUnicode, questionWant: replytext.ErrNotUnicode},
	}
	checkRefusals(t, cases)
}

// U+FFFD itself is a valid character: only bytes that are not UTF-8 are
// refused, so the check must not be "contains U+FFFD".
func TestTheReplacementCharacterItselfIsAccepted(t *testing.T) {
	q := single("\ufffd", "B")
	q.Title = "\ufffd"
	line, err := replytext.AnswerLine(q, "\ufffd")
	want := `{"v":"koinvote-answer-v2","title":"` + "\ufffd" + `","description":"","type":"single","options":["` + "\ufffd" + `","B"],"answer":"` + "\ufffd" + `"}`
	if err != nil || line != want {
		t.Errorf("got %q, %v; want %q", line, err, want)
	}
	if !strings.Contains(line, "\ufffd") {
		t.Errorf("U+FFFD was written as something else: %q", line)
	}
}
