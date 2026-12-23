package replytext_test

import (
	"errors"
	"strings"
	"testing"

	"koinvote/internal/pkg/replytext"
)

// Every refusal of CheckCanonicalLine names its reason, for errors.Is, so
// that a verifier can say why a line is not the canonical one without
// reading the error's text: one reason for each code of the vectors'
// not-canonical lines (spec 7, step 2).

// lineReasonsByCode maps the codes of the vectors' not-canonical lines to
// the package's errors.
var lineReasonsByCode = map[string]error{
	"NOT_JSON":             replytext.ErrLineNotJSON,
	"FIELDS":               replytext.ErrLineFields,
	"VALUE_TYPE":           replytext.ErrLineValueType,
	"VERSION":              replytext.ErrLineVersion,
	"ANSWER_NOT_TRIMMED":   replytext.ErrAnswerNotTrimmed,
	"NOT_AS_WRITTEN":       replytext.ErrLineNotAsWritten,
	"NOT_UNICODE":          replytext.ErrNotUnicode,
	"TYPE":                 replytext.ErrType,
	"OPTIONS_COUNT":        replytext.ErrOptionsCount,
	"OPTION_EMPTY":         replytext.ErrOptionEmpty,
	"OPTIONS_NOT_DISTINCT": replytext.ErrOptionsNotDistinct,
	"ANSWER_NOT_AN_OPTION": replytext.ErrAnswerNotAnOption,
	"OPEN_HAS_OPTIONS":     replytext.ErrOpenHasOptions,
	"ANSWER_EMPTY":         replytext.ErrAnswerEmpty,
}

// lineReasonsOf are the codes of the reasons err matches.
func lineReasonsOf(err error) []string {
	var out []string
	for code, reason := range lineReasonsByCode {
		if errors.Is(err, reason) {
			out = append(out, code)
		}
	}
	return out
}

// checkLineReason fails unless err is a refusal of CheckCanonicalLine for
// the reason of code and for no other.
func checkLineReason(t *testing.T, what, line string, err error, code string) {
	t.Helper()
	if !errors.Is(err, replytext.ErrNotCanonical) {
		t.Errorf("%s: %q: error %v, want ErrNotCanonical", what, line, err)
		return
	}
	got := lineReasonsOf(err)
	if len(got) != 1 || got[0] != code {
		t.Errorf("%s: %q: error %v names %v, want exactly %s", what, line, err, got, code)
	}
}

// The reasons are fourteen distinct errors, none of them nil and none
// matching another: a nil reason would pass every test expecting it.
func TestEveryLineReasonIsItsOwnError(t *testing.T) {
	if len(lineReasonsByCode) != 14 {
		t.Fatalf("%d reasons, want 14", len(lineReasonsByCode))
	}
	for a, ea := range lineReasonsByCode {
		if ea == nil {
			t.Fatalf("%s is nil", a)
		}
		if errors.Is(ea, replytext.ErrNotCanonical) {
			t.Errorf("%s matches ErrNotCanonical by itself", a)
		}
		for b, eb := range lineReasonsByCode {
			if a != b && errors.Is(ea, eb) {
				t.Errorf("%s matches %s", a, b)
			}
		}
	}
}

// Every not-canonical vector is refused for the reason its code names, and
// for that one alone.
func TestCheckCanonicalLineNamesTheReasonOfEveryVector(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range loadNotCanonical(t) {
		if _, ok := lineReasonsByCode[c.Error]; !ok {
			t.Fatalf("%s: unknown code %q", c.Name, c.Error)
		}
		seen[c.Error] = true
		_, _, err := replytext.CheckCanonicalLine(c.Line)
		checkLineReason(t, c.Name, c.Line, err, c.Error)
	}
	if len(seen) != len(lineReasonsByCode) {
		t.Errorf("the vectors use %d of the %d codes", len(seen), len(lineReasonsByCode))
	}
}

// Lines made by hand at the edges of each reason. Where a case is close to
// a vector, it is given the vector's code: an array or a string at the top
// is a JSON value of the wrong shape (FIELDS, as the array vector is), while
// anything that is not one JSON value at all is NOT_JSON; white space
// between or around the tokens is valid JSON written otherwise
// (NOT_AS_WRITTEN, as the vectors' spaces and final line break are).
func TestCheckCanonicalLineNamesTheReasonOfEachEdge(t *testing.T) {
	const (
		head = `{"v":"koinvote-answer-v2",`
		rest = `"title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`
	)
	base := head + rest
	open := func(answer string) string {
		return head + `"title":"T","description":"","type":"open","options":[],"answer":` + answer + `}`
	}
	cases := []struct{ name, line, code string }{
		// Not one JSON value.
		{"empty", "", "NOT_JSON"},
		{"white space only", "   ", "NOT_JSON"},
		{"a line break only", "\n", "NOT_JSON"},
		{"an object then text", base + " x", "NOT_JSON"},
		{"an object then another", base + base, "NOT_JSON"},
		{"an object then a comma", base + ",", "NOT_JSON"},
		{"cut short", base[:len(base)-1], "NOT_JSON"},
		{"an open brace only", "{", "NOT_JSON"},
		{"a byte order mark", "\ufeff" + base, "NOT_JSON"},
		{"a trailing comma in the object", strings.TrimSuffix(base, "}") + ",}", "NOT_JSON"},
		{"a raw tab inside a string", head + "\"title\":\"a\tb\"," + `"description":"","type":"single","options":["A","B"],"answer":"A"}`, "NOT_JSON"},
		{"an unknown escape", head + `"title":"a\qb","description":"","type":"single","options":["A","B"],"answer":"A"}`, "NOT_JSON"},
		{"a key without quotes", `{v:"koinvote-answer-v2",` + rest, "NOT_JSON"},
		{"single quotes", strings.ReplaceAll(base, `"`, `'`), "NOT_JSON"},

		// A JSON value, not of the six fields in order.
		{"an empty object", "{}", "FIELDS"},
		{"an array at the top", "[" + base + "]", "FIELDS"},
		{"an empty array", "[]", "FIELDS"},
		{"a string at the top", `"x"`, "FIELDS"},
		{"a repeated key", head + `"title":"T",` + rest, "FIELDS"},
		{"a key in another case", head + `"Title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`, "FIELDS"},
		{"an extra field", strings.TrimSuffix(base, "}") + `,"note":""}`, "FIELDS"},
		{"a field missing", head + `"title":"T","type":"single","options":["A","B"],"answer":"A"}`, "FIELDS"},
		{"two fields swapped", head + `"description":"","title":"T","type":"single","options":["A","B"],"answer":"A"}`, "FIELDS"},
		{"no v", `{` + rest, "FIELDS"},

		// A value of the wrong type.
		{"a null title", head + `"title":null,"description":"","type":"single","options":["A","B"],"answer":"A"}`, "VALUE_TYPE"},
		{"a number for the answer", head + `"title":"T","description":"","type":"single","options":["A","B"],"answer":1}`, "VALUE_TYPE"},
		{"a boolean description", head + `"title":"T","description":false,"type":"single","options":["A","B"],"answer":"A"}`, "VALUE_TYPE"},
		{"an object for the title", head + `"title":{"t":"T"},"description":"","type":"single","options":["A","B"],"answer":"A"}`, "VALUE_TYPE"},
		{"a nested array of options", head + `"title":"T","description":"","type":"single","options":[["A"],"B"],"answer":"A"}`, "VALUE_TYPE"},
		{"options a string", head + `"title":"T","description":"","type":"single","options":"A","answer":"A"}`, "VALUE_TYPE"},
		{"null options", head + `"title":"T","description":"","type":"open","options":null,"answer":"x"}`, "VALUE_TYPE"},
		{"v a number", `{"v":2,` + rest, "VALUE_TYPE"},

		// Another version.
		{"another version", `{"v":"koinvote-answer-v1",` + rest, "VERSION"},
		{"the version in upper case", `{"v":"Koinvote-answer-v2",` + rest, "VERSION"},
		{"an empty version", `{"v":"",` + rest, "VERSION"},
		{"the version with a space", `{"v":"koinvote-answer-v2 ",` + rest, "VERSION"},

		// An open answer not trimmed.
		{"a space before the answer", open(`" x"`), "ANSWER_NOT_TRIMMED"},
		{"a space after the answer", open(`"x "`), "ANSWER_NOT_TRIMMED"},
		{"a tab around the answer", open(`"\tx\t"`), "ANSWER_NOT_TRIMMED"},
		{"an ideographic space after the answer", open("\"x\u3000\""), "ANSWER_NOT_TRIMMED"},

		// Valid JSON with the right values, not written as AnswerLine
		// writes it.
		{"a final line break", base + "\n", "NOT_AS_WRITTEN"},
		{"a final CR LF", base + "\r\n", "NOT_AS_WRITTEN"},
		{"a final space", base + " ", "NOT_AS_WRITTEN"},
		{"a leading space", " " + base, "NOT_AS_WRITTEN"},
		{"a space between keys", head + ` "title":"T","description":"","type":"single","options":["A","B"],"answer":"A"}`, "NOT_AS_WRITTEN"},
		{"a tab after a colon", head + "\"title\":\t\"T\"," + `"description":"","type":"single","options":["A","B"],"answer":"A"}`, "NOT_AS_WRITTEN"},
		{"a letter written as \\u0041", head + `"title":"T","description":"","type":"single","options":["A","B"],"answer":"\u0041"}`, "NOT_AS_WRITTEN"},
		{"a key written with an escape", `{"\u0076":"koinvote-answer-v2",` + rest, "NOT_AS_WRITTEN"},
		{"/ written as \\/", head + `"title":"a\/b","description":"","type":"single","options":["A","B"],"answer":"A"}`, "NOT_AS_WRITTEN"},
		{"a pair of surrogate escapes", head + `"title":"\ud83d\ude80","description":"","type":"single","options":["A","B"],"answer":"A"}`, "NOT_AS_WRITTEN"},

		// Unicode.
		{"a byte that is not UTF-8", head + "\"title\":\"\xff\"," + `"description":"","type":"single","options":["A","B"],"answer":"A"}`, "NOT_UNICODE"},
		{"a lone surrogate escape", head + `"title":"\udc00","description":"","type":"single","options":["A","B"],"answer":"A"}`, "NOT_UNICODE"},
	}
	for _, c := range cases {
		if c.line == base {
			t.Fatalf("%s: the case is the control line", c.name)
		}
		_, _, err := replytext.CheckCanonicalLine(c.line)
		checkLineReason(t, c.name, c.line, err, c.code)
	}
	if _, _, err := replytext.CheckCanonicalLine(base); err != nil {
		t.Fatalf("the control line is refused: %v", err)
	}
}

// Each valid vector is still accepted: the reasons change what a refusal
// says, not what is refused.
func TestCheckCanonicalLineStillAcceptsEveryValidVector(t *testing.T) {
	for _, c := range loadVectors(t).Valid {
		if _, _, err := replytext.CheckCanonicalLine(c.Preimage); err != nil {
			t.Errorf("%s: refused: %v (reasons %v)", c.Name, err, lineReasonsOf(err))
		}
	}
}
