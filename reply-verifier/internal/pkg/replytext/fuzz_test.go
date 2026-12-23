package replytext_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"koinvote/internal/pkg/replytext"
)

// optionSeparator splits the fuzzer's one options string into options. The
// fuzzer cannot pass a []string; no vector option holds this byte.
const optionSeparator = "\x1e"

func fuzzOptions(joined string, none bool) []string {
	if none {
		return nil
	}
	return strings.Split(joined, optionSeparator)
}

// For any input, AnswerLine does not panic. When it gives a line, the line
// is UTF-8, reads back as JSON to the six values it was made of, and agrees
// with CanonicalAnswer, AnswerHash and CheckQuestion. When it refuses, the
// reason is one of spec 3.3's and every function refuses for it.
func FuzzAnswerLine(f *testing.F) {
	v := loadVectors(f)
	for _, c := range v.Valid {
		q := c.Question
		if strings.Contains(strings.Join(q.Options, ""), optionSeparator) {
			f.Fatalf("%s: an option holds the fuzz separator", c.Name)
		}
		f.Add(q.Title, q.Description, q.Type, strings.Join(q.Options, optionSeparator), len(q.Options) == 0, c.Given)
	}
	for _, c := range v.Invalid {
		q := c.Question
		f.Add(q.Title, q.Description, q.Type, strings.Join(q.Options, optionSeparator), len(q.Options) == 0, c.Given)
	}
	f.Add("T\xff", "", "single", "A", false, "A")
	f.Add("T", "", "open", "", true, " \xed\xa0\x80 ")

	f.Fuzz(func(t *testing.T, title, description, typ, joined string, none bool, given string) {
		q := replytext.Question{Title: title, Description: description, Type: typ, Options: fuzzOptions(joined, none)}
		before := slices.Clone(q.Options)

		line, lineErr := replytext.AnswerLine(q, given)
		hash, hashErr := replytext.AnswerHash(q, given)
		answer, answerErr := replytext.CanonicalAnswer(q, given)
		questionErr := replytext.CheckQuestion(q)

		if !slices.Equal(q.Options, before) {
			t.Fatalf("the options changed from %q to %q", before, q.Options)
		}

		if lineErr != nil {
			reason := -1
			for i, r := range allReasons {
				if errors.Is(lineErr, r) {
					reason = i
					break
				}
			}
			if reason < 0 {
				t.Fatalf("AnswerLine refused with %v, not a reason of spec 3.3", lineErr)
			}
			if line != "" || hash != "" || answer != "" {
				t.Fatalf("refused, but returned %q, %q, %q", line, hash, answer)
			}
			if !errors.Is(hashErr, allReasons[reason]) || !errors.Is(answerErr, allReasons[reason]) {
				t.Fatalf("AnswerLine: %v; AnswerHash: %v; CanonicalAnswer: %v", lineErr, hashErr, answerErr)
			}
			// The question's own reasons are the same with or without an
			// answer; a reason that is about the answer leaves the question
			// fine. Unicode comes first either way, so a question refused for
			// any reason can still have its answer refused as not UTF-8.
			switch r := allReasons[reason]; r {
			case replytext.ErrAnswerNotAnOption, replytext.ErrAnswerEmpty:
				if questionErr != nil {
					t.Fatalf("AnswerLine: %v, but CheckQuestion: %v", lineErr, questionErr)
				}
			case replytext.ErrNotUnicode:
			default:
				if !errors.Is(questionErr, r) {
					t.Fatalf("AnswerLine: %v, but CheckQuestion: %v", lineErr, questionErr)
				}
			}
			return
		}

		if hashErr != nil || answerErr != nil || questionErr != nil {
			t.Fatalf("AnswerLine gave a line, but AnswerHash: %v; CanonicalAnswer: %v; CheckQuestion: %v", hashErr, answerErr, questionErr)
		}
		if !utf8.ValidString(line) {
			t.Fatalf("the line is not UTF-8: %q", line)
		}
		if hash != sha256Hex(line) {
			t.Fatalf("AnswerHash = %s, SHA-256 of the line = %s", hash, sha256Hex(line))
		}
		d := decodeLine(t, line)
		if strings.Join(d.keys, ",") != "v,title,description,type,options,answer" {
			t.Fatalf("the keys are %q", d.keys)
		}
		if d.v != replytext.AnswerVersion || d.title != title || d.description != description || d.typ != typ || d.answer != answer {
			t.Fatalf("the line %q reads back as %+v", line, d)
		}
		if len(d.options) != len(q.Options) || !slices.Equal(d.options, append([]string{}, q.Options...)) {
			t.Fatalf("the options %q read back as %q", q.Options, d.options)
		}
		switch typ {
		case replytext.TypeSingle:
			if answer != given || !slices.Contains(q.Options, given) {
				t.Fatalf("single: answer %q for %q given, options %q", answer, given, q.Options)
			}
		case replytext.TypeOpen:
			if answer != strings.TrimSpace(given) || answer == "" || len(q.Options) != 0 {
				t.Fatalf("open: answer %q for %q given, options %q", answer, given, q.Options)
			}
		default:
			t.Fatalf("a line for type %q", typ)
		}
	})
}

// For any input, ParsePlaintext does not panic, refuses with an empty
// result, and reads only what writes back to the input. A string that is a
// v2 plaintext by spec 2.1 is always read.
func FuzzParsePlaintext(f *testing.F) {
	v := loadVectors(f)
	for _, c := range v.Plaintexts {
		f.Add(c.Plaintext)
	}
	for _, c := range v.NotReply {
		f.Add(c.Plaintext)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, ok := replytext.ParsePlaintext(s)
		if !ok {
			if p != (replytext.Plaintext{}) {
				t.Fatalf("%q refused, but with fields %+v", s, p)
			}
			if v2Plaintext.MatchString(s) {
				t.Fatalf("%q is a v2 plaintext by spec 2.1 but is refused", s)
			}
			return
		}
		checkReadBack(t, s, p)
	})
}
