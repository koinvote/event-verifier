package replytext

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"unicode/utf8"
)

// maxOptions is the most options a single-choice question may have (spec
// 3.1); the fewest is one.
const maxOptions = 10

// CheckQuestion is what spec 3.3 asks of the question alone (everything but
// the answer), in its order.
//
// The order is fixed because a refusal names its reason, and the frontend
// and the verifier must name the same one: every string is valid UTF-8, then
// the type, then for a single-choice question the number of options, no
// empty option and no two options alike; for an open question, no options.
// Each rule looks at every option before the next rule is tried, so
// ["A","A",""] is refused for its empty option, not for the repeat.
func CheckQuestion(q Question) error {
	if err := checkQuestionUnicode(q); err != nil {
		return err
	}
	return checkQuestionRules(q)
}

// checkQuestionUnicode refuses a question any of whose strings, the type
// included, is not valid UTF-8. Such a string is never replaced with U+FFFD
// and hashed: browsers and other languages would replace it differently.
func checkQuestionUnicode(q Question) error {
	if !utf8.ValidString(q.Title) {
		return fmt.Errorf("%w (title)", ErrNotUnicode)
	}
	if !utf8.ValidString(q.Description) {
		return fmt.Errorf("%w (description)", ErrNotUnicode)
	}
	if !utf8.ValidString(q.Type) {
		return fmt.Errorf("%w (type)", ErrNotUnicode)
	}
	for i, o := range q.Options {
		if !utf8.ValidString(o) {
			return fmt.Errorf("%w (option %d)", ErrNotUnicode, i+1)
		}
	}
	return nil
}

// checkQuestionRules is spec 3.3 after the Unicode check, for the question
// alone. Everything is compared byte for byte: no case folding, no trimming,
// no Unicode normalisation.
func checkQuestionRules(q Question) error {
	switch q.Type {
	case TypeSingle:
		if n := len(q.Options); n < 1 || n > maxOptions {
			return fmt.Errorf("%w (%d)", ErrOptionsCount, n)
		}
		for i, o := range q.Options {
			if o == "" {
				return fmt.Errorf("%w (option %d)", ErrOptionEmpty, i+1)
			}
		}
		seen := make(map[string]int, len(q.Options))
		for i, o := range q.Options {
			if j, ok := seen[o]; ok {
				return fmt.Errorf("%w (options %d and %d)", ErrOptionsNotDistinct, j+1, i+1)
			}
			seen[o] = i
		}
		return nil
	case TypeOpen:
		if len(q.Options) != 0 {
			return fmt.Errorf("%w (%d)", ErrOpenHasOptions, len(q.Options))
		}
		return nil
	default:
		return fmt.Errorf("%w (%q)", ErrType, q.Type)
	}
}

// CanonicalAnswer is the answer as it is hashed: for a single-choice question
// given itself, which must be one of the options; for an open one given
// without its outer white space. The checks run in the order of spec 3.3.
//
// The Unicode check covers the answer as well as the question and comes
// before every other rule. For an open answer it is made on the whole input,
// before trimming, so bad bytes in the white space around it are refused too.
func CanonicalAnswer(q Question, given string) (string, error) {
	if err := checkQuestionUnicode(q); err != nil {
		return "", err
	}
	if !utf8.ValidString(given) {
		return "", fmt.Errorf("%w (answer)", ErrNotUnicode)
	}
	if err := checkQuestionRules(q); err != nil {
		return "", err
	}
	if q.Type == TypeSingle {
		for _, o := range q.Options {
			if o == given {
				return given, nil
			}
		}
		return "", ErrAnswerNotAnOption
	}
	answer := TrimSpace(given)
	if answer == "" {
		return "", ErrAnswerEmpty
	}
	return answer, nil
}

// AnswerLine is the line of spec 3 for the question and the answer given (the
// option's text, or the content as typed).
//
// The line is the six fields v, title, description, type, options and answer
// in that order, with no white space between the punctuation and no final
// line break. Options nil and options empty both write as []. Strings are
// written by writeString (spec 3.2), never by encoding/json.
func AnswerLine(q Question, given string) (string, error) {
	answer, err := CanonicalAnswer(q, given)
	if err != nil {
		return "", err
	}
	n := len(AnswerVersion) + len(q.Title) + len(q.Description) + len(q.Type) + len(answer) + 80
	for _, o := range q.Options {
		n += len(o) + 3
	}
	b := make([]byte, 0, n)
	b = append(b, `{"v":`...)
	b = writeString(b, AnswerVersion)
	b = append(b, `,"title":`...)
	b = writeString(b, q.Title)
	b = append(b, `,"description":`...)
	b = writeString(b, q.Description)
	b = append(b, `,"type":`...)
	b = writeString(b, q.Type)
	b = append(b, `,"options":[`...)
	for i, o := range q.Options {
		if i > 0 {
			b = append(b, ',')
		}
		b = writeString(b, o)
	}
	b = append(b, `],"answer":`...)
	b = writeString(b, answer)
	b = append(b, '}')
	return string(b), nil
}

// AnswerHash is the 64 lower-case hex digits of SHA-256(AnswerLine).
func AnswerHash(q Question, given string) (string, error) {
	line, err := AnswerLine(q, given)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(line))
	return hex.EncodeToString(sum[:]), nil
}

// writeString appends s as a quoted string by the table of spec 3.2, which is
// how ECMAScript's JSON.stringify writes a string (and RFC 8785 section
// 3.2.2.2): " and \ are escaped, U+0008, U+0009, U+000A, U+000C and U+000D
// get their short escapes, the rest of U+0000 to U+001F become \u00xx in
// lower-case hex, and every other character, including / < > &, U+007F,
// U+2028, U+2029 and all non-ASCII text, is written as itself. This table
// must never change: replies signed with it cannot be signed again.
//
// s must be valid UTF-8 (the callers check). Working byte by byte is then
// exact, because the bytes that are escaped are all below 0x80 and never
// occur inside a multi-byte UTF-8 sequence.
func writeString(b []byte, s string) []byte {
	const hexDigits = "0123456789abcdef"
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b = append(b, '\\', '"')
		case '\\':
			b = append(b, '\\', '\\')
		case '\b':
			b = append(b, '\\', 'b')
		case '\t':
			b = append(b, '\\', 't')
		case '\n':
			b = append(b, '\\', 'n')
		case '\f':
			b = append(b, '\\', 'f')
		case '\r':
			b = append(b, '\\', 'r')
		default:
			if c < 0x20 {
				b = append(b, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			} else {
				b = append(b, c)
			}
		}
	}
	return append(b, '"')
}
