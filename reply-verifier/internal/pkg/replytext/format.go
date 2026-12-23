package replytext

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrPlaintextValue is what every refusal of FormatPlaintextV2 wraps: one
// of the four values is not what ParsePlaintext reads in its place.
var ErrPlaintextValue = errors.New("replytext: a value that a v2 plaintext cannot carry")

// FormatPlaintextV2 is the v2 reply plaintext for its four values:
//
//	koinvote.com | type:reply | answer:SHA256(<h>) | event_id:<e> | ts:<t> | nonce:<n>
//
// Each value is held to what ParsePlaintext reads there (spec 2.1), so what
// this writes always reads back as the same four values; a value that is not
// is an error and nothing is written. The account part is not written here.
//
// The total length is not checked: spec 2.1 allows values that together
// exceed what a hardware wallet signs, so keeping the plaintext within that
// is up to whoever chooses the event id and the nonce.
func FormatPlaintextV2(answerSHA256, eventID, timestamp, nonce string) (string, error) {
	switch {
	case !isLowerHex64(answerSHA256):
		return "", fmt.Errorf("%w (the answer hash is not 64 lower-case hex digits)", ErrPlaintextValue)
	case !isEventID(eventID):
		return "", fmt.Errorf("%w (the event id is not 1 to 64 of [0-9A-Za-z_-])", ErrPlaintextValue)
	case !isTimestamp(timestamp):
		return "", fmt.Errorf("%w (the time is not 1 to 18 digits without a leading zero)", ErrPlaintextValue)
	case !isNonce(nonce):
		return "", fmt.Errorf("%w (the nonce is not 1 to 32 of [0-9A-Za-z])", ErrPlaintextValue)
	}
	s := "koinvote.com" + partSeparator +
		"type:reply" + partSeparator +
		"answer:SHA256(" + answerSHA256 + ")" + partSeparator +
		"event_id:" + eventID + partSeparator +
		"ts:" + timestamp + partSeparator +
		"nonce:" + nonce
	// The checks above are ParsePlaintext's own, so this cannot fail; it is
	// here so that the writer and the reader can never drift apart unnoticed.
	if p, ok := ParsePlaintext(s); !ok || p.Format != 2 || p.AnswerSHA256 != answerSHA256 ||
		p.EventID != eventID || p.Timestamp != timestamp || p.Nonce != nonce || p.Account != "" {
		return "", fmt.Errorf("%w (it does not read back)", ErrPlaintextValue)
	}
	return s, nil
}

// Unix is the time the plaintext names, in seconds. For a v2 plaintext it is
// Timestamp as a number (always valid: at most 18 digits). For a v1 plaintext
// Timestamp is only known not to be empty, so ok is false unless it is a
// positive decimal number that fits an int64.
//
// The number is taken as written in both formats: no rule turns a large one
// into seconds from milliseconds. A zero Plaintext names no time.
func (p Plaintext) Unix() (seconds int64, ok bool) {
	if p.Format != 1 && p.Format != 2 {
		return 0, false
	}
	// [1-9][0-9]*: no sign, no leading zero, no space, ASCII digits only
	// (strconv alone would take "+5" and "0012").
	s := p.Timestamp
	if s == "" || s[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false // more than an int64 holds
	}
	return n, true
}

// ErrNotCanonical is what every refusal of CheckCanonicalLine wraps.
var ErrNotCanonical = errors.New("replytext: not a line AnswerLine writes")

// Why a line is not canonical, besides the rules of spec 3.3 and
// ErrNotUnicode: each refusal of CheckCanonicalLine wraps ErrNotCanonical
// and exactly one reason. Compared with errors.Is.
var (
	ErrLineNotJSON      = errors.New("replytext: the line is not one JSON value")
	ErrLineFields       = errors.New("replytext: the line does not have the six fields in order")
	ErrLineValueType    = errors.New("replytext: a value of the line is not a string, or options not an array of strings")
	ErrLineVersion      = errors.New("replytext: the line's v is not " + AnswerVersion)
	ErrAnswerNotTrimmed = errors.New("replytext: the open answer has outer white space")
	ErrLineNotAsWritten = errors.New("replytext: the line is not written as AnswerLine writes it")
)

// The six fields of a line, in the one order AnswerLine writes them.
var lineKeys = [...]string{"v", "title", "description", "type", "options", "answer"}

// CheckCanonicalLine reports whether line is exactly what AnswerLine writes
// for some valid question and answer (spec 7, step 2), and returns them.
//
// A line whose SHA-256 matches a plaintext is not enough: the same hash is
// only meaningful when the line is the one way of writing that question
// and answer. So the line must be one JSON object with the six fields v,
// title, description, type, options, answer, in that order, each once and
// nothing else; the five values strings and options an array of strings;
// v exactly AnswerVersion; the question and answer passing spec 3.3 (for
// an open answer, the answer already without its outer white space); and
// AnswerLine of them equal to line byte for byte.
//
// Every refusal wraps ErrNotCanonical and exactly one reason, so that a
// reader can say why without matching the error's text. A line with more
// than one fault gets the first of these that holds, in this order:
//
//  1. ErrNotUnicode: the text is not valid UTF-8, or it holds a \ud800 to
//     \udfff escape that is not half of a pair;
//  2. ErrLineNotJSON: the text is not one JSON value;
//  3. ErrLineFields: it is one, but not an object of the six fields in
//     order, each once (an array, a string or {} at the top are this too);
//  4. ErrLineValueType: a value is not a string, or options is not an array
//     of strings;
//  5. ErrLineVersion: v is not AnswerVersion;
//  6. the rule of spec 3.3 the question and answer break, in its order;
//  7. ErrAnswerNotTrimmed: an open answer with white space around it;
//  8. ErrLineNotAsWritten: everything above holds, but AnswerLine writes the
//     same values otherwise (white space between tokens, another escape of
//     the same character, a final line break).
//
// On a refusal the question and answer are the zero values.
//
// The checks for 1 come first and are made on the raw text, because
// encoding/json, which reads the line for 2 to 4, replaces a bad byte or a
// lone surrogate escape with U+FFFD without a word. Once they pass, it
// reads every string exactly. It is only used to read: the line is written
// again by AnswerLine, never by encoding/json.
func CheckCanonicalLine(line string) (q Question, answer string, err error) {
	q, answer, err = checkCanonicalLine(line)
	if err != nil {
		return Question{}, "", fmt.Errorf("%w: %w", ErrNotCanonical, err)
	}
	return q, answer, nil
}

func checkCanonicalLine(line string) (Question, string, error) {
	if !utf8.ValidString(line) {
		return Question{}, "", fmt.Errorf("%w (the line)", ErrNotUnicode)
	}
	if hasLoneSurrogateEscape(line) {
		return Question{}, "", fmt.Errorf("%w (a lone surrogate escape)", ErrNotUnicode)
	}
	if !json.Valid([]byte(line)) {
		return Question{}, "", ErrLineNotJSON
	}
	members, err := readLineObject(line)
	if err != nil {
		return Question{}, "", err
	}
	if len(members) != len(lineKeys) {
		return Question{}, "", fmt.Errorf("%w (%d fields)", ErrLineFields, len(members))
	}
	for i, m := range members {
		if m.key != lineKeys[i] {
			return Question{}, "", fmt.Errorf("%w (field %d is not %q)", ErrLineFields, i+1, lineKeys[i])
		}
	}
	for _, m := range members {
		want := lineString
		if m.key == "options" {
			want = lineStringArray
		}
		if m.kind != want {
			return Question{}, "", fmt.Errorf("%w (%s)", ErrLineValueType, m.key)
		}
	}
	if members[0].str != AnswerVersion {
		return Question{}, "", ErrLineVersion
	}
	q := Question{
		Title:       members[1].str,
		Description: members[2].str,
		Type:        members[3].str,
		Options:     members[4].array,
	}
	given := members[5].str
	answer, err := CanonicalAnswer(q, given)
	if err != nil {
		return Question{}, "", err
	}
	if answer != given {
		return Question{}, "", ErrAnswerNotTrimmed
	}
	// AnswerLine cannot fail once CanonicalAnswer has passed; were it to,
	// the line is still not one it writes.
	if written, err := AnswerLine(q, answer); err != nil || written != line {
		return Question{}, "", ErrLineNotAsWritten
	}
	return q, answer, nil
}

// hasLoneSurrogateEscape reports whether the text s holds a \ud800 to \udfff
// escape that is not a high one followed at once by a low one. Such an
// escape stands for no character: the string is not valid Unicode. A
// backslash escapes the character after it, so the second of a pair of
// backslashes is never the start of an escape.
func hasLoneSurrogateEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			continue
		}
		u, ok := hex4At(s, i+1)
		if !ok {
			i++ // \x, whatever x is
			continue
		}
		i += 5 // at the escape's last hex digit
		r := rune(u)
		if !utf16.IsSurrogate(r) {
			continue
		}
		if u >= 0xdc00 {
			return true // a low half first
		}
		// The low half must follow at once: a backslash, then u and four
		// hex digits.
		if i+1 >= len(s) || s[i+1] != '\\' {
			return true
		}
		lo, ok := hex4At(s, i+2)
		if !ok || utf16.DecodeRune(r, rune(lo)) == utf8.RuneError {
			return true
		}
		i += 6
	}
	return false
}

// hex4At reads "u" and four hex digits, in either case, at s[i:].
func hex4At(s string, i int) (uint16, bool) {
	if i+5 > len(s) || s[i] != 'u' {
		return 0, false
	}
	var u uint16
	for _, c := range []byte(s[i+1 : i+5]) {
		var d byte
		switch {
		case '0' <= c && c <= '9':
			d = c - '0'
		case 'a' <= c && c <= 'f':
			d = c - 'a' + 10
		case 'A' <= c && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		u = u<<4 | uint16(d)
	}
	return u, true
}

// What a value of the line is.
type lineValueKind int

const (
	lineOther       lineValueKind = iota // null, a number, a boolean, an object, a mixed array
	lineString                           // a string
	lineStringArray                      // an array of strings only
)

// lineMember is one field of the object a line holds.
type lineMember struct {
	key   string
	kind  lineValueKind
	str   string
	array []string
}

// readLineObject reads s, already known to be one valid JSON value with
// valid Unicode throughout, as an object: its fields in order, a repeated
// key kept twice, keys compared exactly (encoding/json's Unmarshal would
// match them regardless of case and keep the last of a repeat, so the
// object is read token by token). A value at the top that is not an object
// is ErrLineFields.
func readLineObject(s string) ([]lineMember, error) {
	dec := json.NewDecoder(strings.NewReader(s))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrLineNotJSON, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("%w (not an object)", ErrLineFields)
	}
	var members []lineMember
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w (%v)", ErrLineNotJSON, err)
		}
		key, _ := tok.(string)
		m := lineMember{key: key}
		if err := readLineValue(dec, &m); err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	return members, nil
}

// readLineValue reads the next value into m: a string, an array of strings,
// or something else, which is passed over whole.
func readLineValue(dec *json.Decoder, m *lineMember) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w (%v)", ErrLineNotJSON, err)
	}
	switch v := tok.(type) {
	case string:
		m.kind, m.str = lineString, v
		return nil
	case json.Delim:
		if v != '[' {
			m.kind = lineOther
			return skipLineValue(dec, 1)
		}
		m.kind = lineStringArray
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w (%v)", ErrLineNotJSON, err)
			}
			switch e := tok.(type) {
			case string:
				m.array = append(m.array, e)
			case json.Delim:
				m.kind = lineOther
				if err := skipLineValue(dec, 1); err != nil {
					return err
				}
			default:
				m.kind = lineOther
			}
		}
		if _, err := dec.Token(); err != nil { // the closing ]
			return fmt.Errorf("%w (%v)", ErrLineNotJSON, err)
		}
		if m.kind != lineStringArray {
			m.array = nil
		}
		return nil
	default:
		m.kind = lineOther // null, a number, a boolean
		return nil
	}
}

// skipLineValue reads tokens until depth open arrays and objects are closed.
func skipLineValue(dec *json.Decoder, depth int) error {
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w (%v)", ErrLineNotJSON, err)
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			default:
				depth--
			}
		}
	}
	return nil
}

// EventIDFits reports whether id can be the event_id of a v2 plaintext
// (spec 2.1: 1 to 64 of [0-9A-Za-z_-]).
//
// It is the rule ParsePlaintext reads event_id: by and FormatPlaintextV2
// writes it by, so an event whose id fits always has a v2 plaintext that
// reads back as itself.
func EventIDFits(id string) bool {
	return isEventID(id)
}
