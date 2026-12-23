package cli_test

// Expected texts and helpers for the second plaintext format (answer v2
// spec 2) and the Plaintext line it brings to both formats.
//
// Every expected line below is copied from answer v2 spec 2.2 to 2.4
// character for character.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"

	"koinvote/internal/pkg/replytext"
	"koinvote/internal/pkg/signature"
)

const (
	vectorsV2Path = "../internal/pkg/replytext/testdata/answer-v2-vectors.json"

	// P-V1, P-V2 and the account detail lines (spec 2.4).
	pV1    = "Plaintext: a Koinvote reply in the first format: it names the answer by the answer's own SHA-256.\n"
	pV2    = "Plaintext: a Koinvote reply in the second format: it names the answer together with the question it answers.\n"
	pLogin = "  It also asks to log in with this address (account:login).\n"
	pBind  = "  It also asks to add this address to the signer's account (account:bind).\n"

	// The hint lines under AN2-NO (spec 2.4, and 2.3 for the second).
	an2Tip     = "  Copy the line with the copy button on the reply's plaintext page, not by selecting it.\n"
	an2FileTip = "  If the line holds unusual characters, save it in a text file and run again with --preimage-file <file>.\n"

	// The question as signed, around its fields (spec 2.4).
	questionHead = "  Question, as signed:\n"
	questionTail = "  Compare these with the event page: this tool does not connect to the site.\n"

	// In place of the question when a check above failed (spec 6.1 item 1).
	notShownSignature = "  The question and answer are not shown: the signature did not verify.\n"
	notShownReceipt   = "  The question and answer are not shown: the receipt did not verify.\n"

	// The fourth prompt for a second-format plaintext (spec 2.1).
	// Asked with --answer only, and then to be answered.
	promptPreimage = "SHA-256 preimage: "

	// --preimage-file and --answer-file (spec 2.2).
	preFileEmpty   = "Preimage file: it is empty.\n"
	preFileLarge   = "Preimage file: larger than 65536 bytes.\n"
	preFileForV1   = "Preimage file: this plaintext names its answer by the answer's own SHA-256; use --answer-file.\n"
	ansFileForV2   = "Answer file: this plaintext names its answer together with the question; use --preimage-file.\n"
	usageBothFiles = "verify-reply: --preimage-file and --answer-file cannot be used together."
)

func an2OK(h string) string {
	return "Answer: matches. The SHA-256 of the preimage (" + h + ") is the one in the plaintext.\n"
}

// an2NO is AN2-NO with its two hint lines.
func an2NO(got, named string) string {
	return "Answer: does NOT match. The SHA-256 of the preimage is " + got + "; the plaintext names " + named + ".\n" + an2Tip + an2FileTip
}

func an2Form(reason string) string {
	return "Answer: the preimage is NOT in the form Koinvote writes (" + reason + ").\n"
}

// reasonOf is the {reason} of AN2-FORM (spec 2.4) for each error code of the
// vectors' not_canonical_preimages, in the order spec 2.4 lists them.
var reasonOf = map[string]string{
	"NOT_JSON":             "not one JSON object",
	"FIELDS":               "its fields are not v, title, description, type, options, answer in that order",
	"VALUE_TYPE":           "a value is not text",
	"VERSION":              "another version",
	"NOT_AS_WRITTEN":       "not written the way Koinvote writes it",
	"TYPE":                 "the type is neither single nor open",
	"OPTIONS_COUNT":        "a single-choice question needs 1 to 10 options",
	"OPTION_EMPTY":         "an option is empty",
	"OPTIONS_NOT_DISTINCT": "two options are the same",
	"ANSWER_NOT_AN_OPTION": "the answer is not one of the options",
	"OPEN_HAS_OPTIONS":     "an open question has options",
	"ANSWER_EMPTY":         "the answer is empty",
	"ANSWER_NOT_TRIMMED":   "the answer has white space around it",
	"NOT_UNICODE":          "it is not valid text",
}

// --- the vectors -------------------------------------------------------------

type v2Question struct {
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Options     []string `json:"options"`
}

func (q v2Question) question() replytext.Question {
	return replytext.Question{Title: q.Title, Description: q.Description, Type: q.Type, Options: append([]string(nil), q.Options...)}
}

type v2Valid struct {
	Name     string     `json:"name"`
	Question v2Question `json:"question"`
	Given    string     `json:"given"`
	Answer   string     `json:"answer"`
	Preimage string     `json:"preimage"`
	SHA256   string     `json:"sha256"`
}

type v2NotCanonical struct {
	Name   string `json:"name"`
	Line   string `json:"line"`
	SHA256 string `json:"sha256"`
	Error  string `json:"error"`
}

type v2VectorFile struct {
	Valid        []v2Valid        `json:"valid"`
	NotCanonical []v2NotCanonical `json:"not_canonical_preimages"`
}

func loadV2Vectors(t *testing.T) v2VectorFile {
	t.Helper()
	var f v2VectorFile
	readJSON(t, vectorsV2Path, &f)
	if len(f.Valid) != 35 || len(f.NotCanonical) != 42 {
		t.Fatalf("vectors: %d valid, %d not canonical; answer v2 spec 3 counts 35 and 42", len(f.Valid), len(f.NotCanonical))
	}
	for _, v := range f.Valid {
		if sha(v.Preimage) != v.SHA256 {
			t.Fatalf("vector %q: sha256 is not the SHA-256 of its preimage", v.Name)
		}
	}
	return f
}

// validVector returns the valid vector whose preimage holds every one of
// the characters given.
func validVector(t *testing.T, f v2VectorFile, holding ...string) v2Valid {
	t.Helper()
next:
	for _, v := range f.Valid {
		for _, c := range holding {
			if !strings.Contains(v.Preimage, c) {
				continue next
			}
		}
		return v
	}
	t.Fatalf("no valid vector holds %q", holding)
	return v2Valid{}
}

// --- replies made here ---------------------------------------------------------

// signedReply signs plaintext with testReplyKey (P2WPKH, BIP-137).
func signedReply(t *testing.T, plaintext string) reply {
	t.Helper()
	key := testReplyKey()
	a, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(key.PubKey().SerializeCompressed()), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	r := reply{a.EncodeAddress(), plaintext, signBIP137Segwit(key, plaintext)}
	if ok, err := signature.VerifyBitcoinSignature(mainnetConfig, r.address, r.plaintext, r.signature); !ok || err != nil {
		t.Fatalf("the reply made here does not verify: %v", err)
	}
	return r
}

// v2Plaintext is a second-format plaintext naming answerSHA256, as the
// backend writes it (replytext.FormatPlaintextV2), with an account part when
// account is not empty.
func v2Plaintext(t *testing.T, answerSHA256, account string) string {
	t.Helper()
	p, err := replytext.FormatPlaintextV2(answerSHA256, "01JRVTESTV2000000000000001", "1765065600", "Rv7TeSt9V2")
	if err != nil {
		t.Fatal(err)
	}
	if account != "" {
		p += " | account:" + account
	}
	return p
}

// v1Plaintext is a first-format plaintext naming answerSHA256.
func v1Plaintext(kind, answerSHA256, account string) string {
	p := "koinvote.com | type:" + kind + " | SHA256(" + answerSHA256 + ") | 01JRVTESTV1ACCOUNT00000001 | 1765065600 | Rv7TeSt9V1"
	if account != "" {
		p += " | account:" + account
	}
	return p
}

// v2Reply is a signed second-format reply whose plaintext names the SHA-256
// of line.
func v2Reply(t *testing.T, line, account string) reply {
	t.Helper()
	return signedReply(t, v2Plaintext(t, sha(line), account))
}

// answerLine is replytext's line for q and the answer given.
func answerLine(t *testing.T, q replytext.Question, given string) string {
	t.Helper()
	line, err := replytext.AnswerLine(q, given)
	if err != nil {
		t.Fatalf("AnswerLine(%+v, %q): %v", q, given, err)
	}
	return line
}

// --- the question as printed (spec 2.4, 6.1) ---------------------------------

// hiddenRune reports whether the tool writes r as \u{X} wherever it is in a
// value: spec 2.4's list (U+007F to U+009F, U+00AD, U+061C, U+180E, U+200B
// to U+200F, U+2028 to U+202E, U+2060 to U+2069, U+FEFF, U+FFF9 to U+FFFB,
// and every Cf, Zl, Zp, Co and Cn character) and spec 6.1 item 4's (every Zs
// character but U+0020, U+2800, and the Other_Default_Ignorable_Code_Point
// and Variation_Selector characters).
func hiddenRune(r rune) bool {
	switch {
	case r >= 0x7f && r <= 0x9f, r == 0xad, r == 0x61c, r == 0x180e,
		r >= 0x200b && r <= 0x200f, r >= 0x2028 && r <= 0x202e,
		r >= 0x2060 && r <= 0x2069, r == 0xfeff, r >= 0xfff9 && r <= 0xfffb,
		r == 0x2800, r == 0x1d159, r == 0xfffc: // the last two: spec 6.6
		return true
	case r != ' ' && unicode.Is(unicode.Zs, r):
		return true
	}
	// Go's unicode package has a table for Cn (unassigned) from Go 1.26,
	// the version go.mod asks for.
	return unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cn,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

func isMark(r rune) bool { return unicode.In(r, unicode.Mn, unicode.Me, unicode.Mc) }

// shownValue is a value as spec 2.4 and 6.1 item 4 show it: in quotes and
// escaped exactly as the line writes it (answer v2 spec 3.2, which is what
// json.Marshal does to these characters apart from < > & U+2028 U+2029),
// then written as \u{X}, upper-case hex without leading zeros: each hidden
// character; U+0020 at the start or the end of the value or next to
// another U+0020; and a combining mark that starts the value.
func shownValue(t *testing.T, s string) string {
	t.Helper()
	rs := []rune(s)
	var b strings.Builder
	b.WriteByte('"')
	for i, r := range rs {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r == ' ' && (i == 0 || i == len(rs)-1 || rs[i-1] == ' ' || rs[i+1] == ' '),
			hiddenRune(r), i == 0 && isMark(r):
			fmt.Fprintf(&b, `\u{%X}`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	// The escaping of the line itself, checked against encoding/json for
	// the characters both write the same way.
	plain := !strings.ContainsAny(s, "<>&\u2028\u2029") && !strings.ContainsFunc(s, hiddenRune) &&
		!strings.HasPrefix(s, " ") && !strings.HasSuffix(s, " ") && !strings.Contains(s, "  ") &&
		(len(rs) == 0 || !isMark(rs[0]))
	if plain {
		j, err := json.Marshal(s)
		if err != nil || string(j) != b.String() {
			t.Fatalf("shownValue(%q) = %s; encoding/json writes %s", s, b.String(), j)
		}
	}
	return b.String()
}

// colWidth is the width of s by spec 6.6 rule one, for these tests only
// (separate from the tool's): 1 for printable ASCII, 2 for anything else.
func colWidth(s string) int {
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

// The continuation of a value broken over lines (spec 6.1 item 3).
const continuation = "        | "

// valueUnits splits a value as shownValue writes it into what is never cut
// (spec 6.6): \u{X}, \u and four hex digits, a backslash and the character
// after it, or one character.
func valueUnits(shown string) []string {
	var out []string
	for i := 0; i < len(shown); {
		n := 0
		switch {
		case strings.HasPrefix(shown[i:], `\u{`) && strings.IndexByte(shown[i:], '}') > 0:
			n = strings.IndexByte(shown[i:], '}') + 1
		case strings.HasPrefix(shown[i:], `\u`) && len(shown)-i >= 6:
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

// wrapValue is prefix and shown broken as spec 6.1 item 3 and 6.6 say,
// filled line by line: at most 60 columns of the value on a line, and the
// closing quote too on the last; no escape cut; the rest on lines that
// start with continuation.
func wrapValue(prefix, shown string) []string {
	units := valueUnits(shown)
	var out []string
	var cur strings.Builder
	w := 0
	for k, u := range units {
		uw := colWidth(u)
		closing := k == len(units)-1 && u == `"`
		if w > 0 && w+uw > 60 && !(closing && w+uw == 61) {
			out = append(out, cur.String())
			cur.Reset()
			w = 0
		}
		cur.WriteString(u)
		w += uw
	}
	out = append(out, cur.String())
	out[0] = prefix + out[0]
	for i := 1; i < len(out); i++ {
		out[i] = continuation + out[i]
	}
	return out
}

// withOption puts " (option N)" after the last line of an answer, or on a
// continuation line of its own when the line would take more than 80
// columns (spec 6.6).
func withOption(ls []string, which int) []string {
	tail := fmt.Sprintf(" (option %d)", which)
	if last := ls[len(ls)-1]; colWidth(last+tail) <= 80 {
		ls[len(ls)-1] = last + tail
		return ls
	}
	return append(ls, continuation+strings.TrimPrefix(tail, " "))
}

// questionBlock is what spec 2.4, 6.1 and 6.6 print under AN2-OK for q and
// answer, when every other check passed.
func questionBlock(t *testing.T, q replytext.Question, answer string) string {
	t.Helper()
	var ls []string
	field := func(prefix, value string) []string { return wrapValue(prefix, shownValue(t, value)) }
	ls = append(ls, strings.TrimSuffix(questionHead, "\n"))
	ls = append(ls, field("    title: ", q.Title)...)
	ls = append(ls, field("    description: ", q.Description)...)
	ls = append(ls, field("    type: ", q.Type)...)
	which := 0
	for i, o := range q.Options {
		ls = append(ls, field(fmt.Sprintf("    option %d: ", i+1), o)...)
		if o == answer {
			which = i + 1
		}
	}
	answerLines := field("    answer: ", answer)
	if q.Type == replytext.TypeSingle {
		if which == 0 {
			t.Fatalf("answer %q is not an option of %q", answer, q.Options)
		}
		answerLines = withOption(answerLines, which)
	}
	ls = append(ls, answerLines...)
	ls = append(ls, strings.TrimSuffix(questionTail, "\n"))
	return strings.Join(ls, "\n") + "\n"
}

// v2Passed is the whole output for a valid single-signature v2 reply whose
// preimage was checked and matched, without the verdict repeated at the end.
func v2Passed(t *testing.T, line, account string) string {
	t.Helper()
	q, answer, err := replytext.CheckCanonicalLine(line)
	if err != nil {
		t.Fatalf("test line is not canonical: %v", err)
	}
	acc := ""
	switch account {
	case "login":
		acc = pLogin
	case "bind":
		acc = pBind
	}
	return v0 + ssOK("BIP-137") + pV2 + acc + an2OK(sha(line)) + questionBlock(t, q, answer)
}

// --- comparing output whose values may be broken over lines -----------------

// unwrapped joins each continuation line to the line before it, so that
// outputs are compared whatever the places a value was broken at; the
// places are checked by checkWrapped.
func unwrapped(out string) string {
	return strings.ReplaceAll(out, "\n"+continuation, "")
}

var fieldPrefix = regexp.MustCompile(`^    (title|description|type|option \d+|answer): `)
var optionTail = regexp.MustCompile(`^\(option \d+\)$`)
var optionSuffix = regexp.MustCompile(`" \(option \d+\)$`)

// checkWrapped checks spec 6.1 item 3 and 6.6 in out: each value of the
// question block is on one line when it takes at most 60 columns (61 with
// its closing quote), and otherwise on lines of at most 60 columns of it
// each (61 on the last, with the closing quote), the closing quote never
// alone, broken between two units only; every line of the block takes at
// most 80 columns (rule one), "(option N)" included.
func checkWrapped(t *testing.T, name, out string) {
	t.Helper()
	ls := strings.Split(out, "\n")
	for i := 0; i < len(ls); i++ {
		m := fieldPrefix.FindString(ls[i])
		if m == "" {
			if strings.HasPrefix(ls[i], continuation) {
				t.Errorf("%s: line %d continues no value: %q", name, i+1, ls[i])
			}
			continue
		}
		chunks := []string{ls[i][len(m):]}
		for i+1 < len(ls) && strings.HasPrefix(ls[i+1], continuation) {
			i++
			chunks = append(chunks, ls[i][len(continuation):])
		}
		if strings.HasPrefix(m, "    answer: ") {
			if last := chunks[len(chunks)-1]; optionTail.MatchString(last) {
				chunks = chunks[:len(chunks)-1]
			} else if loc := optionSuffix.FindStringIndex(last); loc != nil {
				chunks[len(chunks)-1] = last[:loc[0]+1]
			}
		}
		value := strings.Join(chunks, "")
		if !strings.HasPrefix(value, `"`) || !strings.HasSuffix(value, `"`) {
			t.Errorf("%s: value %q is not in quotes", name, value)
		}
		ends := map[int]bool{}
		at := 0
		for _, u := range valueUnits(value) {
			at += len(u)
			ends[at] = true
		}
		at = 0
		for k, c := range chunks {
			last := k == len(chunks)-1
			at += len(c)
			if c == "" || (c == `"` && k > 0) {
				t.Errorf("%s: piece %q of %q", name, c, value)
			}
			if !last && !ends[at] {
				t.Errorf("%s: %q is cut inside an escape or a character at byte %d", name, value, at)
			}
			w := colWidth(c)
			if cu := valueUnits(c); w > 61 || w == 61 && !(last && cu[len(cu)-1] == `"`) {
				t.Errorf("%s: a line of %q holds %d columns of it", name, value, w)
			}
		}
		if colWidth(value) <= 60 && len(chunks) != 1 {
			t.Errorf("%s: %q takes %d columns and is broken over %d lines", name, value, colWidth(value), len(chunks))
		}
	}
	for i, l := range ls {
		if (strings.HasPrefix(l, "    ") || strings.HasPrefix(l, "  Question")) && colWidth(l) > 80 {
			t.Errorf("%s: line %d takes %d columns: %q", name, i+1, colWidth(l), l)
		}
	}
}

// expectV2 is expect for output with a question block: the lines are
// compared with each value joined back (unwrapped), and the places the
// values were broken at are checked by checkWrapped. want may be broken or
// not.
func expectV2(t *testing.T, name string, got result, want string, code int) {
	t.Helper()
	want = withVerdictLast(want)
	if normDetail(unwrapped(got.stdout)) != normDetail(unwrapped(want)) {
		t.Errorf("%s: stdout, values joined\n got: %q\nwant: %q", name, unwrapped(got.stdout), unwrapped(want))
	}
	checkWrapped(t, name, got.stdout)
	if got.stderr != "" {
		t.Errorf("%s: stderr %q, want nothing in pipe mode", name, got.stderr)
	}
	if got.code != code {
		t.Errorf("%s: exit code %d, want %d", name, got.code, code)
	}
}
