package replytext_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"testing"

	"koinvote/internal/pkg/replytext"
)

// vectorsPath is a byte-for-byte copy of the vectors that come with the
// specification. The frontend and the public verifier run the same file. It
// is not edited here: a change starts in the specification, and the new file
// is copied over, together with vectorsSHA256.
const vectorsPath = "testdata/answer-v2-vectors.json"

type vectorFile struct {
	Spec       string            `json:"spec"`
	Version    string            `json:"version"`
	Valid      []validVector     `json:"valid"`
	Invalid    []invalidVector   `json:"invalid"`
	Plaintexts []plaintextVector `json:"plaintexts"`
	NotReply   []notReplyVector  `json:"not_reply_plaintexts"`
}

type vectorQuestion struct {
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Options     []string `json:"options"`
}

func (v vectorQuestion) question() replytext.Question {
	return replytext.Question{
		Title:       v.Title,
		Description: v.Description,
		Type:        v.Type,
		Options:     append([]string(nil), v.Options...),
	}
}

type validVector struct {
	Name              string         `json:"name"`
	Question          vectorQuestion `json:"question"`
	Given             string         `json:"given"`
	Answer            string         `json:"answer"`
	Preimage          string         `json:"preimage"`
	PreimageUTF8Bytes int            `json:"preimage_utf8_bytes"`
	SHA256            string         `json:"sha256"`
}

type invalidVector struct {
	Name     string         `json:"name"`
	Question vectorQuestion `json:"question"`
	Given    string         `json:"given"`
	Error    string         `json:"error"`
}

type plaintextVector struct {
	Name         string  `json:"name"`
	Plaintext    string  `json:"plaintext"`
	Length       int     `json:"length"`
	Format       int     `json:"format"`
	Kind         string  `json:"kind"`
	AnswerSHA256 string  `json:"answer_sha256"`
	EventID      string  `json:"event_id"`
	TS           string  `json:"ts"`
	Nonce        string  `json:"nonce"`
	Account      *string `json:"account"`
}

func (v plaintextVector) want() replytext.Plaintext {
	p := replytext.Plaintext{
		Format:       v.Format,
		Kind:         v.Kind,
		AnswerSHA256: v.AnswerSHA256,
		EventID:      v.EventID,
		Timestamp:    v.TS,
		Nonce:        v.Nonce,
	}
	if v.Account != nil {
		p.Account = *v.Account
	}
	return p
}

type notReplyVector struct {
	Name      string `json:"name"`
	Plaintext string `json:"plaintext"`
}

func loadVectors(tb testing.TB) vectorFile {
	tb.Helper()
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		tb.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		tb.Fatal(err)
	}
	return v
}

// errorsByCode maps the reason codes of the vectors' invalid cases to the
// package's errors.
var errorsByCode = map[string]error{
	"NOT_UNICODE":          replytext.ErrNotUnicode,
	"TYPE":                 replytext.ErrType,
	"OPTIONS_COUNT":        replytext.ErrOptionsCount,
	"OPTION_EMPTY":         replytext.ErrOptionEmpty,
	"OPTIONS_NOT_DISTINCT": replytext.ErrOptionsNotDistinct,
	"ANSWER_NOT_AN_OPTION": replytext.ErrAnswerNotAnOption,
	"OPEN_HAS_OPTIONS":     replytext.ErrOpenHasOptions,
	"ANSWER_EMPTY":         replytext.ErrAnswerEmpty,
}

// allReasons are the eight errors of spec 3.3, in the order they are checked.
var allReasons = []error{
	replytext.ErrNotUnicode,
	replytext.ErrType,
	replytext.ErrOptionsCount,
	replytext.ErrOptionEmpty,
	replytext.ErrOptionsNotDistinct,
	replytext.ErrAnswerNotAnOption,
	replytext.ErrOpenHasOptions,
	replytext.ErrAnswerEmpty,
}

// checkReason fails unless err is want and none of the other seven reasons:
// a rejection must name exactly one rule.
func checkReason(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: got error %v, want %v", what, err, want)
		return
	}
	for _, other := range allReasons {
		if other != want && errors.Is(err, other) {
			t.Errorf("%s: error %v also matches %v", what, err, other)
		}
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// formatPlaintext writes the fields back in the layout of spec 1 (v1) or
// spec 2 (v2). Every part of a reply plaintext is taken whole by the reader,
// so a correctly read plaintext writes back to exactly itself.
func formatPlaintext(p replytext.Plaintext) string {
	var s string
	switch p.Format {
	case 2:
		s = "koinvote.com | type:reply | answer:SHA256(" + p.AnswerSHA256 + ") | event_id:" + p.EventID +
			" | ts:" + p.Timestamp + " | nonce:" + p.Nonce
	case 1:
		s = "koinvote.com | type:" + p.Kind + " | SHA256(" + p.AnswerSHA256 + ") | " + p.EventID +
			" | " + p.Timestamp + " | " + p.Nonce
	default:
		return "\x00unknown format"
	}
	if p.Account != "" {
		s += " | account:" + p.Account
	}
	return s
}

// v2Plaintext is the whole of spec 2.1 for a v2 plaintext as one expression.
// It works because no v2 value may hold a space, a "|" or a ":", so the
// parts cannot run into each other. Go's regexp classes are ASCII-only, as
// spec 2.1 asks, and \z is the end of the text (no final line break).
var v2Plaintext = regexp.MustCompile(`\Akoinvote\.com \| type:reply \| answer:SHA256\([0-9a-f]{64}\) \| event_id:[0-9A-Za-z_-]{1,64} \| ts:[1-9][0-9]{0,17} \| nonce:[0-9A-Za-z]{1,32}( \| account:(login|bind))?\z`)

var hexDigest = regexp.MustCompile(`\A[0-9a-f]{64}\z`)

// checkReadBack holds for anything ParsePlaintext reads: the fields are
// well formed and write back to the input.
func checkReadBack(t *testing.T, s string, p replytext.Plaintext) {
	t.Helper()
	switch p.Format {
	case 2:
		if p.Kind != "" {
			t.Errorf("%q: v2 read with kind %q", s, p.Kind)
		}
		if !v2Plaintext.MatchString(s) {
			t.Errorf("%q: read as v2, but it breaks spec 2.1: %+v", s, p)
		}
	case 1:
		if p.Kind != replytext.TypeSingle && p.Kind != replytext.TypeOpen {
			t.Errorf("%q: v1 read with kind %q", s, p.Kind)
		}
		if p.EventID == "" || p.Timestamp == "" || p.Nonce == "" {
			t.Errorf("%q: v1 read with an empty part: %+v", s, p)
		}
		if !hexDigest.MatchString(p.AnswerSHA256) {
			t.Errorf("%q: v1 read with hash %q", s, p.AnswerSHA256)
		}
	default:
		t.Errorf("%q: read with format %d", s, p.Format)
	}
	if p.Account != "" && p.Account != "login" && p.Account != "bind" {
		t.Errorf("%q: read with account %q", s, p.Account)
	}
	if got := formatPlaintext(p); got != s {
		t.Errorf("%q: read as %+v, which writes back as %q", s, p, got)
	}
}
