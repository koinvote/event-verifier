package check_test

// The answer v2 vectors (a byte-for-byte copy of the backend's, under
// internal/pkg/replytext/testdata) through check: answer v2 spec 1.2 and 3,
// spec 4 item 1 (I-91 in the numbering of reply-verifier spec §7).

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"koinvote/check"
	"koinvote/internal/pkg/replytext"
)

const vectorsV2Path = "../internal/pkg/replytext/testdata/answer-v2-vectors.json"

type v2Question struct {
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Options     []string `json:"options"`
}

type v2Vectors struct {
	Valid []struct {
		Name              string     `json:"name"`
		Question          v2Question `json:"question"`
		Answer            string     `json:"answer"`
		Preimage          string     `json:"preimage"`
		PreimageUTF8Bytes int        `json:"preimage_utf8_bytes"`
		SHA256            string     `json:"sha256"`
	} `json:"valid"`
	NotCanonical []struct {
		Name   string `json:"name"`
		Line   string `json:"line"`
		SHA256 string `json:"sha256"`
		Error  string `json:"error"`
	} `json:"not_canonical_preimages"`
	Plaintexts []struct {
		Format       int     `json:"format"`
		Plaintext    string  `json:"plaintext"`
		Kind         string  `json:"kind"`
		AnswerSHA256 string  `json:"answer_sha256"`
		EventID      string  `json:"event_id"`
		TS           string  `json:"ts"`
		Nonce        string  `json:"nonce"`
		Account      *string `json:"account"`
	} `json:"plaintexts"`
	NotReply []struct {
		Name      string `json:"name"`
		Plaintext string `json:"plaintext"`
	} `json:"not_reply_plaintexts"`
}

// Answer v2 spec 3 counts the blocks.
func loadV2Vectors(t *testing.T) v2Vectors {
	t.Helper()
	var v v2Vectors
	readJSON(t, vectorsV2Path, &v)
	if len(v.Valid) != 35 || len(v.NotCanonical) != 42 || len(v.Plaintexts) != 15 || len(v.NotReply) != 68 {
		t.Fatalf("vectors: %d valid, %d not canonical, %d plaintexts, %d not reply plaintexts; want 35, 42, 15, 68",
			len(v.Valid), len(v.NotCanonical), len(v.Plaintexts), len(v.NotReply))
	}
	return v
}

// reasonOf is the {reason} of AN2-FORM (spec 2.4) for each error code of
// not_canonical_preimages: the fourteen phrases of spec 2.4, in its order.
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

func mustHash(t *testing.T, s string) [32]byte {
	t.Helper()
	var h [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("%q is not 64 hex digits", s)
	}
	copy(h[:], b)
	return h
}

// v2Named is a second-format plaintext naming h, as ParsePlaintext would
// return it, built here so that CheckPreimage is tested on its own.
func v2Named(h [32]byte) check.Plaintext {
	return check.Plaintext{Format: 2, AnswerHash: h, EventID: "01JRVTESTV2000000000000001", NonceTimestamp: "1765065600", RandomCode: "Rv7TeSt9V2"}
}

// I-91: plaintexts and not_reply_plaintexts (spec 3: the parsing is
// replytext.ParsePlaintext's).
func TestParsePlaintextV2Vectors(t *testing.T) {
	v := loadV2Vectors(t)
	formats := map[int]int{}
	accounts := map[string]int{}
	for i, c := range v.Plaintexts {
		account := ""
		if c.Account != nil {
			account = *c.Account
		}
		formats[c.Format]++
		accounts[account]++
		p, ok := check.ParsePlaintext(c.Plaintext)
		if !ok {
			t.Errorf("plaintexts[%d] %q: not read", i, c.Plaintext)
			continue
		}
		if p.Format != c.Format || hex.EncodeToString(p.AnswerHash[:]) != c.AnswerSHA256 ||
			p.EventID != c.EventID || p.NonceTimestamp != c.TS || p.RandomCode != c.Nonce || p.Account != account {
			t.Errorf("plaintexts[%d] %q:\n got %+v\nwant format %d, hash %s, event %q, ts %q, nonce %q, account %q",
				i, c.Plaintext, p, c.Format, c.AnswerSHA256, c.EventID, c.TS, c.Nonce, account)
		}
		if c.Format == 1 && p.Kind != c.Kind {
			t.Errorf("plaintexts[%d]: Kind %q, want %q", i, p.Kind, c.Kind)
		}
	}
	if formats[1] == 0 || formats[2] == 0 || accounts["login"] == 0 || accounts["bind"] == 0 {
		t.Errorf("the vectors no longer cover both formats and both account parts: %v %v", formats, accounts)
	}
	for _, c := range v.NotReply {
		if p, ok := check.ParsePlaintext(c.Plaintext); ok {
			t.Errorf("not_reply_plaintexts %q: %q read as %+v", c.Name, c.Plaintext, p)
		}
	}
}

// Spec 1.2 and answer v2 spec 2.1: the account part of a first-format
// plaintext, which 1.1.0 did not read.
func TestParsePlaintextV1AccountPart(t *testing.T) {
	h := "85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e"
	base := "koinvote.com | type:single | SHA256(" + h + ") | 01JEVENT | 1765000000 | a1B2c3D4e5"
	for _, c := range []struct{ suffix, account string }{{" | account:login", "login"}, {" | account:bind", "bind"}} {
		p, ok := check.ParsePlaintext(base + c.suffix)
		want := check.Plaintext{Format: 1, Kind: "single", AnswerHash: mustHash(t, h), EventID: "01JEVENT", NonceTimestamp: "1765000000", RandomCode: "a1B2c3D4e5", Account: c.account}
		if !ok || p != want {
			t.Errorf("%q: %+v, %v; want %+v", base+c.suffix, p, ok, want)
		}
	}
	for _, s := range []string{base + " | account:other", base + " | account:LOGIN", base + " | account:login | account:login", base + " |  | account:login"} {
		if p, ok := check.ParsePlaintext(s); ok {
			t.Errorf("%q read as %+v", s, p)
		}
	}
	// Six parts: the sixth is the random code, whatever it says.
	p, ok := check.ParsePlaintext("koinvote.com | type:open | SHA256(" + h + ") | 01JEVENT | 1765000000 | account:login")
	if !ok || p.RandomCode != "account:login" || p.Account != "" || p.Format != 1 {
		t.Errorf("six parts: %+v, %v", p, ok)
	}
	// Second format, both account parts.
	v2 := "koinvote.com | type:reply | answer:SHA256(" + h + ") | event_id:01JEVENT | ts:1765000000 | nonce:a1B2c3D4e5"
	for _, account := range []string{"", "login", "bind"} {
		s := v2
		if account != "" {
			s += " | account:" + account
		}
		p, ok := check.ParsePlaintext(s)
		want := check.Plaintext{Format: 2, AnswerHash: mustHash(t, h), EventID: "01JEVENT", NonceTimestamp: "1765000000", RandomCode: "a1B2c3D4e5", Account: account}
		p.Kind = "" // the second format names no kind; not compared
		if !ok || p != want {
			t.Errorf("%q: %+v, %v; want %+v", s, p, ok, want)
		}
	}
}

// I-91: every valid preimage passes CheckPreimage against a plaintext that
// names its SHA-256, and gives back the question and answer; against another
// hash it is in the form and does not match.
func TestCheckPreimageValidVectors(t *testing.T) {
	v := loadV2Vectors(t)
	other := sha256.Sum256([]byte("another line"))
	for _, c := range v.Valid {
		sum := sha256.Sum256([]byte(c.Preimage))
		if hex.EncodeToString(sum[:]) != c.SHA256 || len(c.Preimage) != c.PreimageUTF8Bytes {
			t.Fatalf("vector %q: sha256 or preimage_utf8_bytes is not its preimage's", c.Name)
		}
		r := check.CheckPreimage(v2Named(sum), c.Preimage)
		if r.Outcome != check.Valid || !r.Matches || !r.Canonical || r.Reason != "" || r.SHA256 != sum {
			t.Errorf("%s: %+v; want Valid, matching, in the form", c.Name, r)
			continue
		}
		q := r.Question
		if q.Title != c.Question.Title || q.Description != c.Question.Description || q.Type != c.Question.Type ||
			!slices.Equal(q.Options, c.Question.Options) && !(len(q.Options) == 0 && len(c.Question.Options) == 0) || r.Answer != c.Answer {
			t.Errorf("%s: question %+v, answer %q; want %+v, %q", c.Name, q, r.Answer, c.Question, c.Answer)
		}

		r = check.CheckPreimage(v2Named(other), c.Preimage)
		if r.Outcome != check.NotValid || r.Matches || !r.Canonical || r.Reason != "" || r.SHA256 != sum {
			t.Errorf("%s, another hash: %+v; want NotValid, not matching, in the form", c.Name, r)
		}
	}
}

// I-91 and spec 1.2: every line of not_canonical_preimages is refused, with
// the reason of its error code, even when the plaintext names its SHA-256
// (the hash matches and the line is still refused); with another hash, both
// are reported.
func TestCheckPreimageNotCanonicalVectors(t *testing.T) {
	v := loadV2Vectors(t)
	other := sha256.Sum256([]byte("another line"))
	seen := map[string]bool{}
	for _, c := range v.NotCanonical {
		reason, ok := reasonOf[c.Error]
		if !ok {
			t.Fatalf("%s: error code %q has no reason in spec 2.4", c.Name, c.Error)
		}
		seen[c.Error] = true
		sum := sha256.Sum256([]byte(c.Line))
		if hex.EncodeToString(sum[:]) != c.SHA256 {
			t.Fatalf("%s: sha256 is not the SHA-256 of its line", c.Name)
		}
		r := check.CheckPreimage(v2Named(sum), c.Line)
		if r.Outcome != check.NotValid || !r.Matches || r.Canonical || r.Reason != reason || r.SHA256 != sum {
			t.Errorf("%s (%s): %+v; want NotValid, matching, not in the form (%s)", c.Name, c.Error, r, reason)
		}
		r = check.CheckPreimage(v2Named(other), c.Line)
		if r.Outcome != check.NotValid || r.Matches || r.Canonical || r.Reason != reason || r.SHA256 != sum {
			t.Errorf("%s (%s), another hash: %+v; want NotValid, not matching, not in the form (%s)", c.Name, c.Error, r, reason)
		}
	}
	for code := range reasonOf {
		if !seen[code] {
			t.Errorf("no vector has error %s; spec 2.4's reasons are not all reached", code)
		}
	}
}

// Answer v2 spec 3.3: text that is not valid UTF-8 cannot be carried by the
// vectors (they are JSON), so it is tested here: refused as not valid text,
// never read with U+FFFD in its place.
func TestCheckPreimageInvalidUTF8(t *testing.T) {
	q := replytext.Question{Title: "T", Type: replytext.TypeSingle, Options: []string{"A", "B"}}
	good, err := replytext.AnswerLine(q, "A")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, `"T"`, "\"T\xff\"", 1),
		strings.Replace(good, `"T"`, "\"T\xed\xa0\x80\"", 1), // a surrogate written in UTF-8
		strings.Replace(good, `"T"`, "\"T\x80\"", 1),         // a lone continuation byte
	} {
		sum := sha256.Sum256([]byte(bad))
		r := check.CheckPreimage(v2Named(sum), bad)
		if r.Outcome != check.NotValid || r.Canonical || r.Reason != "it is not valid text" || !r.Matches {
			t.Errorf("%q: %+v; want NotValid, not valid text", bad, r)
		}
	}
	// The same line with U+FFFD itself is valid text, and in the form.
	fffd, err := replytext.AnswerLine(replytext.Question{Title: "T\ufffd", Type: replytext.TypeSingle, Options: []string{"A", "B"}}, "A")
	if err != nil {
		t.Fatal(err)
	}
	if r := check.CheckPreimage(v2Named(sha256.Sum256([]byte(fffd))), fffd); r.Outcome != check.Valid {
		t.Errorf("U+FFFD in the title: %+v", r)
	}
}

// Spec 1.2: the answer hash of the first format is unchanged by the second
// (the golden answers still hold; TestAnswerHashGolden), and a first-format
// answer hash is not a preimage check: the line of the second format of the
// same answer has another hash.
func TestAnswerHashIsNotThePreimageHash(t *testing.T) {
	q := replytext.Question{Title: "T", Type: replytext.TypeSingle, Options: []string{"Yes", "No"}}
	line, err := replytext.AnswerLine(q, "Yes")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := check.AnswerHash(check.KindSingle, "Yes")
	if err != nil {
		t.Fatal(err)
	}
	if v1 == sha256.Sum256([]byte(line)) {
		t.Fatal("the two formats give the same hash")
	}
	if r := check.CheckPreimage(v2Named(v1), line); r.Outcome != check.NotValid || r.Matches || !r.Canonical {
		t.Errorf("a first-format hash against the line: %+v", r)
	}
}
