package replytext_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"testing"

	"koinvote/internal/pkg/replytext"
)

// vectorsSHA256 pins the vectors file. The expected results in it come from
// the spec, and the frontend and the public verifier are checked against the
// same bytes; a reply already signed cannot be signed again, so a published
// result never changes. To add vectors, change the spec and its generator
// first, copy the new file here byte for byte, and only then update this.
const vectorsSHA256 = "b7bb07549ca0c651457c3353e2da46de98446ed396c1ce6477aa791f894e0a1b"

func TestTheVectorsAreTheSpecsFile(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != vectorsSHA256 {
		t.Fatalf("%s has SHA-256 %s, want %s: the vectors are the spec's, change the spec first", vectorsPath, got, vectorsSHA256)
	}
	v := loadVectors(t)
	if v.Version != replytext.AnswerVersion {
		t.Errorf("the vectors are for %q, the package writes %q", v.Version, replytext.AnswerVersion)
	}
	if len(v.Valid) != 35 || len(v.Invalid) != 13 || len(v.Plaintexts) != 15 || len(v.NotReply) != 68 {
		t.Errorf("read %d valid, %d invalid, %d plaintexts, %d not-reply; want 35, 13, 15, 68",
			len(v.Valid), len(v.Invalid), len(v.Plaintexts), len(v.NotReply))
	}
	// The vectors agree with themselves, so a failure below is the code's.
	for _, c := range v.Valid {
		if c.Preimage == "" || len(c.SHA256) != 64 || sha256Hex(c.Preimage) != c.SHA256 || len(c.Preimage) != c.PreimageUTF8Bytes {
			t.Errorf("valid %q does not agree with itself", c.Name)
		}
	}
	for _, c := range v.Invalid {
		if _, ok := errorsByCode[c.Error]; !ok {
			t.Errorf("invalid %q has unknown reason %q", c.Name, c.Error)
		}
	}
	for _, c := range v.Plaintexts {
		if len(c.Plaintext) != c.Length {
			t.Errorf("plaintext %q is %d bytes, the vector says %d", c.Plaintext, len(c.Plaintext), c.Length)
		}
	}
}

func TestTheConstantsAreTheSpecs(t *testing.T) {
	if replytext.AnswerVersion != "koinvote-answer-v2" || replytext.TypeSingle != "single" || replytext.TypeOpen != "open" {
		t.Errorf("got %q %q %q", replytext.AnswerVersion, replytext.TypeSingle, replytext.TypeOpen)
	}
}

// The reasons are told apart with errors.Is, so each must be its own non-nil
// value: errors.Is(nil, nil) is true, and a nil reason would pass every test
// that expects it while nothing is rejected.
func TestEveryReasonIsItsOwnError(t *testing.T) {
	for i, a := range allReasons {
		if a == nil {
			t.Fatalf("reason %d is nil", i)
		}
		for j, b := range allReasons {
			if i != j && errors.Is(a, b) {
				t.Errorf("reason %v matches reason %v", a, b)
			}
		}
	}
}

func TestEveryValidVectorHasItsLineAndHash(t *testing.T) {
	for _, c := range loadVectors(t).Valid {
		questions := []replytext.Question{c.Question.question()}
		if c.Question.Type == replytext.TypeOpen {
			// An open question with no options is the same whether its
			// options are nil (what the backend naturally holds) or empty
			// (what the vectors write): spec 3.5.
			nilOptions, emptyOptions := c.Question.question(), c.Question.question()
			nilOptions.Options, emptyOptions.Options = nil, []string{}
			questions = []replytext.Question{nilOptions, emptyOptions}
		}
		for _, q := range questions {
			before := slices.Clone(q.Options)
			answer, err := replytext.CanonicalAnswer(q, c.Given)
			if err != nil || answer != c.Answer {
				t.Errorf("%s (options %#v): CanonicalAnswer = %q, %v; want %q", c.Name, q.Options, answer, err, c.Answer)
			}
			line, err := replytext.AnswerLine(q, c.Given)
			if err != nil || line != c.Preimage {
				t.Errorf("%s (options %#v): AnswerLine = %q, %v\nwant %q", c.Name, q.Options, line, err, c.Preimage)
			}
			if len(line) != c.PreimageUTF8Bytes {
				t.Errorf("%s: the line is %d UTF-8 bytes, want %d", c.Name, len(line), c.PreimageUTF8Bytes)
			}
			hash, err := replytext.AnswerHash(q, c.Given)
			if err != nil || hash != c.SHA256 {
				t.Errorf("%s (options %#v): AnswerHash = %q, %v; want %q", c.Name, q.Options, hash, err, c.SHA256)
			}
			if err := replytext.CheckQuestion(q); err != nil {
				t.Errorf("%s: CheckQuestion = %v, want nil", c.Name, err)
			}
			// The options are read, never reordered or changed: their order
			// is part of the line.
			if !slices.Equal(q.Options, before) || (q.Options == nil) != (before == nil) {
				t.Errorf("%s: the question's options changed from %#v to %#v", c.Name, before, q.Options)
			}
		}
	}
}

func TestEveryInvalidVectorIsRefusedForItsReason(t *testing.T) {
	for _, c := range loadVectors(t).Invalid {
		want := errorsByCode[c.Error]
		q := c.Question.question()

		line, err := replytext.AnswerLine(q, c.Given)
		checkReason(t, c.Name+": AnswerLine", err, want)
		if line != "" {
			t.Errorf("%s: AnswerLine also returned %q", c.Name, line)
		}
		hash, err := replytext.AnswerHash(q, c.Given)
		checkReason(t, c.Name+": AnswerHash", err, want)
		if hash != "" {
			t.Errorf("%s: AnswerHash also returned %q", c.Name, hash)
		}
		answer, err := replytext.CanonicalAnswer(q, c.Given)
		checkReason(t, c.Name+": CanonicalAnswer", err, want)
		if answer != "" {
			t.Errorf("%s: CanonicalAnswer also returned %q", c.Name, answer)
		}
	}
}

// CheckQuestion looks at the question alone. A question that is wrong in
// itself is refused for the same reason as with an answer; a question that is
// fine, given a wrong answer, passes.
func TestCheckQuestionRefusesOnlyTheQuestionsThatAreWrongInThemselves(t *testing.T) {
	answerOnly := map[string]bool{"ANSWER_NOT_AN_OPTION": true, "ANSWER_EMPTY": true}
	seen := map[string]bool{}
	for _, c := range loadVectors(t).Invalid {
		seen[c.Error] = true
		err := replytext.CheckQuestion(c.Question.question())
		if answerOnly[c.Error] {
			if err != nil {
				t.Errorf("%s: CheckQuestion = %v, want nil: the question is fine, only the answer is not", c.Name, err)
			}
			continue
		}
		checkReason(t, c.Name+": CheckQuestion", err, errorsByCode[c.Error])
	}
	for _, code := range []string{"TYPE", "OPTIONS_COUNT", "OPTION_EMPTY", "OPTIONS_NOT_DISTINCT", "OPEN_HAS_OPTIONS", "ANSWER_NOT_AN_OPTION", "ANSWER_EMPTY"} {
		if !seen[code] {
			t.Errorf("no invalid vector has reason %s", code)
		}
	}
}
