package check

import (
	"crypto/sha256"
	"errors"

	"koinvote/internal/pkg/replytext"
)

// PreimageResult is what CheckPreimage found about the line given as the
// SHA-256 preimage of a second-format plaintext's answer (spec 1.2, 2.4).
type PreimageResult struct {
	// Outcome is Valid when the line is written the way Koinvote writes it
	// and its SHA-256 is the plaintext's answer hash; NotValid otherwise.
	Outcome Outcome

	// SHA256 is the SHA-256 of the line, byte for byte as given.
	SHA256 [32]byte
	// Matches says SHA256 is the plaintext's AnswerHash.
	Matches bool

	// Canonical says replytext.CheckCanonicalLine accepts the line. When it
	// does not, Reason is one of the fixed phrases of spec 2.4, for
	// "Answer: the preimage is NOT in the form Koinvote writes ({reason})."
	Canonical bool
	Reason    string

	// Question and Answer are what the line binds, set when Outcome is
	// Valid, for the output to show.
	Question replytext.Question
	Answer   string
}

// lineReasons maps each reason CheckCanonicalLine can give for refusing a
// line to the phrase spec 2.4 prints for it. Every refusal wraps exactly
// one of these, so the order does not decide anything; it is spec 2.4's.
// The reason is found with errors.Is, never from the error's text, which
// the backend may reword.
var lineReasons = []struct {
	err    error
	phrase string
}{
	{replytext.ErrLineNotJSON, "not one JSON object"},
	{replytext.ErrLineFields, "its fields are not v, title, description, type, options, answer in that order"},
	{replytext.ErrLineValueType, "a value is not text"},
	{replytext.ErrLineVersion, "another version"},
	{replytext.ErrLineNotAsWritten, "not written the way Koinvote writes it"},
	{replytext.ErrType, "the type is neither single nor open"},
	{replytext.ErrOptionsCount, "a single-choice question needs 1 to 10 options"},
	{replytext.ErrOptionEmpty, "an option is empty"},
	{replytext.ErrOptionsNotDistinct, "two options are the same"},
	{replytext.ErrAnswerNotAnOption, "the answer is not one of the options"},
	{replytext.ErrOpenHasOptions, "an open question has options"},
	{replytext.ErrAnswerEmpty, "the answer is empty"},
	{replytext.ErrAnswerNotTrimmed, "the answer has white space around it"},
	{replytext.ErrNotUnicode, "it is not valid text"},
}

// lineReason is the phrase for err, a refusal of CheckCanonicalLine. A
// reason the table does not know (a newer copy of replytext that has added
// one) still refuses the line; it is named by the catch-all phrase rather
// than left out.
func lineReason(err error) string {
	for _, r := range lineReasons {
		if errors.Is(err, r.err) {
			return r.phrase
		}
	}
	return "not written the way Koinvote writes it"
}

// CheckPreimage checks line against the answer hash of p, a second-format
// plaintext (spec 1.2): the line must be what replytext.CheckCanonicalLine
// accepts, and its SHA-256 must be p.AnswerHash. Both are checked and both
// are reported: a matching hash alone is not enough, as only the one way
// Koinvote writes a question and answer makes the hash mean that question
// and that answer.
//
// The line is hashed exactly as given; nothing is trimmed or converted.
func CheckPreimage(p Plaintext, line string) PreimageResult {
	r := PreimageResult{SHA256: sha256.Sum256([]byte(line))}
	r.Matches = r.SHA256 == p.AnswerHash
	q, answer, err := replytext.CheckCanonicalLine(line)
	if err != nil {
		r.Reason = lineReason(err)
	} else {
		r.Canonical = true
	}
	if !r.Canonical || !r.Matches {
		r.Outcome = NotValid
		return r
	}
	r.Outcome = Valid
	r.Question, r.Answer = q, answer
	return r
}
