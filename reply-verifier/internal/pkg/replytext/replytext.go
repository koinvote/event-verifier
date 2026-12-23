// Package replytext computes the v2 answer hash of a reply, writes v2 reply
// plaintexts and reads reply plaintexts (v1 and v2). It is pure computation:
// no storage, no I/O, and nothing but the standard library.
//
// The rules are those of the specification of the v2 answer (section 2 for
// writing a plaintext, section 2.1 for reading one, section 3 for the hash,
// section 7 for checking a line given as the hash's preimage).
// testdata/answer-v2-vectors.json is a byte-for-byte copy of the
// specification's vectors; the frontend and the public verifier run the same
// file, so all three must agree on every byte.
//
// A v2 reply plaintext carries answer:SHA256(<H>), where H is the SHA-256 of
// one line that binds the answer to the question it answers (title,
// description, kind and options). That line looks like JSON but is written
// by hand (writeString in answer.go), not with encoding/json: encoding/json escapes
// < > & and U+2028/U+2029, writes nil options as null and silently replaces
// invalid UTF-8 with U+FFFD, and any of those would give a hash the browser
// (JSON.stringify) and the verifier do not give. A signed reply cannot be
// re-signed, so the way the line is written must never change.
//
// Whatever issues a v2 plaintext, checks one or shows how one is made up
// goes through this package, so that there is one implementation of the
// line on the backend to keep in step with the other two.
package replytext

import "errors"

// AnswerVersion is the "v" of the line a v2 answer hash is taken of.
const AnswerVersion = "koinvote-answer-v2"

// The two kinds of question.
const (
	TypeSingle = "single"
	TypeOpen   = "open"
)

// Question is what an answer is bound to: the event's title, description,
// kind and options as they were when the event started.
type Question struct {
	Title       string
	Description string
	Type        string
	Options     []string // nil and empty are the same: no options
}

// Why a question and answer have no line (spec 3.3). Compared with errors.Is.
var (
	ErrNotUnicode         = errors.New("replytext: a string is not valid UTF-8")
	ErrType               = errors.New("replytext: type is neither single nor open")
	ErrOptionsCount       = errors.New("replytext: a single-choice question has fewer than 1 or more than 10 options")
	ErrOptionEmpty        = errors.New("replytext: an option is empty")
	ErrOptionsNotDistinct = errors.New("replytext: two options are the same")
	ErrAnswerNotAnOption  = errors.New("replytext: the answer is not one of the options")
	ErrOpenHasOptions     = errors.New("replytext: an open question has options")
	ErrAnswerEmpty        = errors.New("replytext: the answer is empty")
)
