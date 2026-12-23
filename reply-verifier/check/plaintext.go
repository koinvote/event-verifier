package check

import (
	"encoding/hex"

	"koinvote/internal/pkg/replytext"
)

// Plaintext is a reply plaintext in either of the backend's formats. The
// first (replyPlaintext, internal/service/reply.go):
//
//	koinvote.com | type:{single|open} | SHA256({64 lower-case hex}) | {event_id} | {nonce_timestamp} | {random_code}
//
// The second (spec 1.2, 1.2.0), whose answer hash binds the question too:
//
//	koinvote.com | type:reply | answer:SHA256({64 lower-case hex}) | event_id:{…} | ts:{…} | nonce:{…}
//
// Either may have a seventh part, account:login or account:bind.
type Plaintext struct {
	Format                              int    // 1 or 2
	Kind                                string // format 1: "single" or "open"
	AnswerHash                          [32]byte
	EventID, NonceTimestamp, RandomCode string
	Account                             string // "", "login" or "bind"
}

// ParsePlaintext reads s as a reply plaintext of either format. The rules
// are replytext.ParsePlaintext's, the backend's own (spec 3), so that the
// tool and the site never disagree on what a reply plaintext is: exact, with
// nothing trimmed and no case folded. Anything else, including the format
// used before 2026-02-11 (the option's text in place of its hash), is
// reported as not a Koinvote plaintext.
//
// In the first format EventID, NonceTimestamp and RandomCode are only known
// not to be empty; they may hold line breaks or anything else.
func ParsePlaintext(s string) (Plaintext, bool) {
	rp, ok := replytext.ParsePlaintext(s)
	if !ok {
		return Plaintext{}, false
	}
	p := Plaintext{
		Format:         rp.Format,
		Kind:           rp.Kind,
		EventID:        rp.EventID,
		NonceTimestamp: rp.Timestamp,
		RandomCode:     rp.Nonce,
		Account:        rp.Account,
	}
	// ParsePlaintext gives 64 lower-case hex digits; a failure here would
	// be a change in the copy, and is not read as a plaintext.
	if n, err := hex.Decode(p.AnswerHash[:], []byte(rp.AnswerSHA256)); err != nil || n != len(p.AnswerHash) {
		return Plaintext{}, false
	}
	return p, true
}
