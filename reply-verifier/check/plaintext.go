package check

import (
	"encoding/hex"
	"strings"
)

// Plaintext is a reply plaintext in the backend's current format
// (replyPlaintext, internal/service/reply.go):
//
//	koinvote.com | type:{single|open} | SHA256({64 lower-case hex}) | {event_id} | {nonce_timestamp} | {random_code}
type Plaintext struct {
	Kind                                string // "single" or "open"
	AnswerHash                          [32]byte
	EventID, NonceTimestamp, RandomCode string
}

const (
	plaintextSeparator = " | "
	plaintextSite      = "koinvote.com"
	hashPrefix         = "SHA256("
	hashSuffix         = ")"
)

// ParsePlaintext reads s in the format above, exactly: six parts separated
// by " | ", nothing trimmed and no case folded. Anything else, including the
// format used before 2026-02-11 (the option's text in place of its hash), is
// reported as not a Koinvote plaintext.
func ParsePlaintext(s string) (Plaintext, bool) {
	parts := strings.Split(s, plaintextSeparator)
	if len(parts) != 6 || parts[0] != plaintextSite {
		return Plaintext{}, false
	}
	var p Plaintext
	switch parts[1] {
	case "type:single":
		p.Kind = KindSingle
	case "type:open":
		p.Kind = KindOpen
	default:
		return Plaintext{}, false
	}
	h := parts[2]
	if len(h) != len(hashPrefix)+64+len(hashSuffix) || !strings.HasPrefix(h, hashPrefix) || !strings.HasSuffix(h, hashSuffix) {
		return Plaintext{}, false
	}
	digits := h[len(hashPrefix) : len(h)-len(hashSuffix)]
	for i := 0; i < len(digits); i++ {
		if c := digits[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return Plaintext{}, false
		}
	}
	if _, err := hex.Decode(p.AnswerHash[:], []byte(digits)); err != nil {
		return Plaintext{}, false
	}
	for _, part := range parts[3:] {
		if part == "" {
			return Plaintext{}, false
		}
	}
	p.EventID, p.NonceTimestamp, p.RandomCode = parts[3], parts[4], parts[5]
	return p, true
}
