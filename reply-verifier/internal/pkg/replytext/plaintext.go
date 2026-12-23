package replytext

import "strings"

// Plaintext is a reply plaintext read by spec 2.1.
//
// What the three fields EventID, Timestamp and Nonce may hold depends on
// Format. In a v2 plaintext they have been checked: EventID is
// [0-9A-Za-z_-]{1,64}, Timestamp is at most 18 ASCII digits without a
// leading zero (so it fits in an int64) and Nonce is [0-9A-Za-z]{1,32}. In a
// v1 plaintext they are only known not to be empty: the v1 rule is the
// public verifier's and is not made stricter, so they may hold anything
// else, a line break, a NUL, bytes that are not UTF-8, a time that is not a
// number, at any length. Check a v1 field before converting or printing it.
type Plaintext struct {
	Format       int    // 1 or 2
	Kind         string // v1: "single" or "open"; v2: ""
	AnswerSHA256 string // the 64 lower-case hex digits
	EventID      string
	Timestamp    string // as written; digits only in v2 (see above)
	Nonce        string
	Account      string // "", "login" or "bind"
}

// partSeparator separates the parts of a reply plaintext. No value of a v2
// part may hold a space, "|" or ":", so a label can never be confused with a
// value's content.
const partSeparator = " | "

// ParsePlaintext reads s by spec 2.1, exactly: nothing trimmed, no case
// folded. ok is false for anything that is not a reply plaintext.
//
// The rules:
//   - s is split on " | " from left to right without overlap (strings.Split);
//     there are 6 or 7 parts and the first is "koinvote.com".
//   - A 7th part must be exactly "account:login" or "account:bind". With
//     only 6 parts the 6th is the nonce whatever it says, even if it looks
//     like an account part. The text is split first and the 7th part looked
//     at afterwards; taking " | account:login" off the end and then
//     splitting the rest is not the same thing (it would read
//     "… | n | | account:login" as a nonce "n |").
//   - Part 2 "type:reply" is v2: answer:SHA256(<64 [0-9a-f]>),
//     event_id:<[0-9A-Za-z_-]{1,64}>, ts:<[1-9][0-9]{0,17}> (so it fits in
//     an int64), nonce:<[0-9A-Za-z]{1,32}>.
//   - Part 2 "type:single" or "type:open" is v1: SHA256(<64 [0-9a-f]>), and
//     parts 4 to 6 not empty (the verifier's rule for v1, not made stricter).
//
// Every character class is ASCII and compared byte by byte, so digits or
// letters of other scripts are never accepted. Each field is a part (or the
// tail of one) taken whole, so the fields read write back to exactly s.
func ParsePlaintext(s string) (p Plaintext, ok bool) {
	parts := strings.Split(s, partSeparator)
	if len(parts) != 6 && len(parts) != 7 {
		return Plaintext{}, false
	}
	if parts[0] != "koinvote.com" {
		return Plaintext{}, false
	}
	if len(parts) == 7 {
		switch parts[6] {
		case "account:login":
			p.Account = "login"
		case "account:bind":
			p.Account = "bind"
		default:
			return Plaintext{}, false
		}
	}

	switch parts[1] {
	case "type:reply":
		hash, ok1 := wrapped(parts[2], "answer:SHA256(", ")")
		eventID, ok2 := strings.CutPrefix(parts[3], "event_id:")
		ts, ok3 := strings.CutPrefix(parts[4], "ts:")
		nonce, ok4 := strings.CutPrefix(parts[5], "nonce:")
		if !ok1 || !ok2 || !ok3 || !ok4 ||
			!isLowerHex64(hash) ||
			!isEventID(eventID) ||
			!isTimestamp(ts) ||
			!isNonce(nonce) {
			return Plaintext{}, false
		}
		p.Format = 2
		p.AnswerSHA256, p.EventID, p.Timestamp, p.Nonce = hash, eventID, ts, nonce
		return p, true
	case "type:single", "type:open":
		hash, ok1 := wrapped(parts[2], "SHA256(", ")")
		if !ok1 || !isLowerHex64(hash) || parts[3] == "" || parts[4] == "" || parts[5] == "" {
			return Plaintext{}, false
		}
		p.Format = 1
		p.Kind = strings.TrimPrefix(parts[1], "type:")
		p.AnswerSHA256, p.EventID, p.Timestamp, p.Nonce = hash, parts[3], parts[4], parts[5]
		return p, true
	default:
		return Plaintext{}, false
	}
}

// wrapped returns what is between prefix and suffix when s is exactly
// prefix + something + suffix.
func wrapped(s, prefix, suffix string) (string, bool) {
	if len(s) < len(prefix)+len(suffix) || !strings.HasPrefix(s, prefix) || !strings.HasSuffix(s, suffix) {
		return "", false
	}
	return s[len(prefix) : len(s)-len(suffix)], true
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

// isEventID is [0-9A-Za-z_-]{1,64}.
func isEventID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) && s[i] != '_' && s[i] != '-' {
			return false
		}
	}
	return true
}

// isTimestamp is [1-9][0-9]{0,17}: decimal, no leading zero, at most 18
// digits so that it always fits in an int64.
func isTimestamp(s string) bool {
	if len(s) < 1 || len(s) > 18 || s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// isNonce is [0-9A-Za-z]{1,32}.
func isNonce(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) {
			return false
		}
	}
	return true
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

func isAlnum(c byte) bool {
	return isDigit(c) || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}
