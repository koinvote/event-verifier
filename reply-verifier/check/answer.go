package check

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// The two kinds of question a plaintext names.
const (
	KindSingle = "single"
	KindOpen   = "open"
)

// AnswerHash is the hash the backend writes into a plaintext
// (replyPlaintext, internal/service/reply.go): for a single-choice event the
// SHA-256 of the option's text as given, for an open one the SHA-256 of the
// answer with leading and trailing white space (unicode.IsSpace) removed. No
// Unicode normalisation. Any other kind is an error.
func AnswerHash(kind, answer string) ([32]byte, error) {
	switch kind {
	case KindSingle:
		return sha256.Sum256([]byte(answer)), nil
	case KindOpen:
		return sha256.Sum256([]byte(strings.TrimSpace(answer))), nil
	default:
		return [32]byte{}, fmt.Errorf("unknown question kind %q", kind)
	}
}
