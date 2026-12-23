package replytext_test

import (
	"strings"
	"testing"

	"koinvote/internal/pkg/replytext"
)

// EventIDFits is spec 2.1's rule for the event_id of a v2 plaintext: 1 to
// 64 characters, each an ASCII letter, digit, "_" or "-".
func TestEventIDFits(t *testing.T) {
	for _, id := range []string{
		"a", "Z", "0", "_", "-",
		"01KD3M8Z6Q4W2Y9R7T5V1X3B0N",
		"a_b-c",
		strings.Repeat("e", 64),
		strings.Repeat("Az09_-", 10) + "Zz_-",
	} {
		if !replytext.EventIDFits(id) {
			t.Errorf("%q (%d characters) does not fit", id, len(id))
		}
	}
	for _, id := range []string{
		"",
		strings.Repeat("e", 65),
		"ev.with.dots",
		"event:colon",
		"event with space",
		"event|bar",
		"event\nline",
		"event\t",
		" event",
		"event/slash",
		"event+plus",
		"活動編號",
		"évent",
		"event\u00a0",
		"ev\x00nt",
		"ev\xffnt",
	} {
		if replytext.EventIDFits(id) {
			t.Errorf("%q fits", id)
		}
	}
	// Whatever fits writes a v2 plaintext that reads back as itself.
	for _, id := range []string{"a", "a_b-c", strings.Repeat("e", 64)} {
		s := "koinvote.com | type:reply | answer:SHA256(" + strings.Repeat("ab", 32) + ") | event_id:" + id + " | ts:1 | nonce:n"
		if p, ok := replytext.ParsePlaintext(s); !ok || p.EventID != id {
			t.Errorf("%q fits, but a plaintext naming it reads as %+v, %v", id, p, ok)
		}
	}
}
