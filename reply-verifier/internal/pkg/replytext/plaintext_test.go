package replytext_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"koinvote/internal/pkg/replytext"
)

func TestEveryReplyPlaintextVectorIsRead(t *testing.T) {
	for _, c := range loadVectors(t).Plaintexts {
		got, ok := replytext.ParsePlaintext(c.Plaintext)
		if !ok || got != c.want() {
			t.Errorf("%q:\ngot  %+v, %v\nwant %+v", c.Plaintext, got, ok, c.want())
		}
	}
}

func TestEveryNotReplyPlaintextVectorIsRefused(t *testing.T) {
	for _, c := range loadVectors(t).NotReply {
		if got, ok := replytext.ParsePlaintext(c.Plaintext); ok || got != (replytext.Plaintext{}) {
			t.Errorf("%s: %q read as %+v, %v; want nothing", c.Name, c.Plaintext, got, ok)
		}
	}
}

// Every part of a reply plaintext is read whole, so the fields read write
// back to the very plaintext, v1 and v2 alike.
func TestEveryReplyPlaintextVectorWritesBackToItself(t *testing.T) {
	for _, c := range loadVectors(t).Plaintexts {
		if got := formatPlaintext(c.want()); got != c.Plaintext {
			t.Errorf("the vector's fields write %q, not %q", got, c.Plaintext)
		}
		p, ok := replytext.ParsePlaintext(c.Plaintext)
		if !ok {
			t.Errorf("%q is not read", c.Plaintext)
			continue
		}
		checkReadBack(t, c.Plaintext, p)
	}
}

// v1 plaintexts as the backend sends them today (spec 1): a ULID, the Unix
// second and ten hex digits of a UUID, with or without the account part.
// They are read as v1 and their parts come back as they were put in. The
// samples are written out: this package imports nothing but the standard
// library, so that the public verifier can take a copy of it.
func TestPlaintextsTheBackendSendsAreRead(t *testing.T) {
	const eventID = "01KD3M8Z6Q4W2Y9R7T5V1X3B0N" // a ULID, 26 characters
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	const nonce = "7c41e09b2d" // ten hex digits, as from a UUID
	optionHash := sha256Hex("Yes")
	contentHash := sha256Hex(strings.TrimSpace("  a reply \n"))

	cases := []struct {
		plaintext string
		length    int
		want      replytext.Plaintext
	}{}
	for _, kind := range []struct {
		name, hash string
		length     int
	}{{"single", optionHash, 156}, {"open", contentHash, 154}} {
		for _, account := range []struct {
			action string
			extra  int
		}{{"", 0}, {"login", 16}, {"bind", 15}} {
			s := fmt.Sprintf("koinvote.com | type:%s | SHA256(%s) | %s | %s | %s", kind.name, kind.hash, eventID, ts, nonce)
			if account.action != "" {
				s += " | account:" + account.action
			}
			cases = append(cases, struct {
				plaintext string
				length    int
				want      replytext.Plaintext
			}{s, kind.length + account.extra, replytext.Plaintext{
				Format: 1, Kind: kind.name, AnswerSHA256: kind.hash, EventID: eventID, Timestamp: ts, Nonce: nonce, Account: account.action,
			}})
		}
		// The same in v2 (spec 2): 180, 196 and 195 characters.
		for _, account := range []struct {
			action string
			length int
		}{{"", 180}, {"login", 196}, {"bind", 195}} {
			s := fmt.Sprintf("koinvote.com | type:reply | answer:SHA256(%s) | event_id:%s | ts:%s | nonce:%s", kind.hash, eventID, ts, nonce)
			if account.action != "" {
				s += " | account:" + account.action
			}
			cases = append(cases, struct {
				plaintext string
				length    int
				want      replytext.Plaintext
			}{s, account.length, replytext.Plaintext{
				Format: 2, AnswerSHA256: kind.hash, EventID: eventID, Timestamp: ts, Nonce: nonce, Account: account.action,
			}})
		}
	}
	for _, c := range cases {
		if len(c.plaintext) != c.length {
			t.Errorf("%q is %d characters; the spec says %d", c.plaintext, len(c.plaintext), c.length)
		}
		got, ok := replytext.ParsePlaintext(c.plaintext)
		if !ok || got != c.want {
			t.Errorf("%q:\ngot  %+v, %v\nwant %+v", c.plaintext, got, ok, c.want)
		}
	}
}

// Spec 2.1 for v1 asks only that the last three parts are not empty. A v1
// plaintext of six parts whose last part happens to read "account:login" is
// therefore a v1 plaintext with that nonce and no account part: the account
// part is only ever a seventh.
func TestASixthPartIsTheNonceWhateverItSays(t *testing.T) {
	s := "koinvote.com | type:single | SHA256(" + sha256Hex("Yes") + ") | E | 1 | account:login"
	want := replytext.Plaintext{Format: 1, Kind: "single", AnswerSHA256: sha256Hex("Yes"), EventID: "E", Timestamp: "1", Nonce: "account:login"}
	if got, ok := replytext.ParsePlaintext(s); !ok || got != want {
		t.Errorf("got %+v, %v; want %+v", got, ok, want)
	}
}

// mutations are s with one character changed in each place: to a space, a
// "|", a ":", an upper-case letter, the next byte, or nothing.
func mutations(s string) []string {
	var out []string
	seen := map[string]bool{s: true}
	add := func(m string) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	for i := 0; i < len(s); i++ {
		for _, r := range []string{" ", "|", ":", "A", "0", "\n", strings.ToUpper(s[i : i+1]), string(s[i] + 1)} {
			add(s[:i] + r + s[i+1:])
		}
		add(s[:i] + s[i+1:])
		add(s[:i] + " " + s[i:])
	}
	return out
}

// A plaintext changed in one place is either refused or read as exactly what
// it now says: never read as a reply whose fields differ from its text. For
// v2 the result is also compared with spec 2.1 written as one expression.
func TestAPlaintextChangedInOnePlaceIsNeverMisread(t *testing.T) {
	var bases []string
	for _, c := range loadVectors(t).Plaintexts {
		bases = append(bases, c.Plaintext)
	}
	for _, base := range bases {
		p, ok := replytext.ParsePlaintext(base)
		if !ok {
			t.Errorf("%q is not read before it is changed", base)
			continue
		}
		for _, m := range mutations(base) {
			got, ok := replytext.ParsePlaintext(m)
			if !ok {
				if got != (replytext.Plaintext{}) {
					t.Errorf("%q refused, but with fields %+v", m, got)
				}
				if p.Format == 2 && v2Plaintext.MatchString(m) {
					t.Errorf("%q is a v2 plaintext by spec 2.1 but is refused", m)
				}
				continue
			}
			if p.Format == 2 && got.Format != 2 {
				t.Errorf("%q, a changed v2 plaintext, is read as format %d", m, got.Format)
			}
			checkReadBack(t, m, got)
		}
	}
}
