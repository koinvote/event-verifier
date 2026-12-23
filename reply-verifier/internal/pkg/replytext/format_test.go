package replytext_test

import (
	"strconv"
	"strings"
	"testing"

	"koinvote/internal/pkg/replytext"
)

// FormatPlaintextV2 and Plaintext.Unix (spec 2, 2.1, 2.2).

// Every v2 plaintext of the vectors is written back from its own four
// values: the vector without its account part, byte for byte, and it reads
// back as those values.
func TestFormatPlaintextV2WritesEveryV2Vector(t *testing.T) {
	n := 0
	for _, c := range loadVectors(t).Plaintexts {
		if c.Format != 2 {
			continue
		}
		n++
		want := c.Plaintext
		if c.Account != nil {
			want = strings.TrimSuffix(want, " | account:"+*c.Account)
		}
		got, err := replytext.FormatPlaintextV2(c.AnswerSHA256, c.EventID, c.TS, c.Nonce)
		if err != nil || got != want {
			t.Errorf("%q: FormatPlaintextV2(%q, %q, %q, %q) = %q, %v; want %q", c.Plaintext, c.AnswerSHA256, c.EventID, c.TS, c.Nonce, got, err, want)
			continue
		}
		p, ok := replytext.ParsePlaintext(got)
		if !ok || p.Format != 2 || p.AnswerSHA256 != c.AnswerSHA256 || p.EventID != c.EventID || p.Timestamp != c.TS || p.Nonce != c.Nonce || p.Account != "" {
			t.Errorf("%q reads back as %+v, %v", got, p, ok)
		}
	}
	if n != 8 {
		t.Fatalf("%d v2 plaintext vectors, want 8", n)
	}
}

// A value that ParsePlaintext would not read in its place (spec 2.1) is an
// error, and nothing is written: never a plaintext that reads back as
// something else, or not at all.
func TestFormatPlaintextV2RefusesAValueThatWouldNotReadBack(t *testing.T) {
	const (
		hash  = "27d54350d074492a0ff9ac51766b0a139f9c47ca1ff50020383fb69471e9c077"
		event = "01M89SBEMHMABNXKYX4N2SWSVZ"
		ts    = "1766400000"
		nonce = "3f9a1c07be"
	)
	if got, err := replytext.FormatPlaintextV2(hash, event, ts, nonce); err != nil ||
		got != "koinvote.com | type:reply | answer:SHA256("+hash+") | event_id:"+event+" | ts:"+ts+" | nonce:"+nonce {
		t.Fatalf("the well-formed values give %q, %v", got, err)
	}
	cases := []struct {
		name                   string
		hash, event, ts, nonce string
	}{
		{"hash in upper case", strings.ToUpper(hash), event, ts, nonce},
		{"hash with one upper-case digit", "A" + hash[1:], event, ts, nonce},
		{"hash of 63 digits", hash[:63], event, ts, nonce},
		{"hash of 65 digits", hash + "0", event, ts, nonce},
		{"hash with a non-hex letter", "g" + hash[1:], event, ts, nonce},
		{"empty hash", "", event, ts, nonce},
		{"hash with a line break", hash[:63] + "\n", event, ts, nonce},
		{"empty event id", hash, "", ts, nonce},
		{"event id with a space", hash, "01M89 SBE", ts, nonce},
		{"event id with a |", hash, "01M89|SBE", ts, nonce},
		{"event id with the separator", hash, "01M89 | SBE", ts, nonce},
		{"event id with a :", hash, "01M89:SBE", ts, nonce},
		{"event id with a line break", hash, "01M89SBE\nMHMA", ts, nonce},
		{"event id with a trailing line break", hash, event + "\n", ts, nonce},
		{"event id of 65 characters", hash, strings.Repeat("E", 65), ts, nonce},
		{"event id with a non-ASCII letter", hash, "01M89SBÉ", ts, nonce},
		{"empty time", hash, event, "", nonce},
		{"time with a leading zero", hash, event, "01766400000", nonce},
		{"time zero", hash, event, "0", nonce},
		{"time of 19 digits", hash, event, "1000000000000000000", nonce},
		{"negative time", hash, event, "-1766400000", nonce},
		{"time with a plus sign", hash, event, "+1766400000", nonce},
		{"time with an Arabic-Indic digit", hash, event, "176640000\u0660", nonce},
		{"time in full-width digits", hash, event, "\uff11\uff17\uff16\uff16", nonce},
		{"time with a line break", hash, event, ts + "\n", nonce},
		{"time with a space", hash, event, " " + ts, nonce},
		{"time with a letter", hash, event, "1766400000a", nonce},
		{"empty nonce", hash, event, ts, ""},
		{"nonce with _", hash, event, ts, "3f9a_c07be"},
		{"nonce with -", hash, event, ts, "3f9a-c07be"},
		{"nonce with a line break", hash, event, ts, nonce + "\n"},
		{"nonce with a carriage return", hash, event, ts, nonce + "\r"},
		{"nonce with a space", hash, event, ts, "3f9a c07be"},
		{"nonce with the account part", hash, event, ts, nonce + " | account:login"},
		{"nonce of 33 characters", hash, event, ts, strings.Repeat("n", 33)},
	}
	for _, c := range cases {
		got, err := replytext.FormatPlaintextV2(c.hash, c.event, c.ts, c.nonce)
		if err == nil || got != "" {
			t.Errorf("%s: FormatPlaintextV2(%q, %q, %q, %q) = %q, %v; want an error and nothing written", c.name, c.hash, c.event, c.ts, c.nonce, got, err)
		}
	}
}

// What FormatPlaintextV2 writes for any values it takes reads back as those
// values: a value at each length limit and with every character class.
func TestFormatPlaintextV2ReadsBackAtTheLimits(t *testing.T) {
	hash := strings.Repeat("0123456789abcdef", 4)
	for _, c := range []struct{ event, ts, nonce string }{
		{"a", "1", "n"},
		{strings.Repeat("Az09_-", 10) + "Zz_-", "999999999999999999", strings.Repeat("aZ9", 10) + "Q1"},
		{"_", "100000000000000000", "0"},
		{"-", "9", "Z"},
	} {
		s, err := replytext.FormatPlaintextV2(hash, c.event, c.ts, c.nonce)
		if err != nil {
			t.Errorf("FormatPlaintextV2(%q, %q, %q): %v", c.event, c.ts, c.nonce, err)
			continue
		}
		p, ok := replytext.ParsePlaintext(s)
		want := replytext.Plaintext{Format: 2, AnswerSHA256: hash, EventID: c.event, Timestamp: c.ts, Nonce: c.nonce}
		if !ok || p != want {
			t.Errorf("%q reads back as %+v, %v; want %+v", s, p, ok, want)
		}
	}
}

// For a v2 plaintext Unix is the ts: value, up to the 18 digits spec 2.1
// allows.
func TestUnixOfAV2Plaintext(t *testing.T) {
	for _, c := range []struct {
		ts   string
		want int64
	}{
		{"1", 1},
		{"1766400000", 1766400000},
		{"999999999999999999", 999999999999999999},
		{"1766400000000", 1766400000000}, // as written: no millisecond rule
	} {
		s := "koinvote.com | type:reply | answer:SHA256(" + strings.Repeat("ab", 32) + ") | event_id:E | ts:" + c.ts + " | nonce:n"
		for _, withAccount := range []string{s, s + " | account:login", s + " | account:bind"} {
			p, ok := replytext.ParsePlaintext(withAccount)
			if !ok {
				t.Fatalf("%q is not read", withAccount)
			}
			if got, ok := p.Unix(); !ok || got != c.want {
				t.Errorf("%q: Unix() = %d, %v; want %d", withAccount, got, ok, c.want)
			}
		}
	}
	// Every v2 vector.
	for _, c := range loadVectors(t).Plaintexts {
		if c.Format != 2 {
			continue
		}
		p, _ := replytext.ParsePlaintext(c.Plaintext)
		got, ok := p.Unix()
		if !ok || strconv.FormatInt(got, 10) != c.TS {
			t.Errorf("%q: Unix() = %d, %v; want %s", c.Plaintext, got, ok, c.TS)
		}
	}
}

// For a v1 plaintext the time part is only known not to be empty (spec 2.1),
// so Unix says ok only for a positive decimal number that fits an int64.
func TestUnixOfAV1Plaintext(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	for _, c := range []struct {
		ts   string
		want int64
		ok   bool
	}{
		{"1766400000", 1766400000, true},
		{"1", 1, true},
		{"9223372036854775807", 9223372036854775807, true},
		{"1766400000000", 1766400000000, true}, // as written: no millisecond rule here
		{"+5", 0, false},
		{"+1766400000", 0, false},
		{"0012", 0, false},
		{"01766400000", 0, false},
		{"not-a-time", 0, false},
		{" ", 0, false},
		{"\t", 0, false},
		{" 1766400000", 0, false},
		{"1766400000\n", 0, false},
		{"-1766400000", 0, false},
		{"-1", 0, false},
		{"0", 0, false},
		{"9223372036854775808", 0, false},
		{"99999999999999999999999", 0, false},
		{"1766400000.5", 0, false},
		{"0x69", 0, false},
		{"1e9", 0, false},
		{"\u0661\u0667\u0666\u0666", 0, false},
	} {
		s := "koinvote.com | type:single | SHA256(" + hash + ") | E | " + c.ts + " | n"
		p, ok := replytext.ParsePlaintext(s)
		if !ok || p.Format != 1 {
			t.Fatalf("%q is not read as v1", s)
		}
		got, gotOK := p.Unix()
		if gotOK != c.ok || (c.ok && got != c.want) {
			t.Errorf("v1 time %q: Unix() = %d, %v; want %d, %v", c.ts, got, gotOK, c.want, c.ok)
		}
	}
	// The v1 vectors: the one whose time part is "not-a-time" has none.
	for _, c := range loadVectors(t).Plaintexts {
		if c.Format != 1 {
			continue
		}
		p, _ := replytext.ParsePlaintext(c.Plaintext)
		got, ok := p.Unix()
		if c.TS == "not-a-time" {
			if ok {
				t.Errorf("%q: Unix() = %d, true for a time that is not a number", c.Plaintext, got)
			}
			continue
		}
		if !ok || strconv.FormatInt(got, 10) != c.TS {
			t.Errorf("%q: Unix() = %d, %v; want %s", c.Plaintext, got, ok, c.TS)
		}
	}
}

// The zero Plaintext names no time.
func TestUnixOfTheZeroPlaintext(t *testing.T) {
	if got, ok := (replytext.Plaintext{}).Unix(); got != 0 || ok {
		t.Fatalf("Unix() = %d, %v; want 0, false", got, ok)
	}
}
