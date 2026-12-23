package check_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"koinvote/check"
)

// Spec §7 B-26, format in §3.6.
func TestParsePlaintextGolden(t *testing.T) {
	g := loadGolden(t)
	for _, r := range g.Requests {
		p, ok := check.ParsePlaintext(r.Plaintext)
		if !ok {
			t.Errorf("%s: %q not parsed", r.ID, r.Plaintext)
			continue
		}
		if p.Kind != r.Kind {
			t.Errorf("%s: Kind %q, want %q", r.ID, p.Kind, r.Kind)
		}
		if hex.EncodeToString(p.AnswerHash[:]) != r.AnswerHash {
			t.Errorf("%s: AnswerHash %x, want %s", r.ID, p.AnswerHash, r.AnswerHash)
		}
		parts := strings.Split(r.Plaintext, " | ")
		if p.EventID != parts[3] || p.NonceTimestamp != parts[4] || p.RandomCode != parts[5] {
			t.Errorf("%s: EventID %q, NonceTimestamp %q, RandomCode %q; want %q, %q, %q", r.ID, p.EventID, p.NonceTimestamp, p.RandomCode, parts[3], parts[4], parts[5])
		}
	}
}

func TestParsePlaintextFields(t *testing.T) {
	h := "85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e"
	in := "koinvote.com | type:open | SHA256(" + h + ") | 01JEVENT | 1765000000 | a1B2c3D4e5"
	p, ok := check.ParsePlaintext(in)
	if !ok {
		t.Fatalf("%q not parsed", in)
	}
	// Format 1 since 1.2.0 (answer v2 spec 1.2: Plaintext has Format and
	// Account).
	want := check.Plaintext{Format: 1, Kind: "open", EventID: "01JEVENT", NonceTimestamp: "1765000000", RandomCode: "a1B2c3D4e5"}
	b, _ := hex.DecodeString(h)
	copy(want.AnswerHash[:], b)
	if p != want {
		t.Errorf("got %+v, want %+v", p, want)
	}
}

func TestParsePlaintextRejects(t *testing.T) {
	h := "85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e"
	good := "koinvote.com | type:single | SHA256(" + h + ") | ev | 1 | n"
	if _, ok := check.ParsePlaintext(good); !ok {
		t.Fatalf("control %q not parsed", good)
	}
	cases := map[string]string{
		"capital hex":              "koinvote.com | type:single | SHA256(" + strings.ToUpper(h) + ") | ev | 1 | n",
		"one capital hex digit":    "koinvote.com | type:single | SHA256(" + h[:63] + "E) | ev | 1 | n",
		"63 hex digits":            "koinvote.com | type:single | SHA256(" + h[:63] + ") | ev | 1 | n",
		"65 hex digits":            "koinvote.com | type:single | SHA256(" + h + "0) | ev | 1 | n",
		"non-hex digit":            "koinvote.com | type:single | SHA256(" + h[:63] + "g) | ev | 1 | n",
		"no SHA256(":               "koinvote.com | type:single | " + h + " | ev | 1 | n",
		"no closing parenthesis":   "koinvote.com | type:single | SHA256(" + h + " | ev | 1 | n",
		"sha256( in lower case":    "koinvote.com | type:single | sha256(" + h + ") | ev | 1 | n",
		"7 parts":                  good + " | extra",
		"5 parts":                  "koinvote.com | type:single | SHA256(" + h + ") | ev | 1",
		"type:multi":               "koinvote.com | type:multi | SHA256(" + h + ") | ev | 1 | n",
		"type:Single":              "koinvote.com | type:Single | SHA256(" + h + ") | ev | 1 | n",
		"single without type:":     "koinvote.com | single | SHA256(" + h + ") | ev | 1 | n",
		"event ID empty":           "koinvote.com | type:single | SHA256(" + h + ") |  | 1 | n",
		"timestamp empty":          "koinvote.com | type:single | SHA256(" + h + ") | ev |  | n",
		"random code empty":        "koinvote.com | type:single | SHA256(" + h + ") | ev | 1 | ",
		"leading space":            " " + good,
		"no space before |":        "koinvote.com| type:single | SHA256(" + h + ") | ev | 1 | n",
		"no space after |":         "koinvote.com |type:single | SHA256(" + h + ") | ev | 1 | n",
		"another site":             "koinvote.org | type:single | SHA256(" + h + ") | ev | 1 | n",
		"KOINVOTE.COM":             "KOINVOTE.COM | type:single | SHA256(" + h + ") | ev | 1 | n",
		"format before 2026-02-11": "koinvote.com | type:single | Yes | ev | 1 | n",
		"empty":                    "",
		"BIP-322 test message":     "Hello World",
	}
	for name, in := range cases {
		if p, ok := check.ParsePlaintext(in); ok {
			t.Errorf("%s: %q parsed as %+v", name, in, p)
		}
	}
}

// Spec §7 B-27: AnswerHash is the backend's rule exactly (§3.6).
func TestAnswerHashGolden(t *testing.T) {
	g := loadGolden(t)
	if len(g.Answers) == 0 {
		t.Fatal("golden has no answers")
	}
	for _, a := range g.Answers {
		got, err := check.AnswerHash(a.Kind, a.Answer)
		if err != nil {
			t.Errorf("%s %q: %v", a.Kind, a.Answer, err)
			continue
		}
		if hex.EncodeToString(got[:]) != a.AnswerHash {
			t.Errorf("%s %q: %x, want %s", a.Kind, a.Answer, got, a.AnswerHash)
		}
	}
}

func TestAnswerHashRules(t *testing.T) {
	sum := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	cases := []struct {
		name, kind, answer string
		want               [32]byte
	}{
		{"single is not trimmed", "single", "  Yes  ", sum("  Yes  ")},
		{"single Yes", "single", "Yes", sum("Yes")},
		{"open is trimmed", "open", "  Yes \n", sum("Yes")},
		{"open trims U+0085", "open", "\u0085Yes\u0085", sum("Yes")},
		{"open trims ideographic space", "open", "\u3000全形空白\u3000", sum("全形空白")},
		{"open keeps U+FEFF", "open", "\ufeffYes", sum("\ufeffYes")},
		{"open keeps U+200B", "open", "\u200bzw\u200b", sum("\u200bzw\u200b")},
		{"open keeps U+180E", "open", "\u180ex", sum("\u180ex")},
		{"open keeps inner line breaks", "open", "\n第一行\n第二行\n", sum("第一行\n第二行")},
		{"no normalisation: e + combining acute", "open", "e\u0301", sum("e\u0301")},
		{"no normalisation: precomposed é", "open", "\u00e9", sum("\u00e9")},
		{"empty open", "open", "   ", sum("")},
	}
	for _, c := range cases {
		got, err := check.AnswerHash(c.kind, c.answer)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: %x, want %x", c.name, got, c.want)
		}
	}
	a, _ := check.AnswerHash("open", "e\u0301")
	b, _ := check.AnswerHash("open", "\u00e9")
	if a == b {
		t.Error("the two spellings of é hash the same; AnswerHash must not normalise")
	}

	for _, kind := range []string{"", "multi", "Single", "OPEN", "single ", "type:single"} {
		if _, err := check.AnswerHash(kind, "Yes"); err == nil {
			t.Errorf("kind %q: no error", kind)
		}
	}
}
