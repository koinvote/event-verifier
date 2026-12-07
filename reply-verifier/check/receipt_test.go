package check_test

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"koinvote/check"
)

func readReceipt(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(receiptsDir, name))
	if err != nil {
		t.Fatalf("%v (fixtures: UPDATE_GOLDEN=1 go test ./check -run TestReceiptFixturesUpToDate)", err)
	}
	return b
}

// Spec §7 B-28, steps in §3.7.
func TestCheckReceiptFixtures(t *testing.T) {
	pub := testReceiptPublicKey()
	testKeys := map[string]ed25519.PublicKey{"kvtest_1": pub}
	none := map[string]ed25519.PublicKey{}

	cases := []struct {
		name     string
		file     string
		keys     map[string]ed25519.PublicKey
		override ed25519.PublicKey
		class    check.ReceiptClass
		reason   string // R-NOT
		field    string // R-DIFF
		used     bool   // UsedOverride, checked on ReceiptOK only
	}{
		{"single, override", "valid-single.json", none, pub, check.ReceiptOK, "", "", true},
		{"multisig, override", "valid-multisig.json", none, pub, check.ReceiptOK, "", "", true},
		{"single, key table", "valid-single.json", testKeys, nil, check.ReceiptOK, "", "", false},
		{"multisig, key table", "valid-multisig.json", testKeys, nil, check.ReceiptOK, "", "", false},
		{"override wins over the key table", "valid-single.json", map[string]ed25519.PublicKey{"kvtest_1": otherReceiptPublicKey()}, pub, check.ReceiptOK, "", "", true},
		{"referral_code a string", "referral-string.json", none, pub, check.ReceiptOK, "", "", true},
		{"referral_code absent", "referral-absent.json", none, pub, check.ReceiptOK, "", "", true},
		{"referral_code null", "valid-single.json", none, pub, check.ReceiptOK, "", "", true},
		{"unknown field", "unknown-field.json", none, pub, check.ReceiptOK, "", "", true},

		{"plaintext changed", "diff-plaintext.json", none, pub, check.ReceiptFieldsDiffer, "", "plaintext", false},
		{"addr changed", "diff-addr.json", none, pub, check.ReceiptFieldsDiffer, "", "addr", false},
		{"user_sig changed", "diff-user_sig.json", none, pub, check.ReceiptFieldsDiffer, "", "user_sig", false},
		{"kid changed", "diff-kid.json", none, pub, check.ReceiptFieldsDiffer, "", "kid", false},
		{"timestamp changed", "diff-timestamp.json", none, pub, check.ReceiptFieldsDiffer, "", "timestamp", false},
		{"payload ends |x=y, signed", "diff-extra-segment.json", none, pub, check.ReceiptFieldsDiffer, "", "kid", false},

		{"payload changed, not signed again", "bad-signature.json", none, pub, check.ReceiptBadSignature, "", "", false},
		{"wrong override", "valid-single.json", none, otherReceiptPublicKey(), check.ReceiptBadSignature, "", "", false},
		{"wrong key in the table", "valid-single.json", map[string]ed25519.PublicKey{"kvtest_1": otherReceiptPublicKey()}, nil, check.ReceiptBadSignature, "", "", false},
		{"built-in kvpub_2, signed with the test key", "kvpub_2-test-key.json", check.BuiltinReceiptKeys, nil, check.ReceiptBadSignature, "", "", false},
		{"kvpub_2 receipt with the right override", "kvpub_2-test-key.json", check.BuiltinReceiptKeys, pub, check.ReceiptOK, "", "", true},

		{"kid not in an empty table", "valid-single.json", none, nil, check.ReceiptUnknownKID, "", "", false},
		{"kid not in the built-in table", "valid-single.json", check.BuiltinReceiptKeys, nil, check.ReceiptUnknownKID, "", "", false},
		{"kid not in the table, override given", "valid-single.json", check.BuiltinReceiptKeys, pub, check.ReceiptOK, "", "", true},

		{"version 1.1", "version-1.1.json", none, pub, check.ReceiptBadVersion, "", "", false},
		{"alg ED25519", "alg-ED25519.json", none, pub, check.ReceiptBadAlg, "", "", false},

		{"not JSON", "not-json.json", none, pub, check.ReceiptNotReceipt, "not JSON", "", false},
		{"top level an array", "top-level-array.json", none, pub, check.ReceiptNotReceipt, "not JSON", "", false},
		// SPEC-AMBIGUITY: with no server_sig at all, §2.8.3 could name
		// "server_sig" or its first required field. §3.7 step 3 lists the
		// required string fields as server_sig.{alg,sig,payload} and returns
		// the first missing one in that order: server_sig.alg.
		{"server_sig missing", "missing-server_sig.json", none, pub, check.ReceiptNotReceipt, `missing field "server_sig.alg"`, "", false},
		{"server_sig.payload null", "payload-null.json", none, pub, check.ReceiptNotReceipt, `missing field "server_sig.payload"`, "", false},
		{"addr null", "addr-null.json", none, pub, check.ReceiptNotReceipt, `missing field "addr"`, "", false},
		{"timestamp a number", "timestamp-number.json", none, pub, check.ReceiptNotReceipt, `missing field "timestamp"`, "", false},
		{"receipt_id and kid missing: the first in order", "missing-receipt_id-and-kid.json", none, pub, check.ReceiptNotReceipt, `missing field "receipt_id"`, "", false},
		{"sig 63 bytes", "sig-63-bytes.json", none, pub, check.ReceiptNotReceipt, "server_sig.sig is not Base64 of a 64-byte signature", "", false},
		{"sig not Base64", "sig-not-base64.json", none, pub, check.ReceiptNotReceipt, "server_sig.sig is not Base64 of a 64-byte signature", "", false},
	}

	for _, c := range cases {
		got := check.CheckReceipt(readReceipt(t, c.file), c.keys, c.override)
		if got.Class != c.class {
			t.Errorf("%s (%s): Class %d, want %d (result %+v)", c.name, c.file, got.Class, c.class, got)
			continue
		}
		if c.class == check.ReceiptNotReceipt && got.Reason != c.reason {
			t.Errorf("%s: Reason %q, want %q", c.name, got.Reason, c.reason)
		}
		if c.class == check.ReceiptFieldsDiffer && got.FirstDifference != c.field {
			t.Errorf("%s: FirstDifference %q, want %q", c.name, got.FirstDifference, c.field)
		}
		if c.class == check.ReceiptOK && got.UsedOverride != c.used {
			t.Errorf("%s: UsedOverride %v, want %v", c.name, got.UsedOverride, c.used)
		}
	}
}

// The parsed fields are filled in whenever they could be read (§5.2): the CLI
// takes the address, plaintext and signature to check, and the version, alg
// and kid it names in R-VER, R-ALG and R-KID, from them.
func TestCheckReceiptFillsFields(t *testing.T) {
	single, multi, other := fixtureSources(t)
	pub := testReceiptPublicKey()

	for _, c := range []struct {
		file string
		want receiptFields
	}{
		{"valid-single.json", single},
		{"valid-multisig.json", multi},
		{"diff-addr.json", func() receiptFields { f := single; f.Addr = other.Addr; return f }()},
		{"diff-plaintext.json", func() receiptFields { f := single; f.Plaintext = f.Plaintext[:len(f.Plaintext)-1] + "6"; return f }()},
		{"version-1.1.json", func() receiptFields { f := single; f.Version = "1.1"; return f }()},
		{"bad-signature.json", single},
	} {
		got := check.CheckReceipt(readReceipt(t, c.file), nil, pub).Receipt
		want := check.Receipt{
			Version: c.want.Version, ReceiptID: c.want.ReceiptID, EventID: c.want.EventID, Addr: c.want.Addr,
			Plaintext: c.want.Plaintext, UserSig: c.want.UserSig, Timestamp: c.want.Timestamp, KID: c.want.KID,
		}
		got.Alg, got.Sig, got.Payload = "", "", ""
		if got != want {
			t.Errorf("%s: Receipt\n got  %+v\n want %+v", c.file, got, want)
		}
	}

	r := check.CheckReceipt(readReceipt(t, "valid-single.json"), nil, pub).Receipt
	if r.Alg != "ed25519" || r.Payload != payloadOf(single) || r.Sig != signPayload(payloadOf(single)) {
		t.Errorf("server_sig fields: alg %q, sig %q, payload %q", r.Alg, r.Sig, r.Payload)
	}
	if r := check.CheckReceipt(readReceipt(t, "alg-ED25519.json"), nil, pub); r.Class != check.ReceiptBadAlg || r.Receipt.Alg != "ED25519" {
		t.Errorf("alg-ED25519.json: class %d, Receipt.Alg %q", r.Class, r.Receipt.Alg)
	}
	if r := check.CheckReceipt(readReceipt(t, "valid-single.json"), nil, nil); r.Class != check.ReceiptUnknownKID || r.Receipt.KID != "kvtest_1" {
		t.Errorf("unknown kid: class %d, Receipt.KID %q", r.Class, r.Receipt.KID)
	}
}

// Step 1: the size limit is 262,144 bytes, inclusive; step 2: other non-JSON.
func TestCheckReceiptSizeAndShape(t *testing.T) {
	pub := testReceiptPublicKey()
	valid := readReceipt(t, "valid-single.json")

	atLimit := append(append([]byte(nil), valid...), bytes.Repeat([]byte(" "), 262144-len(valid))...)
	if got := check.CheckReceipt(atLimit, nil, pub); got.Class != check.ReceiptOK {
		t.Errorf("262,144 bytes (valid receipt and spaces): Class %d, Reason %q, want ReceiptOK", got.Class, got.Reason)
	}
	over := append(atLimit, ' ')
	if got := check.CheckReceipt(over, nil, pub); got.Class != check.ReceiptNotReceipt || got.Reason != "larger than 262144 bytes" {
		t.Errorf("262,145 bytes: Class %d, Reason %q", got.Class, got.Reason)
	}

	for name, raw := range map[string][]byte{
		"empty":         {},
		"null":          []byte("null"),
		"a string":      []byte(`"receipt"`),
		"a number":      []byte("1"),
		"two objects":   append(append(append([]byte(nil), valid...), ' '), valid...),
		"not JSON text": []byte("version=1.0|receipt_id=x"),
	} {
		if got := check.CheckReceipt(raw, nil, pub); got.Class != check.ReceiptNotReceipt || got.Reason != "not JSON" {
			t.Errorf("%s: Class %d, Reason %q, want ReceiptNotReceipt and \"not JSON\"", name, got.Class, got.Reason)
		}
	}
}

// Spec §7 B-29, §9 item 5 (decided: the list the production site publishes,
// kvpub_1 included).
func TestBuiltinReceiptKeys(t *testing.T) {
	for _, kid := range []string{"kvpub_1", "kvpub_2"} {
		k, ok := check.BuiltinReceiptKeys[kid]
		if !ok {
			t.Errorf("BuiltinReceiptKeys has no %s", kid)
			continue
		}
		if len(k) != ed25519.PublicKeySize {
			t.Errorf("%s is %d bytes, want 32", kid, len(k))
		}
	}
	seen := map[string]string{}
	for kid, k := range check.BuiltinReceiptKeys {
		if len(k) != ed25519.PublicKeySize {
			t.Errorf("%s is %d bytes, want 32", kid, len(k))
		}
		if prev, dup := seen[string(k)]; dup {
			t.Errorf("%s and %s are the same key", prev, kid)
		}
		seen[string(k)] = kid
		if bytes.Equal(k, testReceiptPublicKey()) {
			t.Errorf("%s is the test key", kid)
		}
	}
}
