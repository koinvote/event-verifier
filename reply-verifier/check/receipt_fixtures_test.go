package check_test

// The receipt fixtures under testdata/receipts/ (spec §7 B-28) and the
// program that makes them.
//
// They are signed with a test key, ed25519.NewKeyFromSeed(SHA-256(
// "koinvote-reply-verifier/test-receipt-key/v1")), never with a Koinvote
// server key. The signed payload is written out by plain string
// concatenation in the backend's format (reply.go createReceipt), not by any
// code of package check, so a mistake in check cannot hide in its own test
// data. The JSON keeps the backend's key order (receipt_response.go) and is
// compact, as the site's JSON.stringify download is.
//
// TestReceiptFixturesUpToDate regenerates them in memory and fails if a file
// differs, is missing, or is left over. After an intended change:
//
//	UPDATE_GOLDEN=1 go test ./check -run TestReceiptFixturesUpToDate
//
// Run exactly that: UPDATE_GOLDEN=1 on the whole module would also rewrite the
// vendored backend manifest, which must never be regenerated here (spec §4.4).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const testReceiptSeedText = "koinvote-reply-verifier/test-receipt-key/v1"

func testReceiptKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(testReceiptSeedText))
	return ed25519.NewKeyFromSeed(seed[:])
}

func testReceiptPublicKey() ed25519.PublicKey {
	return testReceiptKey().Public().(ed25519.PublicKey)
}

// otherReceiptPublicKey is a key that signed none of the fixtures.
func otherReceiptPublicKey() ed25519.PublicKey {
	seed := sha256.Sum256([]byte("koinvote-reply-verifier/test-receipt-key/other"))
	return ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
}

// receiptFields are the eight signed fields, as the JSON states them.
type receiptFields struct {
	Version, ReceiptID, EventID, Addr, Plaintext, UserSig, Timestamp, KID string
}

// payloadOf is the server's signed text (spec §3.7), concatenated literally.
func payloadOf(f receiptFields) string {
	return "version=" + f.Version +
		"|receipt_id=" + f.ReceiptID +
		"|event_id=" + f.EventID +
		"|addr=" + f.Addr +
		"|plaintext=" + f.Plaintext +
		"|user_sig=" + f.UserSig +
		"|timestamp=" + f.Timestamp +
		"|kid=" + f.KID
}

func signPayload(payload string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(testReceiptKey(), []byte(payload)))
}

// --- a JSON object that keeps its key order ------------------------------------

type member struct {
	key   string
	value any // string, nil, int, jsonObject, rawJSON
}

type jsonObject []member

type rawJSON string

func (o jsonObject) set(key string, v any) jsonObject {
	out := append(jsonObject(nil), o...)
	for i := range out {
		if out[i].key == key {
			out[i].value = v
			return out
		}
	}
	return append(out, member{key, v})
}

func (o jsonObject) without(keys ...string) jsonObject {
	var out jsonObject
	for _, m := range o {
		drop := false
		for _, k := range keys {
			drop = drop || m.key == k
		}
		if !drop {
			out = append(out, m)
		}
	}
	return out
}

func (o jsonObject) setServerSig(key string, v any) jsonObject {
	for _, m := range o {
		if m.key == "server_sig" {
			return o.set("server_sig", m.value.(jsonObject).set(key, v))
		}
	}
	panic("no server_sig")
}

func writeJSONValue(buf *bytes.Buffer, v any) {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case string:
		enc := json.NewEncoder(buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(x)
		buf.Truncate(buf.Len() - 1) // Encode adds a newline
	case int:
		buf.WriteString(strconv.Itoa(x))
	case rawJSON:
		buf.WriteString(string(x))
	case jsonObject:
		buf.WriteByte('{')
		for i, m := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONValue(buf, m.key)
			buf.WriteByte(':')
			writeJSONValue(buf, m.value)
		}
		buf.WriteByte('}')
	default:
		panic("unsupported JSON value")
	}
}

func (o jsonObject) bytes() []byte {
	var buf bytes.Buffer
	writeJSONValue(&buf, o)
	return buf.Bytes()
}

// receiptObject is a receipt as the API returns it, signed over payload.
func receiptObject(f receiptFields, alg, sig, payload string) jsonObject {
	return jsonObject{
		{"version", f.Version},
		{"receipt_id", f.ReceiptID},
		{"event_id", f.EventID},
		{"addr", f.Addr},
		{"plaintext", f.Plaintext},
		{"user_sig", f.UserSig},
		{"timestamp", f.Timestamp},
		{"kid", f.KID},
		{"server_sig", jsonObject{{"alg", alg}, {"sig", sig}, {"payload", payload}}},
		{"referral_code", nil},
	}
}

func signedReceipt(f receiptFields) jsonObject {
	p := payloadOf(f)
	return receiptObject(f, "ed25519", signPayload(p), p)
}

// fixtureSources are the replies inside the receipts: qr_wallets.json
// krux-84-0-0 (single, BIP-137 P2WPKH) and golden r-wsh-v0-single (2-of-3
// P2WSH), plus krux-84-0-5 for fields swapped in.
func fixtureSources(t *testing.T) (single, multi, other receiptFields) {
	t.Helper()
	qr := loadQRWallets(t)
	s := qrByID(t, qr, "krux-84-0-0")
	o := qrByID(t, qr, "krux-84-0-5")
	m := loadGolden(t).request(t, "r-wsh-v0-single")
	event := func(plaintext string) string { return strings.Split(plaintext, " | ")[3] }
	single = receiptFields{
		Version: "1.0", ReceiptID: "rpt_01JRVTEST00000000000000001", EventID: event(s.Message),
		Addr: s.Address, Plaintext: s.Message, UserSig: s.Signature,
		Timestamp: "2026-12-07T00:00:00Z", KID: "kvtest_1",
	}
	multi = receiptFields{
		Version: "1.0", ReceiptID: "rpt_01JRVTEST00000000000000002", EventID: event(m.Plaintext),
		Addr: m.Address, Plaintext: m.Plaintext, UserSig: m.Full,
		Timestamp: "2026-12-07T00:00:01Z", KID: "kvtest_1",
	}
	other = receiptFields{Addr: o.Address, UserSig: o.Signature}
	return single, multi, other
}

// receiptFixtures returns every fixture file: name -> content.
func receiptFixtures(t *testing.T) map[string][]byte {
	t.Helper()
	single, multi, other := fixtureSources(t)
	valid := signedReceipt(single)
	payload := payloadOf(single)
	sig := signPayload(payload)

	// JSON field changed after signing; payload and signature untouched.
	changed := func(edit func(f *receiptFields)) jsonObject {
		f := single
		edit(&f)
		return receiptObject(f, "ed25519", sig, payload)
	}

	rawSig, _ := base64.StdEncoding.DecodeString(sig)
	v11 := single
	v11.Version = "1.1"
	kvpub2 := single
	kvpub2.KID = "kvpub_2"
	extended := payload + "|x=y"
	tamperedPayload := strings.Replace(payload, "|timestamp=2026-12-07T00:00:00Z|", "|timestamp=2026-12-07T00:00:09Z|", 1)
	if tamperedPayload == payload {
		t.Fatal("tampered payload is unchanged")
	}

	out := map[string]jsonObject{
		"valid-single.json":               valid,
		"valid-multisig.json":             signedReceipt(multi),
		"referral-string.json":            valid.set("referral_code", "REF123"),
		"referral-absent.json":            valid.without("referral_code"),
		"unknown-field.json":              valid.set("issued_by", "koinvote-test"),
		"diff-plaintext.json":             changed(func(f *receiptFields) { f.Plaintext = f.Plaintext[:len(f.Plaintext)-1] + "6" }),
		"diff-addr.json":                  changed(func(f *receiptFields) { f.Addr = other.Addr }),
		"diff-user_sig.json":              changed(func(f *receiptFields) { f.UserSig = other.UserSig }),
		"diff-kid.json":                   changed(func(f *receiptFields) { f.KID = "kvtest_2" }),
		"diff-timestamp.json":             changed(func(f *receiptFields) { f.Timestamp = "2026-12-07T00:00:09Z" }),
		"diff-extra-segment.json":         receiptObject(single, "ed25519", signPayload(extended), extended),
		"bad-signature.json":              receiptObject(single, "ed25519", sig, tamperedPayload),
		"version-1.1.json":                signedReceipt(v11),
		"alg-ED25519.json":                valid.setServerSig("alg", "ED25519"),
		"missing-server_sig.json":         valid.without("server_sig"),
		"payload-null.json":               valid.setServerSig("payload", nil),
		"sig-63-bytes.json":               valid.setServerSig("sig", base64.StdEncoding.EncodeToString(rawSig[:63])),
		"sig-not-base64.json":             valid.setServerSig("sig", "not base64!"),
		"addr-null.json":                  valid.set("addr", nil),
		"timestamp-number.json":           valid.set("timestamp", 1765065600),
		"missing-receipt_id-and-kid.json": valid.without("receipt_id", "kid"),
		"kvpub_2-test-key.json":           signedReceipt(kvpub2),
		"top-level-array.json":            jsonObject(nil), // replaced below
	}
	files := map[string][]byte{}
	for name, o := range out {
		files[name] = o.bytes()
	}
	files["top-level-array.json"] = append(append([]byte("["), valid.bytes()...), ']')
	files["not-json.json"] = []byte(`{"version":"1.0","receipt_id":"rpt_01JRVTEST00000000000000001","event_id":`)
	return files
}

func TestReceiptFixturesUpToDate(t *testing.T) {
	want := receiptFixtures(t)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(receiptsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		old, _ := filepath.Glob(filepath.Join(receiptsDir, "*"))
		for _, p := range old {
			if _, keep := want[filepath.Base(p)]; !keep {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
		}
		for name, b := range want {
			if err := os.WriteFile(filepath.Join(receiptsDir, name), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("wrote %d receipt fixtures", len(want))
		return
	}

	var names []string
	for name := range want {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		got, err := os.ReadFile(filepath.Join(receiptsDir, name))
		if err != nil {
			t.Errorf("%s: %v (regenerate: UPDATE_GOLDEN=1 go test ./check -run TestReceiptFixturesUpToDate)", name, err)
			continue
		}
		if !bytes.Equal(got, want[name]) {
			t.Errorf("%s differs from what the generator writes (regenerate only after an intended change: UPDATE_GOLDEN=1 go test ./check -run TestReceiptFixturesUpToDate)", name)
		}
	}
	present, _ := filepath.Glob(filepath.Join(receiptsDir, "*"))
	for _, p := range present {
		if _, ok := want[filepath.Base(p)]; !ok {
			t.Errorf("%s is not made by the generator", p)
		}
	}
}
