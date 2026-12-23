package cli_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"koinvote/internal/pkg/signature"
)

// signatureLines is what the CLI prints for the single-signature reply in a
// receipt whose JSON fields were changed: the vendored verifier's verdict on
// the JSON's addr, plaintext and user_sig (spec §3.7 after step 9).
func singleLines(t *testing.T, addr, plaintext, sig string) string {
	t.Helper()
	err := singleErr(t, addr, plaintext, sig)
	if errors.Is(err, signature.ErrAddressMismatch) {
		return ssMismatch + detail(err)
	}
	return ssInvalid + detail(err)
}

// Spec §7 C-45: the receipt fixtures through the CLI.
func TestRunReceipt(t *testing.T) {
	pub := testReceiptPubKeyBase64()
	withKey := func(name string) []string {
		return []string{"--receipt", receiptPath(t, name), "--receipt-pubkey", pub}
	}
	k := qrSig(t, "krux-84-0-0")
	m := golden(t, "r-wsh-v0-single")
	kHash := strings.TrimSuffix(strings.SplitN(k.Message, "SHA256(", 2)[1][:65], ")")

	t.Run("R-OK-OVR", func(t *testing.T) {
		expect(t, "single, no answer", run(t, withKey("valid-single.json"), ""), v0+rOKOverride+ssOK("BIP-137")+pV1+anSkip, 0)
		expect(t, "single, empty answer line", run(t, withKey("valid-single.json"), "\n"), v0+rOKOverride+ssOK("BIP-137")+pV1+anSkip, 0)
		expect(t, "single, wrong answer", run(t, withKey("valid-single.json"), "x\n"), v1+rOKOverride+ssOK("BIP-137")+pV1+anNO(sha("x"), kHash, false), 1)
		expect(t, "multisig, answer Yes", run(t, withKey("valid-multisig.json"), "Yes\n"), v0+rOKOverride+msOK(2, 3, 2)+pV1+anOK(m.AnswerHash), 0)
		expect(t, "multisig, answer padded", run(t, withKey("valid-multisig.json"), "  Yes  \n"), v0+rOKOverride+msOK(2, 3, 2)+pV1+anOK(m.AnswerHash), 0)
		for _, f := range []string{"referral-string.json", "referral-absent.json", "unknown-field.json"} {
			expect(t, f, run(t, withKey(f), ""), v0+rOKOverride+ssOK("BIP-137")+pV1+anSkip, 0)
		}
		// The override is used whatever the kid: kvpub_2 is in the built-in
		// list, but the key given wins.
		expect(t, "kvpub_2 kid, override", run(t, withKey("kvpub_2-test-key.json"), ""), v0+rOKOverride+ssOK("BIP-137")+pV1+anSkip, 0)
		// Only the answer is read from stdin.
		expect(t, "stdin has more lines", run(t, withKey("valid-multisig.json"), "Yes\nNo\nmore\n"), v0+rOKOverride+msOK(2, 3, 2)+pV1+anOK(m.AnswerHash), 0)
	})

	t.Run("R-DIFF", func(t *testing.T) {
		for _, c := range []struct{ file, field string }{
			{"diff-plaintext.json", "plaintext"},
			{"diff-addr.json", "addr"},
			{"diff-user_sig.json", "user_sig"},
		} {
			addr, plaintext, sig := receiptJSON(t, c.file)
			expect(t, c.file, run(t, withKey(c.file), ""), v1+rDiff(c.field)+singleLines(t, addr, plaintext, sig)+pV1+anSkip, 1)
		}
		for _, c := range []struct{ file, field string }{
			{"diff-kid.json", "kid"},
			{"diff-timestamp.json", "timestamp"},
			{"diff-extra-segment.json", "kid"},
		} {
			// The reply itself is untouched: its signature is still valid,
			// and printed (§2.9: a NotValid receipt does not stop the checks).
			expect(t, c.file, run(t, withKey(c.file), ""), v1+rDiff(c.field)+ssOK("BIP-137")+pV1+anSkip, 1)
		}
	})

	t.Run("R-BADSIG", func(t *testing.T) {
		expect(t, "payload changed", run(t, withKey("bad-signature.json"), ""), v1+rBadSig+ssOK("BIP-137")+pV1+anSkip, 1)
		expect(t, "wrong override", run(t, []string{"--receipt", receiptPath(t, "valid-single.json"), "--receipt-pubkey", otherReceiptPubKeyBase64()}, ""), v1+rBadSig+ssOK("BIP-137")+pV1+anSkip, 1)
		// kvpub_2 is in the built-in list; the test key is not that key.
		expect(t, "built-in kvpub_2", run(t, []string{"--receipt", receiptPath(t, "kvpub_2-test-key.json")}, ""), v1+rBadSig+ssOK("BIP-137")+pV1+anSkip, 1)
		// The answer is still checked.
		expect(t, "answer still checked", run(t, []string{"--receipt", receiptPath(t, "bad-signature.json"), "--receipt-pubkey", pub}, "x\n"), v1+rBadSig+ssOK("BIP-137")+pV1+anNO(sha("x"), kHash, false), 1)
	})

	t.Run("file-level problems", func(t *testing.T) {
		// A value the receipt names is laid out as spec 6.6 allows
		// (expectReceiptValue).
		for _, c := range []struct {
			name, head, value, tail string
			args                    []string
		}{
			{"unknown kid", rKidHead, "kvtest_1", rKidTail, []string{"--receipt", receiptPath(t, "valid-single.json")}},
			{"version 1.1", rVerHead, "1.1", rVerTail, withKey("version-1.1.json")},
			{"alg ED25519", rAlgHead, "ED25519", rAlgTail, withKey("alg-ED25519.json")},
		} {
			expectReceiptValue(t, c.name, run(t, c.args, "Yes\n"), v2, c.head, c.tail, []string{`"` + c.value + `"`}, 2)
		}
		for _, c := range []struct {
			name string
			args []string
			line string
		}{
			{"not JSON", withKey("not-json.json"), rNot("not JSON")},
			{"array", withKey("top-level-array.json"), rNot("not JSON")},
			{"server_sig missing", withKey("missing-server_sig.json"), rNot(`missing field "server_sig.alg"`)},
			{"payload null", withKey("payload-null.json"), rNot(`missing field "server_sig.payload"`)},
			{"addr null", withKey("addr-null.json"), rNot(`missing field "addr"`)},
			{"timestamp a number", withKey("timestamp-number.json"), rNot(`missing field "timestamp"`)},
			{"first missing field", withKey("missing-receipt_id-and-kid.json"), rNot(`missing field "receipt_id"`)},
			{"sig 63 bytes", withKey("sig-63-bytes.json"), rNot("server_sig.sig is not Base64 of a 64-byte signature")},
			{"sig not Base64", withKey("sig-not-base64.json"), rNot("server_sig.sig is not Base64 of a 64-byte signature")},
		} {
			// Answer text on stdin changes nothing: the checks stop at the
			// receipt (§2.7 step 2) and print the verdict and that line only.
			expect(t, c.name, run(t, c.args, "Yes\n"), v2+c.line, 2)
		}
	})

	t.Run("size limit", func(t *testing.T) {
		valid, err := os.ReadFile(receiptPath(t, "valid-single.json"))
		if err != nil {
			t.Fatal(err)
		}
		at := append(append([]byte(nil), valid...), bytes.Repeat([]byte("\n"), 262144-len(valid))...)
		expect(t, "262,144 bytes", run(t, []string{"--receipt", writeFile(t, "r.json", at), "--receipt-pubkey", pub}, ""), v0+rOKOverride+ssOK("BIP-137")+pV1+anSkip, 0)
		over := append(at, '\n')
		expect(t, "262,145 bytes", run(t, []string{"--receipt", writeFile(t, "r.json", over), "--receipt-pubkey", pub}, ""), v2+rNot("larger than 262144 bytes"), 2)
		huge := append(at, bytes.Repeat([]byte(" "), 1<<20)...)
		expect(t, "1 MiB more", run(t, []string{"--receipt", writeFile(t, "r.json", huge), "--receipt-pubkey", pub}, ""), v2+rNot("larger than 262144 bytes"), 2)
	})
}

// Spec §7 C-46.
func TestRunReceiptFileAndAnswerFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "koinvote-receipt-none.json")
	assertCannotRead(t, "missing receipt", run(t, []string{"--receipt", missing}, "Yes\n"), "Receipt: cannot read the file: ", missing)

	m := golden(t, "r-wsh-v0-single")
	answer := writeFile(t, "answer.txt", []byte("Yes\n"))
	args := []string{"--receipt", receiptPath(t, "valid-multisig.json"), "--receipt-pubkey", testReceiptPubKeyBase64(), "--answer-file", answer}
	expect(t, "receipt and answer file", run(t, args, ""), v0+rOKOverride+msOK(2, 3, 2)+pV1+anOK(m.AnswerHash), 0)
	// With the answer from a file, stdin is not read for it.
	expect(t, "stdin ignored", run(t, args, "No\n"), v0+rOKOverride+msOK(2, 3, 2)+pV1+anOK(m.AnswerHash), 0)

	// Order of §2.7: the receipt (step 2) before the answer file (step 3).
	badAnswer := filepath.Join(t.TempDir(), "missing-answer.txt")
	expect(t, "bad receipt and bad answer file", run(t, []string{"--receipt", receiptPath(t, "not-json.json"), "--answer-file", badAnswer}, ""), v2+rNot("not JSON"), 2)
}
