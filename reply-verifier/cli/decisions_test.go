package cli_test

// Cases the spec's test list does not reach: the decisions of spec §11 item
// 3 for what neither the spec nor the tests settled, and the implementation's
// own choices where a receipt is involved.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"koinvote/internal/pkg/multisig"
)

// signedReceiptFile writes a receipt over the given fields, signed with the
// test receipt key, and returns its path.
func signedReceiptFile(t *testing.T, version, addr, plaintext, userSig string) string {
	t.Helper()
	seed := sha256.Sum256([]byte("koinvote-reply-verifier/test-receipt-key/v1"))
	key := ed25519.NewKeyFromSeed(seed[:])
	payload := "version=" + version + "|receipt_id=rpt_TEST|event_id=ev|addr=" + addr +
		"|plaintext=" + plaintext + "|user_sig=" + userSig + "|timestamp=2026-12-07T00:00:00Z|kid=kvtest_1"
	b, err := json.Marshal(map[string]any{
		"version": version, "receipt_id": "rpt_TEST", "event_id": "ev", "addr": addr,
		"plaintext": plaintext, "user_sig": userSig, "timestamp": "2026-12-07T00:00:00Z", "kid": "kvtest_1",
		"server_sig": map[string]string{
			"alg": "ed25519", "payload": payload,
			"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(payload))),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "receipt.json", b)
}

// §11 item 3: a required line of white space only is missing, in pipe mode.
func TestDecisionWhiteSpaceLineIsMissing(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	for _, c := range []struct{ name, stdin, line string }{
		{"address", " \t \n" + r.Plaintext + "\n" + r.Full + "\nYes\n", "Bitcoin address: missing.\n"},
		{"plaintext", r.Address + "\n\u3000\n" + r.Full + "\nYes\n", "Plaintext: missing.\n"},
		{"signature", r.Address + "\n" + r.Plaintext + "\n \r\nYes\n", "Signature: missing.\n"},
	} {
		expect(t, c.name, run(t, nil, c.stdin), v2+c.line, 2)
	}
}

// §11 item 3: --signature-file is not cut off (T1 is about typed lines); a
// signature too long to be one is given to the backend's code like any.
func TestDecisionSignatureFileHasNoCutOff(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	long := "ful" + strings.Repeat("A", 4997)
	_, err := fullErr(t, r.Address, r.Plaintext, long, multisig.ErrMalformedSignature)
	got := run(t, []string{"--signature-file", writeFile(t, "sig.txt", []byte(long))}, lines(r.Address, r.Plaintext, ""))
	expect(t, "5,000 characters from a file", got, v1+msMalformed+msMalformedTip+detail(err)+pV1+anSkip, 1)

	// Nor is --answer-file (T3): a long answer from a file is compared.
	a := strings.Repeat("Y", 5000)
	got = run(t, []string{"--answer-file", writeFile(t, "a.txt", []byte(a))}, lines(r.Address, r.Plaintext, r.Full))
	expect(t, "5,000 characters of answer from a file", got, v1+msOK(2, 3, 2)+pV1+anNO(sha(a), r.AnswerHash, false), 1)
}

// §11 item 3: T1, T2 and T3 each print their own line, in question order.
func TestDecisionEveryCutOffLine(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	got := run(t, nil, lines(r.Address, strings.Repeat("p", 4100), strings.Repeat("s", 4200), strings.Repeat("a", 4300)))
	expect(t, "all three", got, v2+ptCut(4100)+sCut(4200)+anCut(4300), 2)
}

// §11 item 3: --receipt-pubkey takes standard padded Base64 of 32 bytes only.
func TestDecisionReceiptPubKeyForm(t *testing.T) {
	receipt := receiptPath(t, "valid-single.json")
	good := testReceiptPubKeyBase64()
	for _, key := range []string{"", strings.TrimRight(good, "="), good[:20] + "\n" + good[20:], " " + good} {
		got := run(t, []string{"--receipt", receipt, "--receipt-pubkey", key}, "")
		head, rest := cutUsage(got.stderr)
		if got.code != 2 || got.stdout != "" || head != "verify-reply: --receipt-pubkey: not a Base64 Ed25519 public key (32 bytes)." || usageProblem(rest) != "" {
			t.Errorf("key %q: code %d, stdout %q, usage text: %s, stderr %q", key, got.code, got.stdout, usageProblem(rest), got.stderr)
		}
	}
}

// §11 item 3: in receipt mode an address problem keeps the receipt line
// above it, and no signature line follows. The receipt's verdict counts: a
// receipt that is NOT valid fails the verification.
func TestDecisionReceiptWithAddressProblem(t *testing.T) {
	k := qrSig(t, "krux-84-0-0")
	upper := signedReceiptFile(t, "1.0", strings.ToUpper(k.Address), k.Message, k.Signature)
	pub := testReceiptPubKeyBase64()
	expect(t, "valid receipt", run(t, []string{"--receipt", upper, "--receipt-pubkey", pub}, ""), v2+rOKOverride+aCanon, 2)
	expect(t, "receipt with another key", run(t, []string{"--receipt", upper, "--receipt-pubkey", otherReceiptPubKeyBase64()}, ""), v1+rBadSig+aCanon, 1)
}

// The same holds for any other input problem after the receipt was checked:
// its line comes first, and its verdict counts.
func TestDecisionReceiptWithInputProblem(t *testing.T) {
	pub := testReceiptPubKeyBase64()
	ok := []string{"--receipt", receiptPath(t, "valid-single.json"), "--receipt-pubkey", pub}
	expect(t, "answer cut off", run(t, ok, strings.Repeat("Y", 4096)+"\n"), v2+rOKOverride+anCut(4096), 2)
	expect(t, "answer too long", run(t, ok, strings.Repeat("Y", 65537)+"\n"), v2+rOKOverride+"Answer text: longer than 65536 bytes.\n", 2)
	bad := []string{"--receipt", receiptPath(t, "bad-signature.json"), "--receipt-pubkey", pub}
	expect(t, "bad receipt, answer cut off", run(t, bad, strings.Repeat("Y", 4096)+"\n"), v1+rBadSig+anCut(4096), 1)
	got := run(t, append(bad, "--answer-file", writeFile(t, "empty.txt", nil)), "")
	expect(t, "bad receipt, empty answer file", got, v1+rBadSig+ansFileEmpty, 1)
}

// A receipt's own values are not sent to the terminal as they are: a
// crafted file cannot write escape sequences that redraw or recolour the
// verdict. Ordinary values print as the spec gives them (the fixtures).
func TestDecisionReceiptValuesAreEscaped(t *testing.T) {
	k := qrSig(t, "krux-84-0-0")
	crafted := signedReceiptFile(t, "1.1\x1b[1A\x1b[2K\x1b[1;32mVerification passed.", k.Address, k.Message, k.Signature)
	got := run(t, []string{"--receipt", crafted, "--receipt-pubkey", testReceiptPubKeyBase64()}, "")
	// Written as the question's values are (answer v2 spec 6.1 item 5),
	// and laid out as spec 6.6 allows.
	expectReceiptValue(t, "version with escape sequences", got, v2, rVerHead, rVerTail,
		[]string{`"1.1\u001b[1A\u001b[2K\u001b[1;32mVerification passed."`}, 2)
}
