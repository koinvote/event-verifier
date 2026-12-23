package cli_test

// Shared data, expected texts and helpers for the cli tests.
//
// Every expected line below is copied from the reply-verifier spec §2.8
// (and §2.1, §2.5 for flags and files) character for character. Detail lines
// are not written out: they are "  Detail: " + the error the vendored backend
// function returns for the same input, obtained by calling it here.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"

	"koinvote/cli"
	"koinvote/internal/config"
	"koinvote/internal/pkg/multisig"
	"koinvote/internal/pkg/signature"
)

const (
	goldenPath    = "../internal/pkg/multisig/testdata/frontend_golden_v1.json"
	goldenTrPath  = "../internal/pkg/multisig/testdata/frontend_golden_taproot_v1.json"
	basicPath     = "../internal/pkg/multisig/testdata/bip322-basic-test-vectors.json"
	generatedPath = "../internal/pkg/multisig/testdata/bip322-generated-test-vectors.json"
	trezorPath    = "../internal/pkg/multisig/testdata/trezor-emulator-6a00.json"
	qrWalletsPath = "../internal/pkg/signature/testdata/qr_wallets.json"
	receiptsDir   = "../testdata/receipts"
	examplesDir   = "../examples"
)

var testInfo = cli.BuildInfo{Version: "1.0.0", BackendCommit: "0123456789abcdef0123456789abcdef01234567"}

// --- expected texts (spec §2.8) ------------------------------------------------

const (
	v0 = "Verification passed.\n"
	v1 = "Verification failed.\n"
	v2 = "Could not verify.\n"

	aNot   = "Bitcoin address: this is not a Bitcoin mainnet address.\n"
	aCanon = "Bitcoin address: write it exactly as shown on the reply (a bc1 address in lowercase).\n"

	ssMismatch     = "Signature: NOT valid. It was made with another address, or over different text.\n"
	ssInvalid      = "Signature: NOT valid.\n"
	ssLong         = "Signature: NOT valid. It is longer than any signature Koinvote accepts.\n"
	msTrezor       = "Signature: NOT valid. It was made over the non-standard form that Trezor signs (OP_RETURN OP_0); Koinvote does not accept it.\n"
	msTimeLock     = "Signature: NOT valid. It sets a time lock (nLockTime or nSequence); Koinvote does not accept time locks.\n"
	msType         = "Signature: NOT valid. A \"ful\" signature is accepted only from a multisig address: bc1q... with 62 characters, bc1p..., or 3...\n"
	msAddr         = "Signature: NOT valid. The multisig script inside it does not belong to this address.\n"
	msTemplate     = "Signature: NOT valid. The script inside it is not a standard m-of-n multisig (1 <= m <= n <= 15, compressed keys, or x-only keys for bc1p, no repeats).\n"
	msStrict       = "Signature: NOT valid. A signature inside it is not in the strict form Koinvote accepts (strict DER, low S, SIGHASH_ALL; for bc1p, 64 bytes, or 65 ending in SIGHASH_ALL).\n"
	msInvalid      = "Signature: NOT valid. It was not made over this plaintext for this address (it may belong to another reply).\n"
	msMalformed    = "Signature: NOT valid. It cannot be read as a BIP-322 full signature.\n"
	msMalformedTip = "  If you pasted it, it may have been cut off. Save it in a text file and run: ./verify-reply --signature-file <file>\n"

	anSkip = "Answer: not checked.\n"
	anFmt  = "Answer: not checked; the plaintext is not in the Koinvote reply format.\n"
	anTip  = "  Enter the answer exactly as written in its original language; if the page shows a translation, switch to the original first.\n"
	anTip2 = "  If the answer has more than one line, save it in a text file and run again with --answer-file <file>.\n"
	nFmt   = "Note: the plaintext is not in the Koinvote reply format.\n"

	rOKOverride = "Receipt: the server signature is valid (key given with --receipt-pubkey).\n"
	rBadSig     = "Receipt: the server signature is NOT valid.\n"

	sigFileOneLine = "Signature file: it must contain only the signature, on one line.\n"
	sigFileEmpty   = "Signature file: it is empty.\n"
	sigFileLarge   = "Signature file: larger than 65536 bytes.\n"
	ansFileEmpty   = "Answer file: it is empty.\n"
	ansFileLarge   = "Answer file: larger than 65536 bytes.\n"

	// SPEC-AMBIGUITY: §2.8.6 shows the usage text as a code block; it is
	// taken to end with one newline after its last line.
	//
	// --preimage-file (answer v2 spec 2.6, 6.3) follows --answer-file, in
	// the same columns.
	//
	// This is release 1.2.0's text: usageProblem checks this version's
	// against it.
	usage120 = `Usage: verify-reply [flags]

Checks the Bitcoin signature of a Koinvote reply. Run it without flags and
paste what it asks for: the Bitcoin address, the plaintext, the signature and,
optionally, the answer text.

Flags:
  --signature-file <file>   read the signature from a text file instead of pasting it
  --answer-file <file>      read the answer text from a text file (for answers with line breaks)
  --preimage-file <file>    read the SHA-256 preimage line from a file, byte for byte
  --receipt <file>          check a receipt file you downloaded, and the reply signature in it
  --receipt-pubkey <key>    with --receipt: the server's public key (Base64) to use
                            instead of the built-in list
  --version                 print the version and exit
`
)

func msOK(m, n, v int) string {
	s := "s"
	if v == 1 {
		s = ""
	}
	return fmt.Sprintf("Signature: valid. This address is a %d-of-%d multisig; the signature contains %d valid signature%s over exactly this plaintext.\n", m, n, v, s)
}

func ssOK(format string) string {
	return "Signature: valid. It was made with this address's key over exactly this plaintext (" + format + ").\n"
}

func msFew(m, n int) string {
	return fmt.Sprintf("Signature: NOT valid. It does not contain the %d signatures this %d-of-%d multisig requires.\n", m, m, n)
}

func sCut(k int) string {
	return fmt.Sprintf("Signature: too long or cut off (%d characters were read). Save it in a text file and run: ./verify-reply --signature-file <file>\n", k)
}

func ptCut(k int) string {
	return fmt.Sprintf("Plaintext: too long or cut off (%d characters were read).\n", k)
}

func anCut(k int) string {
	return fmt.Sprintf("Answer text: too long or cut off (%d characters were read). Save it in a text file and run again with --answer-file <file>.\n", k)
}

func anOK(h string) string {
	return "Answer: matches. Its SHA-256 (" + h + ") is the one in the plaintext.\n"
}

func anNO(got, named string, open bool) string {
	s := "Answer: does NOT match. Its SHA-256 is " + got + "; the plaintext names " + named + ".\n" + anTip
	if open {
		s += anTip2
	}
	return s
}

func detail(err error) string {
	if err == nil {
		panic("detail of a nil error")
	}
	return "  Detail: " + err.Error() + "\n"
}

func rDiff(field string) string {
	return "Receipt: the receipt's fields differ from what the server signed (first difference: " + field + ").\n"
}

func rNot(reason string) string {
	return "Receipt: this is not a Koinvote receipt file (" + reason + ").\n"
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// --- running the CLI in pipe mode -------------------------------------------------

type result struct {
	stdout, stderr string
	code           int
}

// run calls cli.Run with stdin as a strings.Reader (pipe mode, spec §2.2).
func run(t *testing.T, args []string, stdin string) result {
	t.Helper()
	type done struct {
		r result
		p any
	}
	ch := make(chan done, 1)
	go func() {
		var out, errb bytes.Buffer
		var d done
		defer func() {
			d.p = recover()
			d.r.stdout, d.r.stderr = out.String(), errb.String()
			ch <- d
		}()
		d.r.code = cli.Run(testInfo, args, strings.NewReader(stdin), &out, &errb)
	}()
	select {
	case d := <-ch:
		if d.p != nil {
			t.Fatalf("cli.Run(%q) panicked: %v", args, d.p)
		}
		if strings.Contains(d.r.stdout, "\x1b") {
			t.Errorf("cli.Run(%q): stdout is a buffer but contains an escape character: %q", args, d.r.stdout)
		}
		if !printsNoVerdict(args) {
			assertVerdictLast(t, fmt.Sprintf("cli.Run(%q)", args), d.r.stdout)
		}
		if strings.Contains(d.r.stdout, runAgainLine) {
			t.Errorf("cli.Run(%q): stdout has %q, which is printed in no case: %q", args, runAgainLine, d.r.stdout)
		}
		// Input the tool did not read is not mentioned (spec 6.5).
		if strings.Contains(d.r.stdout, "more input followed") {
			t.Errorf("cli.Run(%q): stdout mentions input that was not read: %q", args, d.r.stdout)
		}
		return d.r
	case <-time.After(20 * time.Second):
		t.Fatalf("cli.Run(%q) did not return within 20 s", args)
	}
	return result{}
}

// expect compares a pipe-mode run with the exact stdout and exit code, and an
// empty stderr (pipe mode prints no prompts; results go to stdout only).
//
// SPEC-AMBIGUITY: §7 C-31 states "stderr is empty" for the §2.10 examples;
// §2.2 sends to stderr only prompts, echo, the receipt summary and
// "Cancelled.", none of which a pipe-mode run prints. Every pipe-mode run is
// held to an empty stderr.
//
// stdout is written without the verdict repeated on the last line (answer v2
// spec 6.1 item 2); withVerdictLast adds it.
func expect(t *testing.T, name string, got result, stdout string, code int) {
	t.Helper()
	stdout = withVerdictLast(stdout)
	if normDetail(got.stdout) != normDetail(stdout) {
		t.Errorf("%s: stdout\n got: %q\nwant: %q", name, got.stdout, stdout)
	}
	if got.stderr != "" {
		t.Errorf("%s: stderr %q, want nothing in pipe mode", name, got.stderr)
	}
	if got.code != code {
		t.Errorf("%s: exit code %d, want %d", name, got.code, code)
	}
}

// withVerdictLast is out with its first line, the verdict, repeated as its
// last (answer v2 spec 6.1 item 2: whatever the lines between hold, the last
// line is the verdict as well). An empty out stays empty.
func withVerdictLast(out string) string {
	if out == "" {
		return out
	}
	first, _, _ := strings.Cut(out, "\n")
	return out + first + "\n"
}

// printsNoVerdict reports whether args ask for the usage text or the
// version, which print no verdict (answer v2 spec 6.1 item 2). A mistake on
// the command line prints nothing on stdout.
func printsNoVerdict(args []string) bool {
	for _, a := range args {
		switch a {
		case "-h", "--h", "-help", "--help", "-version", "--version":
			return true
		}
	}
	return false
}

// assertVerdictLast checks that the last line of a run's stdout is its first
// (answer v2 spec 6.1 item 2), for every run that prints anything.
func assertVerdictLast(t *testing.T, name, stdout string) {
	t.Helper()
	if stdout == "" {
		return
	}
	ls := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if !strings.HasSuffix(stdout, "\n") || len(ls) < 2 || ls[len(ls)-1] != ls[0] {
		t.Errorf("%s: the last line of stdout is not the verdict of its first line:\n%q", name, stdout)
	}
}

func lines(parts ...string) string { return strings.Join(parts, "\n") + "\n" }

func writeFile(t *testing.T, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// --- test data ---------------------------------------------------------------------

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

type goldenRequest struct {
	ID         string `json:"id"`
	Wallet     string `json:"wallet"`
	Address    string `json:"address"`
	ScriptHex  string `json:"script_hex"`
	Kind       string `json:"kind"`
	Answer     string `json:"answer"`
	AnswerHash string `json:"answer_hash"`
	Plaintext  string `json:"plaintext"`
	Full       string `json:"full"`
}

func golden(t *testing.T, id string) goldenRequest {
	t.Helper()
	var g struct {
		Requests []goldenRequest `json:"requests"`
	}
	readJSON(t, goldenPath, &g)
	for _, r := range g.Requests {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("golden has no request %q", id)
	return goldenRequest{}
}

// --- frontend_golden_taproot_v1.json (bc1p multisig, backend d9b0271 on) -------------

type goldenTaprootRequest struct {
	ID         string `json:"id"`
	Wallet     string `json:"wallet"`
	Address    string `json:"address"`
	Kind       string `json:"kind"`
	Answer     string `json:"answer"`
	AnswerHash string `json:"answer_hash"`
	Plaintext  string `json:"plaintext"`
	Full       string `json:"full"`     // m 64-byte signatures (SIGHASH_DEFAULT)
	FullAll    string `json:"full_all"` // m 65-byte signatures (SIGHASH_ALL)
}

type goldenTaprootWallet struct {
	ID        string            `json:"id"`
	Threshold int               `json:"threshold"`
	Keys      []json.RawMessage `json:"keys"`
}

type goldenTaprootFile struct {
	Wallets  []goldenTaprootWallet  `json:"wallets"`
	Requests []goldenTaprootRequest `json:"requests"`
}

func loadGoldenTaproot(t *testing.T) goldenTaprootFile {
	t.Helper()
	var g goldenTaprootFile
	readJSON(t, goldenTrPath, &g)
	if len(g.Requests) < 17 {
		t.Fatalf("taproot golden has %d requests; the taproot multisig spec §3.10.4 counts 17", len(g.Requests))
	}
	return g
}

func (g goldenTaprootFile) request(t *testing.T, id string) goldenTaprootRequest {
	t.Helper()
	for _, r := range g.Requests {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("taproot golden has no request %q", id)
	return goldenTaprootRequest{}
}

// shape returns M and N of a request's wallet.
func (g goldenTaprootFile) shape(t *testing.T, r goldenTaprootRequest) (m, n int) {
	t.Helper()
	for _, w := range g.Wallets {
		if w.ID == r.Wallet {
			return w.Threshold, len(w.Keys)
		}
	}
	t.Fatalf("taproot golden has no wallet %q", r.Wallet)
	return 0, 0
}

type qrSignature struct {
	ID        string `json:"id"`
	Address   string `json:"address"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

func qrSig(t *testing.T, id string) qrSignature {
	t.Helper()
	var f struct {
		Signatures []qrSignature `json:"signatures"`
	}
	readJSON(t, qrWalletsPath, &f)
	for _, s := range f.Signatures {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("qr_wallets.json has no %q", id)
	return qrSignature{}
}

type bipVector struct {
	Message    string   `json:"message"`
	Address    string   `json:"address"`
	Type       string   `json:"type"`
	Signatures []string `json:"bip322_signatures"`
}

func bipVectorOf(t *testing.T, path, section, typ, message string) bipVector {
	t.Helper()
	var f map[string]json.RawMessage
	readJSON(t, path, &f)
	var vs []bipVector
	if err := json.Unmarshal(f[section], &vs); err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v.Type == typ && (message == "" || v.Message == message) {
			return v
		}
	}
	t.Fatalf("%s has no %s vector %q %q", path, section, typ, message)
	return bipVector{}
}

// helloWorld is the official basic P2WPKH "simple" vector over "Hello World",
// without the BIP-322 "smp" prefix (a Koinvote single signature has none).
func helloWorld(t *testing.T) (address, message, sig string) {
	v := bipVectorOf(t, basicPath, "simple", "p2wpkh", "Hello World")
	return v.Address, v.Message, strings.TrimPrefix(v.Signatures[0], "smp")
}

type trezorCase struct {
	Address    string `json:"address"`
	Message    string `json:"message"`
	FullTrezor string `json:"ful_trezor_variant"`
}

func trezorFull(t *testing.T) trezorCase {
	t.Helper()
	var f struct {
		Cases []trezorCase `json:"cases"`
	}
	readJSON(t, trezorPath, &f)
	for _, c := range f.Cases {
		if c.FullTrezor != "" {
			return c
		}
	}
	t.Fatal("no ful_trezor_variant")
	return trezorCase{}
}

// --- vendored calls (the Detail texts) -----------------------------------------------

var mainnetConfig = &config.Config{Bitcoin: config.Bitcoin{Network: "mainnet"}}

func singleErr(t *testing.T, address, message, sig string) error {
	t.Helper()
	ok, err := signature.VerifyBitcoinSignature(mainnetConfig, address, message, sig)
	if ok || err == nil {
		t.Fatalf("test case verifies (ok %v, err %v); it is meant to fail", ok, err)
	}
	return err
}

func fullResult(address, message, full string) (multisig.FullResult, error) {
	return multisig.VerifyFull(address, message, full, &chaincfg.MainNetParams)
}

func fullErr(t *testing.T, address, message, full string, want error) (multisig.FullResult, error) {
	t.Helper()
	res, err := fullResult(address, message, full)
	if !errors.Is(err, want) {
		t.Fatalf("test case: VerifyFull gives %v, the case is meant to give %v", err, want)
	}
	return res, err
}

// --- full-signature surgery on golden r-wsh-v0-single (2-of-3 P2WSH) ------------------

func editFull(t *testing.T, full string, edit func(w wire.TxWitness) wire.TxWitness) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(full, "ful"))
	if err != nil {
		t.Fatal(err)
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	w := make(wire.TxWitness, len(tx.TxIn[0].Witness))
	for i, item := range tx.TxIn[0].Witness {
		w[i] = append([]byte(nil), item...)
	}
	if len(w) != 4 {
		t.Fatalf("expected a 2-of-3 P2WSH witness, got %d items", len(w))
	}
	tx.TxIn[0].Witness = edit(w)
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return "ful" + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// --- a single-signature reply made here (spec §7 C-44, D-51) ---------------------------

// testReplyKey is a fixed test key. Its P2WPKH address holds nothing.
func testReplyKey() *btcec.PrivateKey {
	seed := sha256.Sum256([]byte("koinvote-reply-verifier/test-reply-key/v1"))
	k, _ := btcec.PrivKeyFromBytes(seed[:])
	return k
}

// signBIP137 signs like the backend's verifier_test.go signBIP137: the
// "Bitcoin Signed Message" hash, a compact signature, and the header byte of
// a native segwit address.
func signBIP137Segwit(key *btcec.PrivateKey, message string) string {
	var buf bytes.Buffer
	_ = wire.WriteVarString(&buf, 0, "Bitcoin Signed Message:\n")
	_ = wire.WriteVarString(&buf, 0, message)
	sig := ecdsa.SignCompact(key, chainhash.DoubleHashB(buf.Bytes()), true)
	sig[0] += 8 // 31..34 -> 39..42: P2WPKH
	return base64.StdEncoding.EncodeToString(sig)
}

type reply struct {
	address, plaintext, signature string
}

// openReply makes a valid single-signature reply to an open question whose
// plaintext names SHA-256(TrimSpace(answer)), as the backend's replyPlaintext.
func openReply(t *testing.T, answer string) reply {
	t.Helper()
	key := testReplyKey()
	a, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(key.PubKey().SerializeCompressed()), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := "koinvote.com | type:open | SHA256(" + sha(strings.TrimSpace(answer)) + ") | 01JRVTESTOPEN0000000000001 | 1765065600 | Rv7TeSt9Ab"
	r := reply{a.EncodeAddress(), plaintext, signBIP137Segwit(key, plaintext)}
	if ok, err := signature.VerifyBitcoinSignature(mainnetConfig, r.address, r.plaintext, r.signature); !ok || err != nil {
		t.Fatalf("the reply made here does not verify: %v", err)
	}
	return r
}

// --- receipts --------------------------------------------------------------------------

func testReceiptPubKeyBase64() string {
	seed := sha256.Sum256([]byte("koinvote-reply-verifier/test-receipt-key/v1"))
	return base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
}

func otherReceiptPubKeyBase64() string {
	seed := sha256.Sum256([]byte("koinvote-reply-verifier/test-receipt-key/other"))
	return base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
}

func receiptPath(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(receiptsDir, name)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("%v (fixtures: UPDATE_GOLDEN=1 go test ./check -run TestReceiptFixturesUpToDate)", err)
	}
	return p
}

// receiptJSON reads the fields the CLI checks from a receipt fixture.
func receiptJSON(t *testing.T, name string) (addr, plaintext, userSig string) {
	t.Helper()
	var r struct {
		Addr      string `json:"addr"`
		Plaintext string `json:"plaintext"`
		UserSig   string `json:"user_sig"`
	}
	readJSON(t, receiptPath(t, name), &r)
	return r.Addr, r.Plaintext, r.UserSig
}
