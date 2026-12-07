package check_test

// Shared test data and oracles for the check package tests.
//
// The oracles call the vendored backend packages directly (the byte-for-byte
// copies under internal/pkg) and classify their results by the rules written
// in the reply-verifier spec, §3.4 (single signature) and §3.5 (multisig). A
// check result is then compared with the oracle instead of with hand-written
// expectations wherever the spec asks for a differential test, so the tests
// keep meaning the same thing after the copies are synced with the backend.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/wire"

	"koinvote/check"
	"koinvote/internal/config"
	"koinvote/internal/pkg/multisig"
	"koinvote/internal/pkg/signature"
)

const (
	goldenPath    = "../internal/pkg/multisig/testdata/frontend_golden_v1.json"
	basicPath     = "../internal/pkg/multisig/testdata/bip322-basic-test-vectors.json"
	generatedPath = "../internal/pkg/multisig/testdata/bip322-generated-test-vectors.json"
	trezorPath    = "../internal/pkg/multisig/testdata/trezor-emulator-6a00.json"
	qrWalletsPath = "../internal/pkg/signature/testdata/qr_wallets.json"
	receiptsDir   = "../testdata/receipts"
)

// mainnetConfig is what spec §3.2 step 3 passes to the single-signature
// verifier.
var mainnetConfig = &config.Config{Bitcoin: config.Bitcoin{Network: "mainnet"}}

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

// --- frontend_golden_v1.json -------------------------------------------------

type goldenWallet struct {
	ID        string            `json:"id"`
	Threshold int               `json:"threshold"`
	Keys      []json.RawMessage `json:"keys"`
}

type goldenAnswer struct {
	Kind       string `json:"kind"`
	Answer     string `json:"answer"`
	Canonical  string `json:"canonical"`
	AnswerHash string `json:"answer_hash"`
}

type goldenRequest struct {
	ID         string `json:"id"`
	Wallet     string `json:"wallet"`
	Address    string `json:"address"`
	ScriptType string `json:"script_type"`
	ScriptHex  string `json:"script_hex"`
	Kind       string `json:"kind"`
	Answer     string `json:"answer"`
	AnswerHash string `json:"answer_hash"`
	Plaintext  string `json:"plaintext"`
	Full       string `json:"full"`
	TxVersion  int    `json:"tx_version"`
}

type goldenFile struct {
	Network  string          `json:"network"`
	Wallets  []goldenWallet  `json:"wallets"`
	Answers  []goldenAnswer  `json:"answers"`
	Requests []goldenRequest `json:"requests"`
}

func loadGolden(t *testing.T) goldenFile {
	t.Helper()
	var g goldenFile
	readJSON(t, goldenPath, &g)
	if g.Network != "mainnet" {
		t.Fatalf("golden network %q, want mainnet", g.Network)
	}
	// Spec §7 B-18 counts 16; more may come with a backend sync.
	if len(g.Requests) < 16 {
		t.Fatalf("golden has %d requests; spec §7 B-18 counts 16", len(g.Requests))
	}
	return g
}

func (g goldenFile) wallet(t *testing.T, id string) goldenWallet {
	t.Helper()
	for _, w := range g.Wallets {
		if w.ID == id {
			return w
		}
	}
	t.Fatalf("golden has no wallet %q", id)
	return goldenWallet{}
}

func (g goldenFile) request(t *testing.T, id string) goldenRequest {
	t.Helper()
	for _, r := range g.Requests {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("golden has no request %q", id)
	return goldenRequest{}
}

// --- qr_wallets.json -----------------------------------------------------------

type qrSignature struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Address   string `json:"address"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

func loadQRWallets(t *testing.T) []qrSignature {
	t.Helper()
	var f struct {
		Signatures []qrSignature `json:"signatures"`
	}
	readJSON(t, qrWalletsPath, &f)
	// Spec §7 B-14 counts 12; more may come with a backend sync.
	if len(f.Signatures) < 12 {
		t.Fatalf("qr_wallets.json has %d signatures; spec §7 B-14 counts 12", len(f.Signatures))
	}
	return f.Signatures
}

func qrByID(t *testing.T, all []qrSignature, id string) qrSignature {
	t.Helper()
	for _, s := range all {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("qr_wallets.json has no %q", id)
	return qrSignature{}
}

// --- official BIP-322 vectors ----------------------------------------------------

type bipVector struct {
	Message    string   `json:"message"`
	Address    string   `json:"address"`
	Type       string   `json:"type"`
	Signatures []string `json:"bip322_signatures"`
	TxVersion  int      `json:"tx_version"`
	LockTime   uint32   `json:"lock_time"`
	Sequence   uint32   `json:"sequence"`
}

type bipError struct {
	Description string `json:"description"`
	Message     string `json:"message"`
	Address     string `json:"address"`
	Signature   string `json:"signature"`
}

type bipFile struct {
	Simple []bipVector `json:"simple"`
	Full   []bipVector `json:"full"`
	Error  []bipError  `json:"error"`
}

func loadBIP(t *testing.T, path string) bipFile {
	t.Helper()
	var f bipFile
	readJSON(t, path, &f)
	return f
}

// basicSimple returns the official basic "simple" vector of the given type and
// message.
func basicSimple(t *testing.T, typ, message string) bipVector {
	t.Helper()
	for _, v := range loadBIP(t, basicPath).Simple {
		if v.Type == typ && v.Message == message {
			return v
		}
	}
	t.Fatalf("no basic simple vector of type %q with message %q", typ, message)
	return bipVector{}
}

// --- Trezor emulator ---------------------------------------------------------------

type trezorCase struct {
	Source     string `json:"source"`
	Address    string `json:"address"`
	Message    string `json:"message"`
	FullTrezor string `json:"ful_trezor_variant"`
}

func loadTrezorFulls(t *testing.T) []trezorCase {
	t.Helper()
	var f struct {
		Cases []trezorCase `json:"cases"`
	}
	readJSON(t, trezorPath, &f)
	var out []trezorCase
	for _, c := range f.Cases {
		if c.FullTrezor != "" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatal("trezor-emulator-6a00.json has no ful_trezor_variant")
	}
	return out
}

// --- oracles -------------------------------------------------------------------------

// singleOracle is spec §3.4's classification of a direct call to the vendored
// single-signature verifier on mainnet.
func singleOracle(address, plaintext, sig string) (check.Class, error) {
	ok, err := signature.VerifyBitcoinSignature(mainnetConfig, address, plaintext, sig)
	switch {
	case ok && err == nil:
		return check.ClassOK, nil
	case errors.Is(err, signature.ErrAddressMismatch):
		return check.ClassSingleMismatch, err
	default:
		return check.ClassSingleInvalid, err
	}
}

// multisigOrder is spec §3.5: the first sentinel that errors.Is matches wins.
var multisigOrder = []struct {
	err   error
	class check.Class
}{
	{multisig.ErrTrezorVariant, check.ClassMultisigTrezor},
	{multisig.ErrTimeLockNotAllowed, check.ClassMultisigTimeLock},
	{multisig.ErrUnsupportedScriptType, check.ClassMultisigUnsupported},
	{multisig.ErrAddressMismatch, check.ClassMultisigAddress},
	{multisig.ErrTemplateInvalid, check.ClassMultisigTemplate},
	{multisig.ErrNotEnoughSignatures, check.ClassMultisigNotEnough},
	{multisig.ErrSignatureNotStrict, check.ClassMultisigNotStrict},
	{multisig.ErrSignatureInvalid, check.ClassMultisigInvalid},
	{multisig.ErrMalformedSignature, check.ClassMultisigMalformed},
}

func classifyOracle(err error) check.Class {
	if err == nil {
		return check.ClassOK
	}
	for _, o := range multisigOrder {
		if errors.Is(err, o.err) {
			return o.class
		}
	}
	return check.ClassMultisigOther
}

// multisigOracle calls the vendored VerifyFull on mainnet (spec §3.2 step 1).
func multisigOracle(address, plaintext, full string) (check.Class, multisig.FullResult, error) {
	res, err := multisig.VerifyFull(address, plaintext, full, &chaincfg.MainNetParams)
	return classifyOracle(err), res, err
}

func errText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// assertSameAsSingleOracle is the differential check of spec §7 B-14 and B-17.
func assertSameAsSingleOracle(t *testing.T, name, address, plaintext, sig string) check.SignatureResult {
	t.Helper()
	got := check.CheckSignature(address, plaintext, sig)
	wantClass, wantErr := singleOracle(address, plaintext, sig)
	if got.Multisig {
		t.Errorf("%s: Multisig = true for a signature without the \"ful\" prefix", name)
	}
	if got.Class != wantClass {
		t.Errorf("%s: Class = %d, the vendored verifier classified by spec §3.4 gives %d (err %v)", name, got.Class, wantClass, wantErr)
	}
	if errText(got.Err) != errText(wantErr) {
		t.Errorf("%s: Err = %q, the vendored verifier returned %q", name, errText(got.Err), errText(wantErr))
	}
	return got
}

// assertSameAsMultisigOracle is the differential check of spec §7 B-20 and B-23.
func assertSameAsMultisigOracle(t *testing.T, name, address, plaintext, full string) check.SignatureResult {
	t.Helper()
	got := check.CheckSignature(address, plaintext, full)
	wantClass, res, wantErr := multisigOracle(address, plaintext, full)
	if !got.Multisig || got.Format != "BIP-322 full" {
		t.Errorf("%s: Multisig = %v, Format = %q; a \"ful\" signature takes the multisig path (spec §3.2)", name, got.Multisig, got.Format)
	}
	if got.Class != wantClass {
		t.Errorf("%s: Class = %d, the vendored VerifyFull classified by spec §3.5 gives %d (err %v)", name, got.Class, wantClass, wantErr)
	}
	if got.M != res.M || got.N != res.N || got.ValidSigs != res.ValidSignatures {
		t.Errorf("%s: M, N, ValidSigs = %d, %d, %d; FullResult has %d, %d, %d", name, got.M, got.N, got.ValidSigs, res.M, res.N, res.ValidSignatures)
	}
	if errText(got.Err) != errText(wantErr) {
		t.Errorf("%s: Err = %q, VerifyFull returned %q", name, errText(got.Err), errText(wantErr))
	}
	return got
}

// --- full-signature surgery ------------------------------------------------------------

func decodeFullTx(t *testing.T, full string) *wire.MsgTx {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(full, "ful"))
	if err != nil {
		t.Fatalf("golden full does not decode: %v", err)
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		t.Fatalf("golden full is not a transaction: %v", err)
	}
	return &tx
}

func encodeFullTx(t *testing.T, tx *wire.MsgTx) string {
	t.Helper()
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return "ful" + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func cloneWitness(w wire.TxWitness) wire.TxWitness {
	out := make(wire.TxWitness, len(w))
	for i, item := range w {
		out[i] = append([]byte(nil), item...)
	}
	return out
}

// craftedMultisig derives, from the golden 2-of-3 P2WSH reply r-wsh-v0-single
// (witness: empty dummy, two signatures, the script), full signatures that the
// vendored VerifyFull refuses for one stated reason each. The oracle is asked
// too: if the copies ever classify one of them differently, the case is wrong,
// not the tool, and the test says so.
type craftedCase struct {
	name      string
	address   string
	plaintext string
	full      string
	want      check.Class
}

func craftedMultisigCases(t *testing.T) []craftedCase {
	t.Helper()
	g := loadGolden(t)
	base := g.request(t, "r-wsh-v0-single")
	other := g.request(t, "r-sh-v0-single") // another wallet's 2-of-3 template
	qr := loadQRWallets(t)

	mutate := func(edit func(w wire.TxWitness) wire.TxWitness) string {
		tx := decodeFullTx(t, base.Full)
		if len(tx.TxIn) != 1 || len(tx.TxIn[0].Witness) != 4 {
			t.Fatalf("r-wsh-v0-single is no longer a 2-of-3 P2WSH witness")
		}
		tx.TxIn[0].Witness = edit(cloneWitness(tx.TxIn[0].Witness))
		return encodeFullTx(t, tx)
	}
	otherScript, err := hex.DecodeString(other.ScriptHex)
	if err != nil {
		t.Fatal(err)
	}

	cases := []craftedCase{
		{
			name: "one signature of two (S-MS-FEW)", address: base.Address, plaintext: base.Plaintext,
			full: mutate(func(w wire.TxWitness) wire.TxWitness { return wire.TxWitness{w[0], w[1], w[3]} }),
			want: check.ClassMultisigNotEnough,
		},
		{
			name: "sighash byte 0x02 (S-MS-STRICT)", address: base.Address, plaintext: base.Plaintext,
			full: mutate(func(w wire.TxWitness) wire.TxWitness { w[1][len(w[1])-1] = 0x02; return w }),
			want: check.ClassMultisigNotStrict,
		},
		{
			name: "script ends OP_2 instead of OP_3 (S-MS-TEMPLATE)", address: base.Address, plaintext: base.Plaintext,
			full: mutate(func(w wire.TxWitness) wire.TxWitness { w[3][len(w[3])-2] = 0x52; return w }),
			want: check.ClassMultisigTemplate,
		},
		{
			name: "another wallet's template (S-MS-ADDR)", address: base.Address, plaintext: base.Plaintext,
			full: mutate(func(w wire.TxWitness) wire.TxWitness { w[3] = otherScript; return w }),
			want: check.ClassMultisigAddress,
		},
		{
			name: "three signatures for 2-of-3 (S-MS-MALFORMED)", address: base.Address, plaintext: base.Plaintext,
			full: mutate(func(w wire.TxWitness) wire.TxWitness { return wire.TxWitness{w[0], w[1], w[2], w[2], w[3]} }),
			want: check.ClassMultisigMalformed,
		},
		{
			name: "ful + three zero bytes (S-MS-MALFORMED)", address: base.Address, plaintext: base.Plaintext,
			full: "fulAAAA", want: check.ClassMultisigMalformed,
		},
		{
			name: "valid full, another plaintext (S-MS-INVALID)", address: base.Address,
			plaintext: g.request(t, "r-wsh-v0-open").Plaintext, full: base.Full,
			want: check.ClassMultisigInvalid,
		},
		{
			name: "valid full, P2WPKH address (S-MS-TYPE)", address: qrByID(t, qr, "krux-84-0-0").Address, plaintext: base.Plaintext,
			full: base.Full, want: check.ClassMultisigUnsupported,
		},
		{
			name: "valid full, P2TR address (S-MS-TYPE)", address: qrByID(t, qr, "krux-86-0-0").Address, plaintext: base.Plaintext,
			full: base.Full, want: check.ClassMultisigUnsupported,
		},
		{
			name: "valid full, P2PKH address (S-MS-TYPE)", address: qrByID(t, qr, "krux-44-0-0").Address, plaintext: base.Plaintext,
			full: base.Full, want: check.ClassMultisigUnsupported,
		},
	}
	for _, c := range cases {
		if got, _, err := multisigOracle(c.address, c.plaintext, c.full); got != c.want {
			t.Fatalf("test case %q: the vendored VerifyFull now gives class %d (%v), not %d; fix the case", c.name, got, err, c.want)
		}
	}
	return cases
}
