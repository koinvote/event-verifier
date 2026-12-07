package multisig

// The cross-language golden vectors for the frontend's multisig core
// (specs/multisig-frontend-core.md §16). This test writes
// testdata/frontend_golden_v1.json from fixed, public test seeds and checks
// every entry against this package before it is written: the frontend copies
// the file unchanged and must reproduce each value byte for byte.
//
//   - go test ./internal/pkg/multisig -run TestFrontendGolden
//     recomputes everything in memory and fails if the file differs.
//   - UPDATE_GOLDEN=1 go test ./internal/pkg/multisig -run TestFrontendGolden
//     rewrites the file (only after every self-check passed).
//
// The PSBT writer, buildPSBT and the BIP-380 checksum are copied from the
// spike tool (~/koinvote-spike/src: psbt.go, bip322tx.go, checksum.go) into
// this test file only; none of it is production code. Every identifier here
// starts with fg so nothing collides with the package or its other tests.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

const (
	fgPath      = "testdata/frontend_golden_v1.json"
	fgSchema    = "koinvote/multisig-frontend-golden/v1"
	fgGenerator = "internal/pkg/multisig/frontend_golden_test.go"
	fgWarning   = "TEST KEYS ONLY. Seeds are public. Never send coins to these addresses."

	fgSeedPrefix     = "koinvote-frontend-golden/v1/signer/"
	fgEventID        = "01JGOLDEN00000000000000001"
	fgNonceTimestamp = "1765000000"
	fgRandomCode     = "a1B2c3D4e5"

	fgSingleAnswer = "Yes"
	fgOpenAnswer   = "  多簽 multisig 測試\u0085 "
	// fgOtherAnswer is the answer of the request a "wrong_message" signature
	// in signature_checks was made for.
	fgOtherAnswer = "No"
)

var fgNet = &chaincfg.MainNetParams

// ---------------------------------------------------------------- file shape

type fgFile struct {
	Schema          string          `json:"schema"`
	Generator       string          `json:"generator"`
	Network         string          `json:"network"`
	Warning         string          `json:"warning"`
	Signers         []fgSignerOut   `json:"signers"`
	Wallets         []fgWalletOut   `json:"wallets"`
	Templates       []fgTemplateOut `json:"templates"`
	Answers         []fgAnswerOut   `json:"answers"`
	Requests        []fgRequestOut  `json:"requests"`
	SignatureChecks []fgSigCheckOut `json:"signature_checks"`
}

type fgSignerOut struct {
	ID                string `json:"id"`
	SeedHex           string `json:"seed_hex"`
	MasterFingerprint string `json:"master_fingerprint"`
}

type fgWalletOut struct {
	ID         string         `json:"id"`
	ScriptType ScriptType     `json:"script_type"`
	Threshold  int            `json:"threshold"`
	Sorted     bool           `json:"sorted"`
	Keys       []fgKeyOut     `json:"keys"`
	Texts      fgTexts        `json:"texts"`
	Addresses  []fgAddressOut `json:"addresses"`
}

type fgKeyOut struct {
	Signer      string   `json:"signer"`
	AccountPath string   `json:"account_path"`
	Fingerprint string   `json:"fingerprint"`
	HasOrigin   bool     `json:"has_origin"`
	OriginPath  string   `json:"origin_path"`
	XPub        string   `json:"xpub"`
	XPubSlip132 string   `json:"xpub_slip132"`
	Prefix      []uint32 `json:"prefix"`
	Chains      []uint32 `json:"chains"`
}

// fgTexts: a combination the wallet cannot be written as is left out (§16.3).
type fgTexts struct {
	DescriptorMultipath   string `json:"descriptor_multipath,omitempty"`
	DescriptorMultipathH  string `json:"descriptor_multipath_h,omitempty"`
	DescriptorReceive     string `json:"descriptor_receive,omitempty"`
	DescriptorChange      string `json:"descriptor_change,omitempty"`
	DescriptorDoubleStar  string `json:"descriptor_double_star,omitempty"`
	DescriptorNoChecksum  string `json:"descriptor_no_checksum,omitempty"`
	DescriptorBadChecksum string `json:"descriptor_bad_checksum,omitempty"`
	DescriptorPretty      string `json:"descriptor_pretty,omitempty"`
	SparrowExportFile     string `json:"sparrow_export_file,omitempty"`
	ColdcardFileXpub      string `json:"coldcard_file_xpub,omitempty"`
	ColdcardFileSlip132   string `json:"coldcard_file_slip132,omitempty"`
	BSMS                  string `json:"bsms,omitempty"`
	BSMSNoRestrictions    string `json:"bsms_no_restrictions,omitempty"`
	BSMSBadAddress        string `json:"bsms_bad_address,omitempty"`
}

type fgAddressOut struct {
	Chain           uint32         `json:"chain"`
	Index           uint32         `json:"index"`
	Address         string         `json:"address"`
	ScriptHex       string         `json:"script_hex"`
	ScriptPubKeyHex string         `json:"script_pubkey_hex"`
	Keys            []fgDerivedOut `json:"keys"`
	Payload         fgPayload      `json:"payload"`
	WalletHashHex   string         `json:"wallet_hash_hex"`
}

type fgDerivedOut struct {
	PubKey      string `json:"pubkey"`
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path"`
	InputIndex  int    `json:"input_index"`
}

// fgPayload is the wallet object of POST /multisig-replies/requests
// (frontend spec §6): keys in script order, origin_path left out when the
// key has no origin.
type fgPayload struct {
	ScriptType ScriptType     `json:"script_type"`
	Threshold  int            `json:"threshold"`
	Sorted     bool           `json:"sorted"`
	Keys       []fgPayloadKey `json:"keys"`
}

type fgPayloadKey struct {
	XPub        string   `json:"xpub"`
	Fingerprint string   `json:"fingerprint"`
	OriginPath  *string  `json:"origin_path,omitempty"`
	ChildPath   []uint32 `json:"child_path"`
}

type fgTemplateOut struct {
	ID        string `json:"id"`
	ScriptHex string `json:"script_hex"`
	OK        bool   `json:"ok"`
	M         int    `json:"m"`
	N         int    `json:"n"`
	GoError   string `json:"go_error"`
}

type fgAnswerOut struct {
	Kind       string `json:"kind"`
	Answer     string `json:"answer"`
	Canonical  string `json:"canonical"`
	AnswerHash string `json:"answer_hash"`
}

type fgRequestOut struct {
	ID               string        `json:"id"`
	Wallet           string        `json:"wallet"`
	Chain            uint32        `json:"chain"`
	Index            uint32        `json:"index"`
	Address          string        `json:"address"`
	ScriptType       ScriptType    `json:"script_type"`
	ScriptHex        string        `json:"script_hex"`
	Signers          []fgReqSigner `json:"signers"`
	Kind             string        `json:"kind"`
	Answer           string        `json:"answer"`
	AnswerHash       string        `json:"answer_hash"`
	Plaintext        string        `json:"plaintext"`
	TxVersion        int32         `json:"tx_version"`
	MessageHashHex   string        `json:"message_hash_hex"`
	ToSpendHex       string        `json:"to_spend_hex"`
	ToSpendTxid      string        `json:"to_spend_txid"`
	ToSignHex        string        `json:"to_sign_hex"`
	ToSignTxid       string        `json:"to_sign_txid"`
	SighashHex       string        `json:"sighash_hex"`
	SighashTrezorHex string        `json:"sighash_trezor_hex"`
	PartialSigs      []fgSigOut    `json:"partial_sigs"`
	TrezorSig        fgSigOut      `json:"trezor_sig"`
	PSBTs            []fgPSBTOut   `json:"psbts"`
	Full             string        `json:"full"`
}

type fgReqSigner struct {
	KeyIndex    int    `json:"key_index"`
	PubKey      string `json:"pubkey"`
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path"`
}

type fgSigOut struct {
	KeyIndex     int    `json:"key_index"`
	PubKey       string `json:"pubkey"`
	SignatureHex string `json:"signature_hex"`
}

type fgPSBTOut struct {
	Label                string `json:"label"`
	IncludeSignedMessage bool   `json:"include_signed_message"`
	PartialSigs          *[]int `json:"partial_sigs,omitempty"`
	FinalizedWith        []int  `json:"finalized_with,omitempty"`
	Base64               string `json:"base64"`
}

type fgSigCheckOut struct {
	Request      string `json:"request"`
	Label        string `json:"label"`
	PubKey       string `json:"pubkey"`
	SignatureHex string `json:"signature_hex"`
	Expect       string `json:"expect"`
	GoError      string `json:"go_error"`
}

// ---------------------------------------------------------------- fixtures

// fgSigner is one public test signer: seed, master key and fingerprint.
type fgSigner struct {
	id     string
	seed   []byte
	master *hdkeychain.ExtendedKey
	fp     [4]byte
}

func fgNewSigner(t *testing.T, i int) *fgSigner {
	t.Helper()
	seed := sha256.Sum256([]byte(fgSeedPrefix + strconv.Itoa(i)))
	master, err := hdkeychain.NewMaster(seed[:], fgNet)
	if err != nil {
		t.Fatalf("signer %d: master key: %v", i, err)
	}
	pub, err := master.ECPubKey()
	if err != nil {
		t.Fatalf("signer %d: master public key: %v", i, err)
	}
	s := &fgSigner{id: "s" + strconv.Itoa(i), seed: seed[:], master: master}
	copy(s.fp[:], btcutil.Hash160(pub.SerializeCompressed())[:4])
	return s
}

// fgWalletDef is one row of the wallet table in §16.2.
type fgWalletDef struct {
	id         string
	scriptType ScriptType
	m          int
	sorted     bool
	signers    []int
	noOrigin   bool
	prefix     []uint32
	// accountOverride maps a signer to an account path other than the
	// script type's default (mixedorigin).
	accountOverride map[int]string
	addresses       [][2]uint32
	hasColdcard     bool
	hasBSMS         bool
	hasSparrow      bool
}

var fgAllAddresses = [][2]uint32{{0, 0}, {0, 1}, {0, 5}, {0, 99}, {1, 0}, {1, 3}}

func fgWalletDefs() []fgWalletDef {
	all15 := make([]int, 15)
	for i := range all15 {
		all15[i] = i
	}
	return []fgWalletDef{
		{id: "w-wsh-2of3", scriptType: P2WSH, m: 2, sorted: true, signers: []int{0, 1, 2},
			addresses: fgAllAddresses, hasColdcard: true, hasBSMS: true, hasSparrow: true},
		{id: "w-shwsh-2of3", scriptType: P2SHP2WSH, m: 2, sorted: true, signers: []int{0, 1, 2},
			addresses: fgAllAddresses, hasColdcard: true, hasBSMS: true, hasSparrow: true},
		{id: "w-sh-2of3", scriptType: P2SH, m: 2, sorted: true, signers: []int{0, 1, 2},
			addresses: fgAllAddresses, hasColdcard: true, hasBSMS: true, hasSparrow: true},
		{id: "w-wsh-3of5-multi", scriptType: P2WSH, m: 3, sorted: false, signers: []int{3, 4, 5, 6, 7},
			addresses: fgAllAddresses, hasBSMS: true, hasSparrow: true},
		{id: "w-sh-15of15", scriptType: P2SH, m: 15, sorted: true, signers: all15,
			addresses: [][2]uint32{{0, 0}, {1, 0}}, hasColdcard: true, hasBSMS: true, hasSparrow: true},
		{id: "w-wsh-1of2-noorigin", scriptType: P2WSH, m: 1, sorted: true, signers: []int{8, 9}, noOrigin: true,
			addresses: fgAllAddresses, hasSparrow: true},
		{id: "w-wsh-2of2-prefix", scriptType: P2WSH, m: 2, sorted: true, signers: []int{10, 11}, prefix: []uint32{7},
			addresses: fgAllAddresses},
		{id: "w-shwsh-2of3-mixedorigin", scriptType: P2SHP2WSH, m: 2, sorted: true, signers: []int{0, 1, 2},
			accountOverride: map[int]string{1: "m/48'/0'/5'/1'"},
			addresses:       fgAllAddresses, hasColdcard: true, hasBSMS: true, hasSparrow: true},
	}
}

func fgDefaultAccount(st ScriptType) string {
	switch st {
	case P2WSH:
		return "m/48'/0'/0'/2'"
	case P2SHP2WSH:
		return "m/48'/0'/0'/1'"
	}
	return "m/45'"
}

// fgKey is one signer's key in a wallet, in source order.
type fgKey struct {
	signer      *fgSigner
	accountPath string
	account     *hdkeychain.ExtendedKey // private, at accountPath
	xpub        string
	fingerprint string // lowercase hex
	hasOrigin   bool
	originSteps []uint32
	prefix      []uint32
}

type fgWallet struct {
	def  fgWalletDef
	keys []fgKey
}

func (w *fgWallet) childPath(k fgKey, chain, index uint32) []uint32 {
	p := append([]uint32(nil), k.prefix...)
	return append(p, chain, index)
}

// sourceWallet is the wallet in source order (the order the descriptor and
// the Coldcard file list the keys), as multisig.Wallet.
func (w *fgWallet) sourceWallet(chain, index uint32) Wallet {
	out := Wallet{ScriptType: w.def.scriptType, M: w.def.m, Sorted: w.def.sorted}
	for _, k := range w.keys {
		origin := ""
		if k.hasOrigin {
			origin = k.accountPath
		}
		out.Keys = append(out.Keys, WalletKey{
			XPub: k.xpub, Fingerprint: k.fingerprint, OriginPath: origin,
			ChildPath: w.childPath(k, chain, index),
		})
	}
	return out
}

func fgParsePath(t *testing.T, path string) []uint32 {
	t.Helper()
	if path == "m" {
		return nil
	}
	if !strings.HasPrefix(path, "m/") {
		t.Fatalf("bad path %q", path)
	}
	var out []uint32
	for _, p := range strings.Split(path[2:], "/") {
		h := strings.HasSuffix(p, "'")
		p = strings.TrimSuffix(p, "'")
		v, err := strconv.ParseUint(p, 10, 31)
		if err != nil {
			t.Fatalf("bad path step %q", p)
		}
		if h {
			v += hdkeychain.HardenedKeyStart
		}
		out = append(out, uint32(v))
	}
	return out
}

func fgDerivePriv(t *testing.T, k *hdkeychain.ExtendedKey, path []uint32) *hdkeychain.ExtendedKey {
	t.Helper()
	for _, s := range path {
		var err error
		if k, err = k.Derive(s); err != nil {
			t.Fatalf("derive: %v", err)
		}
	}
	return k
}

func fgBuildWallet(t *testing.T, signers []*fgSigner, def fgWalletDef) *fgWallet {
	t.Helper()
	w := &fgWallet{def: def}
	for _, si := range def.signers {
		s := signers[si]
		acct := fgDefaultAccount(def.scriptType)
		if o, ok := def.accountOverride[si]; ok {
			acct = o
		}
		steps := fgParsePath(t, acct)
		priv := fgDerivePriv(t, s.master, steps)
		pub, err := priv.Neuter()
		if err != nil {
			t.Fatal(err)
		}
		k := fgKey{signer: s, accountPath: acct, account: priv, xpub: pub.String(),
			hasOrigin: !def.noOrigin, prefix: append([]uint32{}, def.prefix...)}
		if !strings.HasPrefix(k.xpub, "xpub") {
			t.Fatalf("account key is not written as xpub")
		}
		if k.hasOrigin {
			k.fingerprint = hex.EncodeToString(s.fp[:])
			k.originSteps = steps
		} else {
			// Without [...] the frontend uses the xpub's own fingerprint.
			ecpub, err := pub.ECPubKey()
			if err != nil {
				t.Fatal(err)
			}
			k.fingerprint = hex.EncodeToString(btcutil.Hash160(ecpub.SerializeCompressed())[:4])
		}
		w.keys = append(w.keys, k)
	}
	return w
}

// fgSlip132 re-encodes an xpub under another SLIP-132 version.
func fgSlip132(t *testing.T, xpub string, version []byte) string {
	t.Helper()
	raw, ver, err := base58.CheckDecode(xpub)
	if err != nil {
		t.Fatalf("decode xpub: %v", err)
	}
	payload := append([]byte{ver}, raw...)
	if len(payload) != 78 {
		t.Fatalf("xpub payload is %d bytes", len(payload))
	}
	out := append(append([]byte(nil), version...), payload[4:]...)
	sum := chainhash.DoubleHashB(out)[:4]
	return base58.Encode(append(out, sum...))
}

var (
	fgVersionZpub = []byte{0x02, 0xaa, 0x7e, 0xd3}
	fgVersionYpub = []byte{0x02, 0x95, 0xb4, 0x3f}
)

func (w *fgWallet) slip132(t *testing.T, k fgKey) string {
	switch w.def.scriptType {
	case P2WSH:
		return fgSlip132(t, k.xpub, fgVersionZpub)
	case P2SHP2WSH:
		return fgSlip132(t, k.xpub, fgVersionYpub)
	}
	return k.xpub
}

// ---------------------------------------------------------------- texts

// fgFormatPath writes a path with ' or h for hardened steps.
func fgFormatSteps(steps []uint32, mark string) string {
	var b strings.Builder
	for _, s := range steps {
		b.WriteByte('/')
		if s >= hdkeychain.HardenedKeyStart {
			b.WriteString(strconv.FormatUint(uint64(s-hdkeychain.HardenedKeyStart), 10))
			b.WriteString(mark)
		} else {
			b.WriteString(strconv.FormatUint(uint64(s), 10))
		}
	}
	return b.String()
}

// fgDescriptor writes the wallet as the frontend's formatDescriptor does
// (§3.2): keys in source order, lowercase fingerprints, xpub versions, the
// tail asked for, the checksum appended when withChecksum.
func (w *fgWallet) descriptor(t *testing.T, tail, mark string, withChecksum bool) string {
	t.Helper()
	var keys []string
	for _, k := range w.keys {
		var b strings.Builder
		if k.hasOrigin {
			b.WriteString("[" + k.fingerprint + fgFormatSteps(k.originSteps, mark) + "]")
		}
		b.WriteString(k.xpub)
		b.WriteString(fgFormatSteps(k.prefix, mark))
		switch tail {
		case "multipath":
			b.WriteString("/<0;1>/*")
		case "receive":
			b.WriteString("/0/*")
		case "change":
			b.WriteString("/1/*")
		case "doubleStar":
			b.WriteString("/**")
		default:
			t.Fatalf("unknown tail %q", tail)
		}
		keys = append(keys, b.String())
	}
	fn := "multi"
	if w.def.sorted {
		fn = "sortedmulti"
	}
	ms := fmt.Sprintf("%s(%d,%s)", fn, w.def.m, strings.Join(keys, ","))
	var body string
	switch w.def.scriptType {
	case P2WSH:
		body = "wsh(" + ms + ")"
	case P2SHP2WSH:
		body = "sh(wsh(" + ms + "))"
	case P2SH:
		body = "sh(" + ms + ")"
	}
	if !withChecksum {
		return body
	}
	sum, ok := fgDescChecksum(body)
	if !ok {
		t.Fatalf("descriptor has a character outside the checksum charset")
	}
	return body + "#" + sum
}

func fgColdcardFormat(st ScriptType) string {
	switch st {
	case P2WSH:
		return "P2WSH"
	case P2SHP2WSH:
		return "P2SH-P2WSH"
	}
	return "P2SH"
}

// coldcardFile writes a Coldcard multisig setup file (§3.3). One Derivation
// line for all keys when they share an account path, otherwise one before
// each key.
func (w *fgWallet) coldcardFile(t *testing.T, slip132 bool) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("# Coldcard Multisig setup file (koinvote frontend golden)\n")
	b.WriteString("# TEST KEYS ONLY. Never send coins to these addresses.\n#\n")
	fmt.Fprintf(&b, "Name: golden %s\n", w.def.id)
	fmt.Fprintf(&b, "Policy: %d of %d\n", w.def.m, len(w.keys))
	shared := true
	for _, k := range w.keys {
		if k.accountPath != w.keys[0].accountPath {
			shared = false
		}
	}
	if shared {
		fmt.Fprintf(&b, "Derivation: %s\n", w.keys[0].accountPath)
	}
	fmt.Fprintf(&b, "Format: %s\n", fgColdcardFormat(w.def.scriptType))
	b.WriteString("\n")
	for _, k := range w.keys {
		if !shared {
			fmt.Fprintf(&b, "Derivation: %s\n", k.accountPath)
		}
		key := k.xpub
		if slip132 {
			key = w.slip132(t, k)
		}
		fmt.Fprintf(&b, "%s: %s\n", strings.ToUpper(k.fingerprint), key)
		if !shared {
			b.WriteString("\n")
		}
	}
	return b.String()
}

func fgBSMS(descriptor, restrictions, address string) string {
	return "BSMS 1.0\n" + descriptor + "\n" + restrictions + "\n" + address + "\n"
}

func (w *fgWallet) texts(t *testing.T, addr00, addr01 string) fgTexts {
	t.Helper()
	multipath := w.descriptor(t, "multipath", "'", true)
	receive := w.descriptor(t, "receive", "'", true)
	change := w.descriptor(t, "change", "'", true)
	tx := fgTexts{
		DescriptorMultipath:  multipath,
		DescriptorMultipathH: w.descriptor(t, "multipath", "h", true),
		DescriptorReceive:    receive,
		DescriptorChange:     change,
		DescriptorDoubleStar: w.descriptor(t, "doubleStar", "'", true),
		DescriptorNoChecksum: w.descriptor(t, "multipath", "'", false),
		DescriptorPretty:     strings.ReplaceAll(multipath, ",", ",\n  "),
	}
	// The correct checksum with its last character replaced.
	last := multipath[len(multipath)-1]
	repl := byte('q')
	if last == 'q' {
		repl = 'p'
	}
	tx.DescriptorBadChecksum = multipath[:len(multipath)-1] + string(repl)

	if w.def.hasSparrow {
		tx.SparrowExportFile = "# Receive and change descriptor (BIP389):\n" + multipath + "\n\n" +
			"# Receive descriptor (Bitcoin Core):\n" + receive + "\n\n" +
			"# Change descriptor (Bitcoin Core):\n" + change + "\n"
	}
	if w.def.hasColdcard {
		tx.ColdcardFileXpub = w.coldcardFile(t, false)
		tx.ColdcardFileSlip132 = w.coldcardFile(t, true)
	}
	if w.def.hasBSMS {
		ds := tx.DescriptorDoubleStar
		tx.BSMS = fgBSMS(ds, "/0/*,/1/*", addr00)
		tx.BSMSNoRestrictions = fgBSMS(ds, "No path restrictions", addr00)
		tx.BSMSBadAddress = fgBSMS(ds, "/0/*,/1/*", addr01)
	}
	return tx
}

// ---------------------------------------------------------------- derivation

// fgDerived is one address of a wallet with the private keys behind it, in
// script order.
type fgDerived struct {
	chain, index uint32
	dw           *DerivedWallet
	pkScript     []byte
	privs        []*btcec.PrivateKey // script order
	payload      fgPayload
}

func (w *fgWallet) derive(t *testing.T, chain, index uint32) *fgDerived {
	t.Helper()
	src := w.sourceWallet(chain, index)
	dw, err := DeriveWallet(src, fgNet)
	if err != nil {
		t.Fatalf("%s (%d,%d): DeriveWallet: %v", w.def.id, chain, index, err)
	}
	d := &fgDerived{chain: chain, index: index, dw: dw}

	// Independent check: derive each script key from the signer's private
	// account key with hdkeychain and compare.
	for pos, dk := range dw.Keys {
		k := w.keys[dk.InputIndex]
		priv := fgDerivePriv(t, k.account, w.childPath(k, chain, index))
		ec, err := priv.ECPrivKey()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ec.PubKey().SerializeCompressed(), dk.PubKey) {
			t.Fatalf("%s (%d,%d): script key %d differs from the hdkeychain derivation", w.def.id, chain, index, pos)
		}
		if dk.Fingerprint != k.fingerprint {
			t.Fatalf("%s: fingerprint not carried", w.def.id)
		}
		d.privs = append(d.privs, ec)
	}

	addr, err := btcutil.DecodeAddress(dw.Address, fgNet)
	if err != nil {
		t.Fatal(err)
	}
	if d.pkScript, err = txscript.PayToAddrScript(addr); err != nil {
		t.Fatal(err)
	}

	// The payload: keys in script order (§6). BindWallet must give the
	// same script, address and wallet hash.
	d.payload = fgPayload{ScriptType: w.def.scriptType, Threshold: w.def.m, Sorted: w.def.sorted}
	var bound Wallet
	bound.ScriptType, bound.M, bound.Sorted = w.def.scriptType, w.def.m, w.def.sorted
	for _, dk := range dw.Keys {
		k := w.keys[dk.InputIndex]
		pk := fgPayloadKey{XPub: k.xpub, Fingerprint: k.fingerprint, ChildPath: w.childPath(k, chain, index)}
		origin := ""
		if k.hasOrigin {
			origin = k.accountPath
			o := origin
			pk.OriginPath = &o
		}
		d.payload.Keys = append(d.payload.Keys, pk)
		bound.Keys = append(bound.Keys, WalletKey{XPub: pk.XPub, Fingerprint: pk.Fingerprint, OriginPath: origin, ChildPath: pk.ChildPath})
	}
	bw, err := BindWallet(bound, dw.Address, fgNet)
	if err != nil {
		t.Fatalf("%s (%d,%d): BindWallet(payload): %v", w.def.id, chain, index, err)
	}
	if !bytes.Equal(bw.Script, dw.Script) || bw.Address != dw.Address || bw.WalletHash != dw.WalletHash {
		t.Fatalf("%s (%d,%d): the payload binds to another script, address or wallet hash", w.def.id, chain, index)
	}
	for i := range bw.Keys {
		if !bytes.Equal(bw.Keys[i].PubKey, dw.Keys[i].PubKey) || bw.Keys[i].FullPath != dw.Keys[i].FullPath {
			t.Fatalf("%s (%d,%d): payload key %d differs", w.def.id, chain, index, i)
		}
	}
	return d
}

func (d *fgDerived) out() fgAddressOut {
	o := fgAddressOut{
		Chain: d.chain, Index: d.index, Address: d.dw.Address,
		ScriptHex: hex.EncodeToString(d.dw.Script), ScriptPubKeyHex: hex.EncodeToString(d.pkScript),
		Payload: d.payload, WalletHashHex: hex.EncodeToString(d.dw.WalletHash[:]),
	}
	for _, k := range d.dw.Keys {
		o.Keys = append(o.Keys, fgDerivedOut{PubKey: hex.EncodeToString(k.PubKey), Fingerprint: k.Fingerprint,
			Path: k.FullPath, InputIndex: k.InputIndex})
	}
	return o
}

// ---------------------------------------------------------------- answers

func fgAnswerHash(kind, answer string) (canonical, hash string) {
	canonical = answer
	if kind == "open" {
		canonical = strings.TrimSpace(answer)
	}
	sum := sha256.Sum256([]byte(canonical))
	return canonical, hex.EncodeToString(sum[:])
}

func fgPlaintext(kind, answerHash string) string {
	return fmt.Sprintf("koinvote.com | type:%s | SHA256(%s) | %s | %s | %s",
		kind, answerHash, fgEventID, fgNonceTimestamp, fgRandomCode)
}

func fgAnswers() []fgAnswerOut {
	list := []struct{ kind, answer string }{
		{"single", "Yes"},
		{"single", "  Yes  "},
		{"open", "Yes"},
		{"open", "  Yes \n"},
		{"open", "\u0085Yes\u0085"},
		{"open", "\ufeffYes"},
		{"open", "\u3000全形空白\u3000"},
		{"open", "\u00a0nbsp\u00a0"},
		{"open", "\u200bzw\u200b"},
		{"open", "\u180ex"},
		{"open", "\u2028x\u2029"},
		{"open", "e\u0301"},
		{"open", "\u00e9"},
		{"open", "多簽 multisig 測試"},
	}
	var out []fgAnswerOut
	for _, a := range list {
		c, h := fgAnswerHash(a.kind, a.answer)
		out = append(out, fgAnswerOut{Kind: a.kind, Answer: a.answer, Canonical: c, AnswerHash: h})
	}
	return out
}

// ---------------------------------------------------------------- templates

func fgTemplates(t *testing.T, signers []*fgSigner) []fgTemplateOut {
	t.Helper()
	key := func(i int) []byte {
		pub, err := signers[i].master.ECPubKey()
		if err != nil {
			t.Fatal(err)
		}
		return pub.SerializeCompressed()
	}
	push := func(k []byte) []byte { return append([]byte{byte(len(k))}, k...) }
	cat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	op := func(v int) []byte { return []byte{smallIntOp(v)} }
	cms := []byte{txscript.OP_CHECKMULTISIG}

	keys := func(n int) []byte {
		var b []byte
		for i := 0; i < n; i++ {
			b = append(b, push(key(i))...)
		}
		return b
	}
	uncompressed := func(i int) []byte {
		pub, _ := signers[i].master.ECPubKey()
		return pub.SerializeUncompressed()
	}
	hybrid := append([]byte(nil), uncompressed(0)...)
	hybrid[0] = 0x06 | (hybrid[64] & 1)

	// An x coordinate with no point on the curve, the first one counting up.
	var offCurve []byte
	for x := byte(1); ; x++ {
		cand := append([]byte{0x02}, make([]byte, 32)...)
		cand[32] = x
		if _, err := btcec.ParsePubKey(cand); err != nil {
			offCurve = cand
			break
		}
	}
	prefix04 := append([]byte{0x04}, key(0)[1:]...) // 33 bytes, not compressed

	ok2of3 := cat(op(2), keys(3), op(3), cms)
	// Sixteen keys: s0..s14 and one more distinct key (s0's m/0').
	extra, err := fgDerivePriv(t, signers[0].master, []uint32{hdkeychain.HardenedKeyStart}).ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	sixteen := cat(op(1), keys(15), push(extra.SerializeCompressed()), op(16), cms)
	cases := []struct {
		id     string
		script []byte
	}{
		{"ok-1of1", cat(op(1), keys(1), op(1), cms)},
		{"ok-2of3", ok2of3},
		{"ok-15of15", cat(op(15), keys(15), op(15), cms)},
		{"empty", nil},
		{"op0-start", cat([]byte{txscript.OP_0}, keys(2), op(2), cms)},
		{"zero-of-zero", []byte{txscript.OP_0, txscript.OP_0, txscript.OP_CHECKMULTISIG}},
		{"zero-of-one", cat([]byte{txscript.OP_0}, keys(1), op(1), cms)},
		{"m-greater-than-n", cat(op(3), keys(2), op(2), cms)},
		{"n-mismatch", cat(op(2), keys(3), op(2), cms)},
		{"sixteen-keys", sixteen},
		{"pushdata1-key", cat(op(1), []byte{txscript.OP_PUSHDATA1, 33}, key(0), op(1), cms)},
		{"uncompressed-65", cat(op(1), push(uncompressed(0)), op(1), cms)},
		{"hybrid-65", cat(op(1), push(hybrid), op(1), cms)},
		{"prefix-04-33", cat(op(1), push(prefix04), op(1), cms)},
		{"not-on-curve", cat(op(1), push(offCurve), op(1), cms)},
		{"duplicate-key", cat(op(2), push(key(0)), push(key(0)), op(2), cms)},
		{"trailing-byte", cat(ok2of3, []byte{0x00})},
		{"op-swap", []byte{txscript.OP_1, txscript.OP_SWAP, txscript.OP_1, txscript.OP_CHECKMULTISIG}},
		{"junk-push", cat(op(1), []byte{0x05, 1, 2, 3, 4, 5}, push(key(0)), op(2), cms)},
		{"no-checkmultisig", cat(op(1), keys(1), op(1))},
		{"checkmultisigverify", cat(op(1), keys(1), op(1), []byte{txscript.OP_CHECKMULTISIGVERIFY})},
	}

	wantOK := map[string]bool{"ok-1of1": true, "ok-2of3": true, "ok-15of15": true}
	var out []fgTemplateOut
	for _, c := range cases {
		o := fgTemplateOut{ID: c.id, ScriptHex: hex.EncodeToString(c.script)}
		tmpl, err := ParseTemplate(c.script)
		switch {
		case err == nil:
			o.OK, o.M, o.N = true, tmpl.M, tmpl.N()
		case errors.Is(err, ErrTooManyKeys):
			o.GoError = "ErrTooManyKeys"
		case errors.Is(err, ErrTemplateInvalid):
			o.GoError = "ErrTemplateInvalid"
		default:
			t.Fatalf("template %s: unexpected error class: %v", c.id, err)
		}
		if o.OK != wantOK[c.id] {
			t.Fatalf("template %s: ParseTemplate ok=%v, the case expects %v", c.id, o.OK, wantOK[c.id])
		}
		out = append(out, o)
	}
	return out
}

// ---------------------------------------------------------------- requests

type fgRequestDef struct {
	id      string
	wallet  string
	chain   uint32
	index   uint32
	version int32
	kind    string
}

func fgRequestDefs() []fgRequestDef {
	var out []fgRequestDef
	for _, w := range []struct{ id, slug string }{{"w-wsh-2of3", "wsh"}, {"w-shwsh-2of3", "shwsh"}, {"w-sh-2of3", "sh"}} {
		for _, v := range []int32{0, 2} {
			for _, k := range []string{"single", "open"} {
				out = append(out, fgRequestDef{
					id: fmt.Sprintf("r-%s-v%d-%s", w.slug, v, k), wallet: w.id, chain: 0, index: 5, version: v, kind: k,
				})
			}
		}
	}
	return append(out,
		fgRequestDef{id: "r-wsh-3of5-multi-v0-single", wallet: "w-wsh-3of5-multi", chain: 0, index: 1, version: 0, kind: "single"},
		fgRequestDef{id: "r-sh-15of15-v2-single", wallet: "w-sh-15of15", chain: 0, index: 0, version: 2, kind: "single"},
		fgRequestDef{id: "r-wsh-1of2-noorigin-v0-open", wallet: "w-wsh-1of2-noorigin", chain: 1, index: 3, version: 0, kind: "open"},
		fgRequestDef{id: "r-wsh-2of2-prefix-v0-single", wallet: "w-wsh-2of2-prefix", chain: 0, index: 0, version: 0, kind: "single"},
	)
}

func fgAnswerFor(kind string) string {
	if kind == "single" {
		return fgSingleAnswer
	}
	return fgOpenAnswer
}

// fgReq is a built request with what the generator needs afterwards.
type fgReq struct {
	def       fgRequestDef
	w         *fgWallet
	d         *fgDerived
	req       *Request
	plaintext string
	toSpend   *wire.MsgTx
	toSign    *wire.MsgTx
	sigs      [][]byte // script order
	out       fgRequestOut
}

func fgSign(t *testing.T, priv *btcec.PrivateKey, digest []byte) []byte {
	t.Helper()
	if len(digest) != 32 {
		t.Fatalf("digest is %d bytes", len(digest))
	}
	return append(ecdsa.Sign(priv, digest).Serialize(), byte(txscript.SigHashAll))
}

func fgTxBytes(t *testing.T, tx *wire.MsgTx) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := tx.SerializeNoWitness(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func fgNewRequest(t *testing.T, w *fgWallet, d *fgDerived, plaintext string, version int32) *Request {
	t.Helper()
	req, err := NewRequest(RequestParams{
		Address: d.dw.Address, ScriptType: w.def.scriptType, Script: d.dw.Script,
		Message: plaintext, TxVersion: version, Net: fgNet,
	})
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return req
}

func fgBuildRequest(t *testing.T, def fgRequestDef, w *fgWallet) *fgReq {
	t.Helper()
	d := w.derive(t, def.chain, def.index)
	answer := fgAnswerFor(def.kind)
	_, hash := fgAnswerHash(def.kind, answer)
	plaintext := fgPlaintext(def.kind, hash)
	req := fgNewRequest(t, w, d, plaintext, def.version)

	r := &fgReq{def: def, w: w, d: d, req: req, plaintext: plaintext}
	r.toSpend = buildToSpend(plaintext, d.pkScript)
	r.toSign = buildToSign(r.toSpend.TxHash(), def.version, outputStandard)
	if !bytes.Equal(fgTxBytes(t, r.toSign), fgTxBytes(t, req.toSign)) {
		t.Fatalf("%s: to_sign differs from the request's", def.id)
	}
	mh := messageHash(plaintext)

	o := fgRequestOut{
		ID: def.id, Wallet: w.def.id, Chain: def.chain, Index: def.index,
		Address: d.dw.Address, ScriptType: w.def.scriptType, ScriptHex: hex.EncodeToString(d.dw.Script),
		Kind: def.kind, Answer: answer, AnswerHash: hash, Plaintext: plaintext, TxVersion: def.version,
		MessageHashHex:   hex.EncodeToString(mh[:]),
		ToSpendHex:       hex.EncodeToString(fgTxBytes(t, r.toSpend)),
		ToSpendTxid:      r.toSpend.TxHash().String(),
		ToSignHex:        hex.EncodeToString(fgTxBytes(t, r.toSign)),
		ToSignTxid:       r.toSign.TxHash().String(),
		SighashHex:       hex.EncodeToString(req.SigHash()),
		SighashTrezorHex: hex.EncodeToString(req.trezorDigest),
	}
	for i, k := range d.dw.Keys {
		o.Signers = append(o.Signers, fgReqSigner{KeyIndex: i, PubKey: hex.EncodeToString(k.PubKey),
			Fingerprint: k.Fingerprint, Path: k.FullPath})
	}

	// Partial signatures, every key; each must pass CheckPartialSignature.
	for i, priv := range d.privs {
		sig := fgSign(t, priv, req.SigHash())
		idx, err := req.CheckPartialSignature(d.dw.Keys[i].PubKey, sig)
		if err != nil || idx != i {
			t.Fatalf("%s: partial signature %d: index %d, %v", def.id, i, idx, err)
		}
		r.sigs = append(r.sigs, sig)
		o.PartialSigs = append(o.PartialSigs, fgSigOut{KeyIndex: i, PubKey: hex.EncodeToString(d.dw.Keys[i].PubKey),
			SignatureHex: hex.EncodeToString(sig)})
	}

	// The Trezor signature: key index 1 (0 when there is one key).
	ti := 1
	if len(d.privs) == 1 {
		ti = 0
	}
	tsig := fgSign(t, d.privs[ti], req.trezorDigest)
	if _, err := req.CheckPartialSignature(d.dw.Keys[ti].PubKey, tsig); !errors.Is(err, ErrTrezorVariant) {
		t.Fatalf("%s: the Trezor signature gives %v, want ErrTrezorVariant", def.id, err)
	}
	o.TrezorSig = fgSigOut{KeyIndex: ti, PubKey: hex.EncodeToString(d.dw.Keys[ti].PubKey), SignatureHex: hex.EncodeToString(tsig)}

	// The full signature from the first m.
	m := w.def.m
	first := map[int][]byte{}
	for i := 0; i < m; i++ {
		first[i] = r.sigs[i]
	}
	full, err := req.Assemble(first)
	if err != nil {
		t.Fatalf("%s: Assemble: %v", def.id, err)
	}
	if _, err := req.VerifyFull(full); err != nil {
		t.Fatalf("%s: VerifyFull: %v", def.id, err)
	}
	o.Full = full

	// PSBTs.
	empty := []int{}
	lowest := []int{0}
	firstM := make([]int, m)
	for i := range firstM {
		firstM[i] = i
	}
	with09 := r.psbt(t, true, nil)
	no09 := r.psbt(t, false, nil)
	sigLowest := r.psbt(t, true, lowest)
	finalized := r.finalizedPSBT(t, firstM, full)
	o.PSBTs = []fgPSBTOut{
		{Label: "with09", IncludeSignedMessage: true, PartialSigs: &empty, Base64: base64.StdEncoding.EncodeToString(with09)},
		{Label: "no09", IncludeSignedMessage: false, PartialSigs: &empty, Base64: base64.StdEncoding.EncodeToString(no09)},
		{Label: "with09-sig-lowest", IncludeSignedMessage: true, PartialSigs: &lowest, Base64: base64.StdEncoding.EncodeToString(sigLowest)},
		{Label: "with09-finalized", IncludeSignedMessage: true, FinalizedWith: firstM, Base64: base64.StdEncoding.EncodeToString(finalized)},
	}
	r.out = o
	return r
}

// psbt is the spike's buildPSBT with withXpubs false (§9.2), plus the
// partial signatures of the key indices given, every map in key order.
func (r *fgReq) psbt(t *testing.T, with09 bool, partial []int) []byte {
	t.Helper()
	st := r.w.def.scriptType
	p := &fgPSBT{tx: r.toSign.Copy()}
	p.global = fgMap{{key: []byte{fgGlobalUnsignedTx}, value: fgTxBytes(t, r.toSign)}}
	if with09 {
		p.global = append(p.global, fgKV{[]byte{fgGlobalSignedMsg}, []byte(r.plaintext)})
	}

	var full bytes.Buffer
	if err := r.toSpend.Serialize(&full); err != nil {
		t.Fatal(err)
	}
	in := fgMap{{key: []byte{fgInNonWitnessUtxo}, value: full.Bytes()}}
	if fgIsSegwit(st) {
		in = append(in, fgKV{[]byte{fgInWitnessUtxo}, fgSerializeTxOut(r.toSpend.TxOut[0])})
	}
	var ps fgMap
	for _, i := range partial {
		ps = append(ps, fgKV{append([]byte{fgInPartialSig}, r.d.dw.Keys[i].PubKey...), r.sigs[i]})
	}
	sort.Slice(ps, func(i, j int) bool { return bytes.Compare(ps[i].key, ps[j].key) < 0 })
	in = append(in, ps...)
	var sh [4]byte
	binary.LittleEndian.PutUint32(sh[:], uint32(txscript.SigHashAll))
	in = append(in, fgKV{[]byte{fgInSighashType}, sh[:]})
	script := r.d.dw.Script
	switch st {
	case P2SH:
		in = append(in, fgKV{[]byte{fgInRedeemScript}, append([]byte(nil), script...)})
	case P2SHP2WSH:
		in = append(in, fgKV{[]byte{fgInRedeemScript}, witnessProgram(script)})
		in = append(in, fgKV{[]byte{fgInWitnessScript}, append([]byte(nil), script...)})
	case P2WSH:
		in = append(in, fgKV{[]byte{fgInWitnessScript}, append([]byte(nil), script...)})
	}
	var derivs fgMap
	for _, k := range r.d.dw.Keys {
		fp, err := hex.DecodeString(k.Fingerprint)
		if err != nil || len(fp) != 4 {
			t.Fatalf("fingerprint")
		}
		derivs = append(derivs, fgKV{append([]byte{fgInBip32}, k.PubKey...), fgPathValue(fp, fgFullPathSteps(t, k.FullPath))})
	}
	sort.Slice(derivs, func(i, j int) bool { return bytes.Compare(derivs[i].key, derivs[j].key) < 0 })
	in = append(in, derivs...)
	p.inputs = []fgMap{in}
	p.outputs = []fgMap{nil}

	raw := p.serialize()
	r.selfCheckPSBT(t, raw, with09, partial)
	return raw
}

// fgFullPathSteps reads a DerivedKey.FullPath ("m/48'/0'/0'/2'/0/5" or
// "0/5") back to its steps.
func fgFullPathSteps(t *testing.T, s string) []uint32 {
	t.Helper()
	s = strings.TrimPrefix(strings.TrimPrefix(s, "m"), "/")
	if s == "" {
		return nil
	}
	var out []uint32
	for _, p := range strings.Split(s, "/") {
		h := strings.HasSuffix(p, "'")
		v, err := strconv.ParseUint(strings.TrimSuffix(p, "'"), 10, 31)
		if err != nil {
			t.Fatalf("bad path step")
		}
		if h {
			v += hdkeychain.HardenedKeyStart
		}
		out = append(out, uint32(v))
	}
	return out
}

// selfCheckPSBT parses the PSBT back and recomputes, from its own fields,
// the digest a wallet signs: it must be Request.SigHash(). Every key-value
// map must be in ascending key order, and each partial signature in it
// must pass CheckPartialSignature.
func (r *fgReq) selfCheckPSBT(t *testing.T, raw []byte, with09 bool, partial []int) {
	t.Helper()
	p, err := fgParsePSBT(raw)
	if err != nil {
		t.Fatalf("%s: the PSBT does not parse back: %v", r.def.id, err)
	}
	if !bytes.Equal(p.serialize(), raw) {
		t.Fatalf("%s: PSBT round trip changed the bytes", r.def.id)
	}
	for _, m := range append([]fgMap{p.global}, p.inputs...) {
		for i := 1; i < len(m); i++ {
			if bytes.Compare(m[i-1].key, m[i].key) >= 0 {
				t.Fatalf("%s: PSBT map not in ascending key order", r.def.id)
			}
		}
	}
	if _, ok := p.global.getType(fgGlobalXpub); ok {
		t.Fatalf("%s: PSBT has a global xpub", r.def.id)
	}
	msg, ok := p.global.getType(fgGlobalSignedMsg)
	if ok != with09 || (ok && string(msg) != r.plaintext) {
		t.Fatalf("%s: 0x09 field wrong", r.def.id)
	}
	in := p.inputs[0]
	var script []byte
	segwit := fgIsSegwit(r.w.def.scriptType)
	if segwit {
		script, _ = in.getType(fgInWitnessScript)
	} else {
		script, _ = in.getType(fgInRedeemScript)
	}
	pk, amount, err := p.inputUtxo(0)
	if err != nil {
		t.Fatalf("%s: utxo: %v", r.def.id, err)
	}
	digest, err := fgSigHashForInput(0, segwit, script, pk, amount, p.tx, txscript.SigHashAll)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(digest, r.req.SigHash()) {
		t.Fatalf("%s: the PSBT's digest differs from Request.SigHash()", r.def.id)
	}
	sigs := in.ofType(fgInPartialSig)
	if len(sigs) != len(partial) {
		t.Fatalf("%s: %d partial signatures in the PSBT, want %d", r.def.id, len(sigs), len(partial))
	}
	for _, e := range sigs {
		if _, err := r.req.CheckPartialSignature(e.key[1:], e.value); err != nil {
			t.Fatalf("%s: partial signature in the PSBT: %v", r.def.id, err)
		}
	}
	if len(in.ofType(fgInBip32)) != len(r.d.dw.Keys) {
		t.Fatalf("%s: BIP32 derivations missing", r.def.id)
	}
}

// finalizedPSBT finalizes input 0 with the signatures of the key indices in
// pick (script order) as BIP-174 does: input 0 keeps only 00, 01 (segwit),
// 07 (p2sh, p2sh-p2wsh) and 08 (segwit); the global map keeps 00 and 09.
// The finalized spend must equal the full signature.
func (r *fgReq) finalizedPSBT(t *testing.T, pick []int, full string) []byte {
	t.Helper()
	st := r.w.def.scriptType
	var sigs [][]byte
	for _, i := range pick {
		sigs = append(sigs, r.sigs[i])
	}
	spend := r.toSign.Copy()
	if err := setSpend(spend.TxIn[0], st, r.d.dw.Script, sigs); err != nil {
		t.Fatal(err)
	}

	p := &fgPSBT{tx: r.toSign.Copy()}
	p.global = fgMap{
		{key: []byte{fgGlobalUnsignedTx}, value: fgTxBytes(t, r.toSign)},
		{key: []byte{fgGlobalSignedMsg}, value: []byte(r.plaintext)},
	}
	var toSpend bytes.Buffer
	if err := r.toSpend.Serialize(&toSpend); err != nil {
		t.Fatal(err)
	}
	in := fgMap{{key: []byte{fgInNonWitnessUtxo}, value: toSpend.Bytes()}}
	if fgIsSegwit(st) {
		in = append(in, fgKV{[]byte{fgInWitnessUtxo}, fgSerializeTxOut(r.toSpend.TxOut[0])})
	}
	if st == P2SH || st == P2SHP2WSH {
		in = append(in, fgKV{[]byte{fgInFinalScriptSig}, append([]byte(nil), spend.TxIn[0].SignatureScript...)})
	}
	if fgIsSegwit(st) {
		in = append(in, fgKV{[]byte{fgInFinalWitness}, fgSerializeWitness(spend.TxIn[0].Witness)})
	}
	p.inputs = []fgMap{in}
	p.outputs = []fgMap{nil}
	raw := p.serialize()

	// Self-check: read the finalized fields back into to_sign; the result is
	// the full signature, which VerifyFull accepts.
	back, err := fgParsePSBT(raw)
	if err != nil {
		t.Fatalf("%s: finalized PSBT does not parse: %v", r.def.id, err)
	}
	tx := back.tx.Copy()
	if v, ok := back.inputs[0].getType(fgInFinalScriptSig); ok {
		tx.TxIn[0].SignatureScript = v
	}
	if v, ok := back.inputs[0].getType(fgInFinalWitness); ok {
		w, err := fgParseWitness(v)
		if err != nil {
			t.Fatal(err)
		}
		tx.TxIn[0].Witness = w
	}
	got, err := encodeFull(tx)
	if err != nil {
		t.Fatal(err)
	}
	if got != full {
		t.Fatalf("%s: the finalized PSBT does not give the assembled full signature", r.def.id)
	}
	if _, err := r.req.VerifyFull(got); err != nil {
		t.Fatalf("%s: finalized PSBT: VerifyFull: %v", r.def.id, err)
	}
	return raw
}

// ---------------------------------------------------------------- signature checks

func fgErrName(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrKeyNotInScript):
		return "ErrKeyNotInScript"
	case errors.Is(err, ErrSignatureNotStrict):
		return "ErrSignatureNotStrict"
	case errors.Is(err, ErrTrezorVariant):
		return "ErrTrezorVariant"
	case errors.Is(err, ErrSignatureInvalid):
		return "ErrSignatureInvalid"
	}
	return "unexpected: " + err.Error()
}

// fgExpect is the status the frontend's verifyPartialSignature must give,
// in the API's order (spec §3.6): the length first, then
// CheckPartialSignature's answer.
func fgExpect(sig []byte, err error) string {
	if len(sig) == 0 || len(sig) > MaxSignatureSize {
		return "malformed"
	}
	switch fgErrName(err) {
	case "":
		return "ok"
	case "ErrKeyNotInScript":
		return "not_signer"
	case "ErrSignatureNotStrict":
		return "malformed"
	case "ErrSignatureInvalid":
		return "wrong_message"
	case "ErrTrezorVariant":
		return "trezor"
	}
	return "?"
}

// fgDERParts splits a DER signature (without the sighash byte) into R and S.
func fgDERParts(t *testing.T, der []byte) (r, s []byte) {
	t.Helper()
	if der[0] != 0x30 || der[2] != 0x02 {
		t.Fatalf("not DER")
	}
	rl := int(der[3])
	r = der[4 : 4+rl]
	if der[4+rl] != 0x02 {
		t.Fatalf("not DER")
	}
	sl := int(der[5+rl])
	s = der[6+rl : 6+rl+sl]
	return r, s
}

func fgDER(r, s []byte) []byte {
	out := []byte{0x30, byte(4 + len(r) + len(s)), 0x02, byte(len(r))}
	out = append(out, r...)
	out = append(out, 0x02, byte(len(s)))
	return append(out, s...)
}

func fgSignatureChecks(t *testing.T, byID map[string]*fgReq, s12 *fgSigner) []fgSigCheckOut {
	t.Helper()
	var out []fgSigCheckOut
	for _, rid := range []string{"r-wsh-v0-single", "r-sh-v0-single"} {
		r := byID[rid]
		v2 := byID[strings.Replace(rid, "-v0-", "-v2-", 1)]
		if v2 == nil || v2.plaintext != r.plaintext {
			t.Fatalf("%s: no version-2 request with the same plaintext", rid)
		}
		pub0 := r.d.dw.Keys[0].PubKey
		priv0 := r.d.privs[0]
		good := r.sigs[0]
		der := good[:len(good)-1]
		R, S := fgDERParts(t, der)

		// s12's key at the same account and child path: a real key, not in
		// the script.
		k0 := r.w.keys[r.d.dw.Keys[0].InputIndex]
		s12priv, err := fgDerivePriv(t, fgDerivePriv(t, s12.master, fgParsePath(t, k0.accountPath)),
			r.w.childPath(k0, r.d.chain, r.d.index)).ECPrivKey()
		if err != nil {
			t.Fatal(err)
		}
		s12pub := s12priv.PubKey().SerializeCompressed()
		s12sig := fgSign(t, s12priv, r.req.SigHash())

		// High S: n - S.
		sBig := new(btcec.ModNScalar)
		sBig.SetByteSlice(S)
		sBig.Negate()
		hs := sBig.Bytes()
		highS := hs[:]
		if highS[0]&0x80 != 0 {
			highS = append([]byte{0x00}, highS...)
		}
		highSig := append(fgDER(R, highS), 0x01)

		withLast := func(b byte) []byte { return append(append([]byte(nil), der...), b) }
		rPadded := append(fgDER(append([]byte{0x00}, R...), S), 0x01)
		trailing := append(append([]byte(nil), good...), 0x01)
		tooLong := append([]byte(nil), good...)
		for len(tooLong) < 74 {
			tooLong = append(tooLong, 0x01)
		}

		// Same key, another answer on the same address and version.
		_, otherHash := fgAnswerHash("single", fgOtherAnswer)
		other := fgNewRequest(t, r.w, r.d, fgPlaintext("single", otherHash), r.def.version)
		otherSig := fgSign(t, priv0, other.SigHash())
		v2Sig := fgSign(t, priv0, v2.req.SigHash())
		trezorSig := fgSign(t, priv0, r.req.trezorDigest)

		cases := []struct {
			label  string
			pub    []byte
			sig    []byte
			expect string
		}{
			{"ok", pub0, good, "ok"},
			{"not-signer-s12", s12pub, s12sig, "not_signer"},
			{"not-signer-uncompressed", priv0.PubKey().SerializeUncompressed(), good, "not_signer"},
			{"high-s", pub0, highSig, "malformed"},
			{"sighash-02", pub0, withLast(0x02), "malformed"},
			{"sighash-81", pub0, withLast(0x81), "malformed"},
			{"r-padded", pub0, rPadded, "malformed"},
			{"trailing-byte", pub0, trailing, "malformed"},
			{"too-long-74", pub0, tooLong, "malformed"},
			{"empty", pub0, []byte{}, "malformed"},
			{"empty-not-signer", s12pub, []byte{}, "malformed"},
			{"high-s-not-signer", s12pub, highSig, "not_signer"},
			{"wrong-message-other-answer", pub0, otherSig, "wrong_message"},
			{"wrong-message-v2", pub0, v2Sig, "wrong_message"},
			{"trezor", pub0, trezorSig, "trezor"},
		}
		for _, c := range cases {
			_, err := r.req.CheckPartialSignature(c.pub, c.sig)
			got := fgExpect(c.sig, err)
			if got != c.expect {
				t.Fatalf("%s %s: CheckPartialSignature gives %s (%v), the case expects %s", rid, c.label, got, err, c.expect)
			}
			out = append(out, fgSigCheckOut{Request: rid, Label: c.label, PubKey: hex.EncodeToString(c.pub),
				SignatureHex: hex.EncodeToString(c.sig), Expect: c.expect, GoError: fgErrName(err)})
		}
	}
	return out
}

// ---------------------------------------------------------------- the test

func fgBuild(t *testing.T) []byte {
	t.Helper()
	signers := make([]*fgSigner, 15)
	for i := range signers {
		signers[i] = fgNewSigner(t, i)
	}
	file := fgFile{Schema: fgSchema, Generator: fgGenerator, Network: "mainnet", Warning: fgWarning}
	for _, s := range signers {
		file.Signers = append(file.Signers, fgSignerOut{ID: s.id, SeedHex: hex.EncodeToString(s.seed),
			MasterFingerprint: hex.EncodeToString(s.fp[:])})
	}

	wallets := map[string]*fgWallet{}
	for _, def := range fgWalletDefs() {
		w := fgBuildWallet(t, signers, def)
		wallets[def.id] = w
		wo := fgWalletOut{ID: def.id, ScriptType: def.scriptType, Threshold: def.m, Sorted: def.sorted}
		for _, k := range w.keys {
			origin := ""
			if k.hasOrigin {
				origin = k.accountPath
			}
			wo.Keys = append(wo.Keys, fgKeyOut{Signer: k.signer.id, AccountPath: k.accountPath, Fingerprint: k.fingerprint,
				HasOrigin: k.hasOrigin, OriginPath: origin, XPub: k.xpub, XPubSlip132: w.slip132(t, k),
				Prefix: append([]uint32{}, k.prefix...), Chains: []uint32{0, 1}})
		}
		a00 := w.derive(t, 0, 0)
		a01 := w.derive(t, 0, 1)
		wo.Texts = w.texts(t, a00.dw.Address, a01.dw.Address)
		for _, ci := range def.addresses {
			wo.Addresses = append(wo.Addresses, w.derive(t, ci[0], ci[1]).out())
		}
		file.Wallets = append(file.Wallets, wo)
	}

	file.Templates = fgTemplates(t, signers)
	file.Answers = fgAnswers()

	byID := map[string]*fgReq{}
	for _, def := range fgRequestDefs() {
		r := fgBuildRequest(t, def, wallets[def.wallet])
		byID[def.id] = r
		file.Requests = append(file.Requests, r.out)
	}
	file.SignatureChecks = fgSignatureChecks(t, byID, fgNewSigner(t, 12))

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Readable descriptors (<0;1> instead of <0;1>); the values
	// are the same either way.
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(file); err != nil {
		t.Fatalf("encode: %v", err)
	}
	return buf.Bytes()
}

func TestFrontendGolden(t *testing.T) {
	got := fgBuild(t)
	if t.Failed() {
		return
	}
	// Built twice: nothing in it may depend on time, randomness or map order.
	if again := fgBuild(t); !bytes.Equal(got, again) {
		t.Fatalf("two builds of the golden file differ")
	}

	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll(filepath.Dir(fgPath), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(fgPath, got, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		t.Logf("%s rewritten: copy it unchanged to the frontend's src/utils/multisig/testdata/", fgPath)
		return
	}
	want, err := os.ReadFile(fgPath)
	if err != nil {
		t.Fatalf("read golden: %v (regenerate with UPDATE_GOLDEN=1 go test ./internal/pkg/multisig -run TestFrontendGolden)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf(`the frontend golden vectors no longer match %s.

Something about the multisig verification core or the wallet derivation
changed what the browser must reproduce. On purpose or by accident:

  1. Confirm the change is intended (diff the regenerated file against it).
  2. Regenerate:  UPDATE_GOLDEN=1 go test ./internal/pkg/multisig -run TestFrontendGolden
  3. Copy the file unchanged to the frontend's
     src/utils/multisig/testdata/frontend_golden_v1.json and run its tests.
     If they fail, the two sides now disagree: find out which is right
     before touching either test (frontend spec §16.5).`, fgPath)
	}
}

// ---------------------------------------------------------------- copied from the spike tool
//
// ~/koinvote-spike/src/psbt.go, bip322tx.go and checksum.go: the minimal
// PSBT v0 reader/writer (maps keep file order, so parse -> serialize is
// byte-exact), the BIP-143/legacy digest of an input, and the BIP-380
// descriptor checksum. Renamed with the fg prefix; v2 reading dropped.

const (
	fgGlobalUnsignedTx = 0x00
	fgGlobalXpub       = 0x01
	fgGlobalSignedMsg  = 0x09
	fgGlobalVersion    = 0xfb

	fgInNonWitnessUtxo = 0x00
	fgInWitnessUtxo    = 0x01
	fgInPartialSig     = 0x02
	fgInSighashType    = 0x03
	fgInRedeemScript   = 0x04
	fgInWitnessScript  = 0x05
	fgInBip32          = 0x06
	fgInFinalScriptSig = 0x07
	fgInFinalWitness   = 0x08
)

var fgPSBTMagic = []byte{0x70, 0x73, 0x62, 0x74, 0xff}

type fgKV struct{ key, value []byte }

type fgMap []fgKV

func (m fgMap) getType(t byte) ([]byte, bool) {
	for _, e := range m {
		if bytes.Equal(e.key, []byte{t}) {
			return e.value, true
		}
	}
	return nil, false
}

func (m fgMap) ofType(t byte) []fgKV {
	var out []fgKV
	for _, e := range m {
		if len(e.key) > 0 && e.key[0] == t {
			out = append(out, e)
		}
	}
	return out
}

type fgPSBT struct {
	global  fgMap
	inputs  []fgMap
	outputs []fgMap
	tx      *wire.MsgTx
}

func fgParsePSBT(b []byte) (*fgPSBT, error) {
	if !bytes.HasPrefix(b, fgPSBTMagic) {
		return nil, errors.New("not a PSBT")
	}
	r := bytes.NewReader(b[len(fgPSBTMagic):])
	p := &fgPSBT{}
	var err error
	if p.global, err = fgReadMap(r); err != nil {
		return nil, err
	}
	if v, ok := p.global.getType(fgGlobalVersion); ok && (len(v) != 4 || binary.LittleEndian.Uint32(v) != 0) {
		return nil, errors.New("only PSBT version 0")
	}
	raw, ok := p.global.getType(fgGlobalUnsignedTx)
	if !ok {
		return nil, errors.New("PSBT v0 without an unsigned transaction")
	}
	tx := &wire.MsgTx{}
	tr := bytes.NewReader(raw)
	if err := tx.DeserializeNoWitness(tr); err != nil {
		return nil, fmt.Errorf("unsigned transaction: %v", err)
	}
	if tr.Len() != 0 {
		return nil, errors.New("unsigned transaction has trailing bytes")
	}
	p.tx = tx
	for range tx.TxIn {
		m, err := fgReadMap(r)
		if err != nil {
			return nil, err
		}
		p.inputs = append(p.inputs, m)
	}
	for range tx.TxOut {
		m, err := fgReadMap(r)
		if err != nil {
			return nil, err
		}
		p.outputs = append(p.outputs, m)
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("%d unexpected bytes after the last map", r.Len())
	}
	return p, nil
}

func fgReadMap(r *bytes.Reader) (fgMap, error) {
	var m fgMap
	seen := map[string]bool{}
	for {
		klen, err := wire.ReadVarInt(r, 0)
		if err != nil {
			return nil, fmt.Errorf("map truncated: %v", err)
		}
		if klen == 0 {
			return m, nil
		}
		if klen > uint64(r.Len()) {
			return nil, errors.New("key longer than the data left")
		}
		key := make([]byte, klen)
		if _, err := io.ReadFull(r, key); err != nil {
			return nil, err
		}
		vlen, err := wire.ReadVarInt(r, 0)
		if err != nil {
			return nil, errors.New("truncated value length")
		}
		if vlen > uint64(r.Len()) {
			return nil, errors.New("value longer than the data left")
		}
		value := make([]byte, vlen)
		if _, err := io.ReadFull(r, value); err != nil {
			return nil, err
		}
		if seen[string(key)] {
			return nil, errors.New("duplicate key")
		}
		seen[string(key)] = true
		m = append(m, fgKV{key, value})
	}
}

func (p *fgPSBT) serialize() []byte {
	var b bytes.Buffer
	b.Write(fgPSBTMagic)
	fgWriteMap(&b, p.global)
	for _, m := range p.inputs {
		fgWriteMap(&b, m)
	}
	for _, m := range p.outputs {
		fgWriteMap(&b, m)
	}
	return b.Bytes()
}

func fgWriteMap(b *bytes.Buffer, m fgMap) {
	for _, e := range m {
		_ = wire.WriteVarInt(b, 0, uint64(len(e.key)))
		b.Write(e.key)
		_ = wire.WriteVarInt(b, 0, uint64(len(e.value)))
		b.Write(e.value)
	}
	b.WriteByte(0x00)
}

// inputUtxo returns the scriptPubKey and amount input i spends, from
// witness_utxo or non_witness_utxo.
func (p *fgPSBT) inputUtxo(i int) ([]byte, int64, error) {
	in := p.inputs[i]
	if v, ok := in.getType(fgInWitnessUtxo); ok {
		if len(v) < 9 {
			return nil, 0, errors.New("witness_utxo too short")
		}
		r := bytes.NewReader(v[8:])
		script, err := wire.ReadVarBytes(r, 0, 10000, "pkScript")
		if err != nil || r.Len() != 0 {
			return nil, 0, errors.New("bad witness_utxo")
		}
		return script, int64(binary.LittleEndian.Uint64(v[:8])), nil
	}
	if v, ok := in.getType(fgInNonWitnessUtxo); ok {
		prev := &wire.MsgTx{}
		if err := prev.Deserialize(bytes.NewReader(v)); err != nil {
			return nil, 0, err
		}
		op := p.tx.TxIn[i].PreviousOutPoint
		if prev.TxHash() != op.Hash || int(op.Index) >= len(prev.TxOut) {
			return nil, 0, errors.New("non_witness_utxo does not match the input")
		}
		o := prev.TxOut[op.Index]
		return o.PkScript, o.Value, nil
	}
	return nil, 0, errors.New("input has no utxo")
}

func fgSerializeTxOut(o *wire.TxOut) []byte {
	var b bytes.Buffer
	var v [8]byte
	binary.LittleEndian.PutUint64(v[:], uint64(o.Value))
	b.Write(v[:])
	_ = wire.WriteVarBytes(&b, 0, o.PkScript)
	return b.Bytes()
}

func fgParseWitness(v []byte) (wire.TxWitness, error) {
	r := bytes.NewReader(v)
	n, err := wire.ReadVarInt(r, 0)
	if err != nil || n > 1000 {
		return nil, errors.New("bad witness stack")
	}
	w := make(wire.TxWitness, n)
	for i := range w {
		if w[i], err = wire.ReadVarBytes(r, 0, 100000, "witness item"); err != nil {
			return nil, err
		}
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing bytes after witness stack")
	}
	return w, nil
}

func fgSerializeWitness(w wire.TxWitness) []byte {
	var b bytes.Buffer
	_ = wire.WriteVarInt(&b, 0, uint64(len(w)))
	for _, item := range w {
		_ = wire.WriteVarBytes(&b, 0, item)
	}
	return b.Bytes()
}

func fgIsSegwit(t ScriptType) bool { return t == P2WSH || t == P2SHP2WSH }

func fgPathValue(fp []byte, path []uint32) []byte {
	v := append([]byte(nil), fp...)
	for _, p := range path {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], p)
		v = append(v, b[:]...)
	}
	return v
}

// fgSigHashForInput is the spike's sigHashForInput: the digest input idx
// signs, given the script executed (witness script for segwit, redeem script
// for P2SH).
func fgSigHashForInput(idx int, segwit bool, script, pkScript []byte, amount int64, tx *wire.MsgTx, hashType txscript.SigHashType) ([]byte, error) {
	if segwit {
		fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, amount)
		return txscript.CalcWitnessSigHash(script, txscript.NewTxSigHashes(tx, fetcher), hashType, tx, idx, amount)
	}
	return txscript.CalcSignatureHash(script, hashType, tx, idx)
}

const (
	fgDescInputCharset    = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
	fgDescChecksumCharset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
)

var fgDescGenerator = [5]uint64{0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd}

func fgDescPolymod(symbols []uint64) uint64 {
	chk := uint64(1)
	for _, v := range symbols {
		top := chk >> 35
		chk = (chk&0x7ffffffff)<<5 ^ v
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= fgDescGenerator[i]
			}
		}
	}
	return chk
}

// fgDescChecksum returns the 8-character BIP-380 checksum of desc (without
// '#'), or ok=false if desc has a character outside the descriptor charset.
func fgDescChecksum(desc string) (string, bool) {
	var symbols []uint64
	var groups []uint64
	for _, c := range desc {
		pos := strings.IndexRune(fgDescInputCharset, c)
		if pos < 0 {
			return "", false
		}
		symbols = append(symbols, uint64(pos&31))
		groups = append(groups, uint64(pos>>5))
		if len(groups) == 3 {
			symbols = append(symbols, groups[0]*9+groups[1]*3+groups[2])
			groups = groups[:0]
		}
	}
	switch len(groups) {
	case 1:
		symbols = append(symbols, groups[0])
	case 2:
		symbols = append(symbols, groups[0]*3+groups[1])
	}
	symbols = append(symbols, 0, 0, 0, 0, 0, 0, 0, 0)
	c := fgDescPolymod(symbols) ^ 1
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		out[i] = fgDescChecksumCharset[(c>>(5*(7-uint(i))))&31]
	}
	return string(out), true
}
