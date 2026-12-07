package multisig_test

// Black-box helpers for the bc1p multisig tests (taproot multisig spec §2
// and §3; test list §5.1, B-1 to B-31). Everything here is written from
// BIP-340, BIP-341, BIP-342, BIP-322 and that spec with btcd primitives only;
// nothing calls the package under test except where a helper wraps an
// exported entry point. Every identifier starts with tr.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/multisig"
)

const trGoldenFile = "frontend_golden_taproot_v1.json"

// trNumsHex is BIP-341's H.
const trNumsHex = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"

// trFieldP is the secp256k1 field prime.
var trFieldP, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)

// ---------------------------------------------------------------- the golden file, as the frontend reads it

type trGolden struct {
	Schema          string        `json:"schema"`
	Network         string        `json:"network"`
	NumsXOnlyHex    string        `json:"nums_x_only_hex"`
	NumsXPub        string        `json:"nums_xpub"`
	Wallets         []trGWallet   `json:"wallets"`
	Templates       []trGTemplate `json:"templates"`
	Requests        []trGRequest  `json:"requests"`
	SignatureChecks []trGSigCheck `json:"signature_checks"`
}

type trGKey struct {
	Signer      string   `json:"signer"`
	AccountPath string   `json:"account_path"`
	Fingerprint string   `json:"fingerprint"`
	HasOrigin   bool     `json:"has_origin"`
	OriginPath  string   `json:"origin_path"`
	XPub        string   `json:"xpub"`
	Prefix      []uint32 `json:"prefix"`
	Chains      []uint32 `json:"chains"`
}

type trGWallet struct {
	ID          string `json:"id"`
	ScriptType  string `json:"script_type"`
	Threshold   int    `json:"threshold"`
	Sorted      bool   `json:"sorted"`
	Keys        []trGKey
	InternalKey struct {
		Kind  string  `json:"kind"`
		XOnly string  `json:"x_only"`
		Key   *trGKey `json:"key"`
	} `json:"internal_key"`
	Texts     map[string]string `json:"texts"`
	Addresses []trGAddress      `json:"addresses"`
}

type trGDerivedKey struct {
	PubKey      string `json:"pubkey"`
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path"`
	InputIndex  int    `json:"input_index"`
}

type trGPayload struct {
	ScriptType string `json:"script_type"`
	Threshold  int    `json:"threshold"`
	Sorted     bool   `json:"sorted"`
	Keys       []struct {
		XPub        string   `json:"xpub"`
		Fingerprint string   `json:"fingerprint"`
		OriginPath  *string  `json:"origin_path"`
		ChildPath   []uint32 `json:"child_path"`
	} `json:"keys"`
	InternalKey map[string]any `json:"internal_key"`
}

type trGAddress struct {
	Chain                       uint32          `json:"chain"`
	Index                       uint32          `json:"index"`
	Address                     string          `json:"address"`
	ScriptHex                   string          `json:"script_hex"`
	ScriptPubKeyHex             string          `json:"script_pubkey_hex"`
	InternalKeyHex              string          `json:"internal_key_hex"`
	LeafHashHex                 string          `json:"leaf_hash_hex"`
	OutputKeyHex                string          `json:"output_key_hex"`
	ControlBlockHex             string          `json:"control_block_hex"`
	Keys                        []trGDerivedKey `json:"keys"`
	Payload                     trGPayload      `json:"payload"`
	WalletHashHex               string          `json:"wallet_hash_hex"`
	InternalKeyKnownUnspendable bool            `json:"internal_key_known_unspendable"`
}

type trGTemplate struct {
	ID        string `json:"id"`
	ScriptHex string `json:"script_hex"`
	OK        bool   `json:"ok"`
	M         int    `json:"m"`
	N         int    `json:"n"`
	GoError   string `json:"go_error"`
}

type trGSigner struct {
	KeyIndex    int    `json:"key_index"`
	PubKey      string `json:"pubkey"`
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path"`
}

type trGSig struct {
	KeyIndex     int    `json:"key_index"`
	PubKey       string `json:"pubkey"`
	SignatureHex string `json:"signature_hex"`
}

type trGRequest struct {
	ID                      string      `json:"id"`
	Wallet                  string      `json:"wallet"`
	Chain                   uint32      `json:"chain"`
	Index                   uint32      `json:"index"`
	Address                 string      `json:"address"`
	ScriptType              string      `json:"script_type"`
	ScriptHex               string      `json:"script_hex"`
	ScriptPubKeyHex         string      `json:"script_pubkey_hex"`
	InternalKeyHex          string      `json:"internal_key_hex"`
	LeafHashHex             string      `json:"leaf_hash_hex"`
	OutputKeyHex            string      `json:"output_key_hex"`
	ControlBlockHex         string      `json:"control_block_hex"`
	Signers                 []trGSigner `json:"signers"`
	Kind                    string      `json:"kind"`
	Plaintext               string      `json:"plaintext"`
	TxVersion               int32       `json:"tx_version"`
	MessageHashHex          string      `json:"message_hash_hex"`
	ToSpendHex              string      `json:"to_spend_hex"`
	ToSignHex               string      `json:"to_sign_hex"`
	SighashDefaultHex       string      `json:"sighash_default_hex"`
	SighashAllHex           string      `json:"sighash_all_hex"`
	SighashTrezorDefaultHex string      `json:"sighash_trezor_default_hex"`
	SighashTrezorAllHex     string      `json:"sighash_trezor_all_hex"`
	PartialSigsDefault      []trGSig    `json:"partial_sigs_default"`
	PartialSigsAll          []trGSig    `json:"partial_sigs_all"`
	TrezorSig               trGSig      `json:"trezor_sig"`
	Full                    string      `json:"full"`
	FullAll                 string      `json:"full_all"`
}

type trGSigCheck struct {
	Request      string `json:"request"`
	Label        string `json:"label"`
	PubKey       string `json:"pubkey"`
	SignatureHex string `json:"signature_hex"`
	Expect       string `json:"expect"`
	GoError      string `json:"go_error"`
}

var trGoldenCache *trGolden

func trLoadGolden(t testing.TB) *trGolden {
	t.Helper()
	if trGoldenCache == nil {
		var g trGolden
		bbLoadJSON(t, trGoldenFile, &g)
		if g.Schema != "koinvote/multisig-frontend-golden-taproot/v1" || g.Network != "mainnet" {
			t.Fatalf("golden schema %q network %q", g.Schema, g.Network)
		}
		trGoldenCache = &g
	}
	return trGoldenCache
}

func (g *trGolden) wallet(t testing.TB, id string) *trGWallet {
	t.Helper()
	for i := range g.Wallets {
		if g.Wallets[i].ID == id {
			return &g.Wallets[i]
		}
	}
	t.Fatalf("golden has no wallet %s", id)
	return nil
}

func (w *trGWallet) address(t testing.TB, chain, index uint32) *trGAddress {
	t.Helper()
	for i := range w.Addresses {
		if w.Addresses[i].Chain == chain && w.Addresses[i].Index == index {
			return &w.Addresses[i]
		}
	}
	t.Fatalf("golden wallet %s has no address (%d,%d)", w.ID, chain, index)
	return nil
}

func (g *trGolden) request(t testing.TB, id string) *trGRequest {
	t.Helper()
	for i := range g.Requests {
		if g.Requests[i].ID == id {
			return &g.Requests[i]
		}
	}
	t.Fatalf("golden has no request %s", id)
	return nil
}

// trPayloadWallet is the payload as multisig.Wallet, the x-only internal key
// decoded to its 32 bytes.
func trPayloadWallet(t testing.TB, p trGPayload) multisig.Wallet {
	t.Helper()
	w := multisig.Wallet{ScriptType: multisig.ScriptType(p.ScriptType), M: p.Threshold, Sorted: p.Sorted}
	for _, k := range p.Keys {
		o := ""
		if k.OriginPath != nil {
			o = *k.OriginPath
		}
		w.Keys = append(w.Keys, multisig.WalletKey{XPub: k.XPub, Fingerprint: k.Fingerprint, OriginPath: o,
			ChildPath: append([]uint32(nil), k.ChildPath...)})
	}
	ik := &multisig.InternalKey{}
	if x, ok := p.InternalKey["x_only"].(string); ok {
		ik.XOnly = bbHex(t, x)
	}
	if x, ok := p.InternalKey["xpub"].(string); ok {
		ik.XPub = x
		for _, s := range p.InternalKey["child_path"].([]any) {
			ik.ChildPath = append(ik.ChildPath, uint32(s.(float64)))
		}
	}
	w.InternalKey = ik
	return w
}

// trCopyWallet is a deep copy.
func trCopyWallet(w multisig.Wallet) multisig.Wallet {
	c := w
	c.Keys = nil
	for _, k := range w.Keys {
		k.ChildPath = append([]uint32(nil), k.ChildPath...)
		c.Keys = append(c.Keys, k)
	}
	if w.InternalKey != nil {
		ik := *w.InternalKey
		ik.ChildPath = append([]uint32(nil), ik.ChildPath...)
		ik.XOnly = append([]byte(nil), ik.XOnly...)
		c.InternalKey = &ik
	}
	return c
}

// ---------------------------------------------------------------- keys

// trSigner is golden signer i: seed SHA-256("koinvote-frontend-golden/v1/signer/"+i).
func trSigner(t testing.TB, i int) *hdkeychain.ExtendedKey {
	t.Helper()
	seed := sha256.Sum256([]byte("koinvote-frontend-golden/v1/signer/" + strconv.Itoa(i)))
	m, err := hdkeychain.NewMaster(seed[:], bbMain)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func trDerive(t testing.TB, k *hdkeychain.ExtendedKey, path ...uint32) *hdkeychain.ExtendedKey {
	t.Helper()
	for _, s := range path {
		var err error
		if k, err = k.Derive(s); err != nil {
			t.Fatal(err)
		}
	}
	return k
}

const trH = hdkeychain.HardenedKeyStart

// trAccount is signer i's private account key at m/48'/0'/0'/3'.
func trAccount(t testing.TB, i int) *hdkeychain.ExtendedKey {
	t.Helper()
	return trDerive(t, trSigner(t, i), trH+48, trH+0, trH+0, trH+3)
}

func trNeuter(t testing.TB, k *hdkeychain.ExtendedKey) *hdkeychain.ExtendedKey {
	t.Helper()
	p, err := k.Neuter()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// trXOnlyOf is the x-only key of an extended key.
func trXOnlyOf(t testing.TB, k *hdkeychain.ExtendedKey) []byte {
	t.Helper()
	pub, err := k.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	return schnorr.SerializePubKey(pub)
}

func trPrivOf(t testing.TB, k *hdkeychain.ExtendedKey) *btcec.PrivateKey {
	t.Helper()
	p, err := k.ECPrivKey()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func trKeyFromString(s string) (*hdkeychain.ExtendedKey, error) {
	return hdkeychain.NewKeyFromString(s)
}

// trReencode writes an extended key under other version bytes.
func trReencode(t testing.TB, key string, version []byte) string {
	t.Helper()
	k, err := hdkeychain.NewKeyFromString(key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := k.CloneWithVersion(version)
	if err != nil {
		t.Fatal(err)
	}
	return c.String()
}

var (
	trVersionZpub = []byte{0x02, 0xaa, 0x7e, 0xd3}
	trVersionTpub = []byte{0x04, 0x35, 0x87, 0xcf}
)

// trNoLiftX is the first x counting up from 1 for which lift_x fails.
func trNoLiftX(t testing.TB) []byte {
	t.Helper()
	for x := byte(1); ; x++ {
		c := make([]byte, 32)
		c[31] = x
		if _, err := schnorr.ParsePubKey(c); err != nil {
			return c
		}
	}
}

// ---------------------------------------------------------------- leaf and commitment

// trLeaf writes 20 <k0> ac 20 <k1> ba ... OP_m OP_NUMEQUAL.
func trLeaf(m int, keys [][]byte) []byte {
	var s []byte
	for i, k := range keys {
		s = append(s, 0x20)
		s = append(s, k...)
		if i == 0 {
			s = append(s, txscript.OP_CHECKSIG)
		} else {
			s = append(s, txscript.OP_CHECKSIGADD)
		}
	}
	return append(s, txscript.OP_1+byte(m-1), txscript.OP_NUMEQUAL)
}

// trParseLeaf is spec §2.2's parser written again here: (m, keys) or ok
// false.
func trParseLeaf(s []byte) (int, [][]byte, bool) {
	pos := 0
	var keys [][]byte
	for pos < len(s) && s[pos] == 0x20 {
		if pos+34 > len(s) {
			return 0, nil, false
		}
		want := byte(0xba)
		if len(keys) == 0 {
			want = 0xac
		}
		if s[pos+33] != want {
			return 0, nil, false
		}
		keys = append(keys, s[pos+1:pos+33])
		pos += 34
	}
	if len(s) != pos+2 || s[pos] < 0x51 || s[pos] > 0x60 || s[pos+1] != 0x9c {
		return 0, nil, false
	}
	m, n := int(s[pos]-0x50), len(keys)
	if n == 0 || n > 15 || m > n {
		return 0, nil, false
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[string(k)] {
			return 0, nil, false
		}
		seen[string(k)] = true
		if _, err := schnorr.ParsePubKey(k); err != nil {
			return 0, nil, false
		}
	}
	return m, keys, true
}

// trCommit is what btcd computes for an internal key and a single leaf.
type trCommit struct {
	leafHash     []byte
	outputKey    []byte
	controlBlock []byte
	address      string
	pkScript     []byte
}

func trBtcdCommit(t testing.TB, internalKey, leaf []byte, net *chaincfg.Params) trCommit {
	t.Helper()
	ik, err := schnorr.ParsePubKey(internalKey)
	if err != nil {
		t.Fatalf("internal key: %v", err)
	}
	lh := txscript.NewBaseTapLeaf(leaf).TapHash()
	q := txscript.ComputeTaprootOutputKey(ik, lh[:])
	cb := txscript.ControlBlock{InternalKey: ik, OutputKeyYIsOdd: q.SerializeCompressed()[0] == 0x03, LeafVersion: txscript.BaseLeafVersion}
	cbb, err := cb.ToBytes()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := btcutil.NewAddressTaproot(schnorr.SerializePubKey(q), net)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatal(err)
	}
	return trCommit{leafHash: lh[:], outputKey: schnorr.SerializePubKey(q), controlBlock: cbb, address: addr.EncodeAddress(), pkScript: pk}
}

// trFix is a bc1p multisig built here from raw keys: the black-box fixture.
type trFix struct {
	privs    []*btcec.PrivateKey // script order
	keys     [][]byte            // x-only, script order
	m        int
	leaf     []byte
	ik       []byte
	commit   trCommit
	msg      string
	version  int32
	net      *chaincfg.Params
	toSpendT *wire.MsgTx
}

// trNewFix makes an m-of-n wallet from fixed keys, written in script order
// as generated (multi_a), with internalKey (nil: H).
func trNewFix(t testing.TB, label string, m, n int, internalKey []byte, msg string, version int32) *trFix {
	t.Helper()
	f := &trFix{m: m, msg: msg, version: version, net: bbMain}
	for i := 0; i < n; i++ {
		p := bbPriv(fmt.Sprintf("taproot/%s/%d", label, i))
		f.privs = append(f.privs, p)
		f.keys = append(f.keys, schnorr.SerializePubKey(p.PubKey()))
	}
	f.leaf = trLeaf(m, f.keys)
	f.ik = internalKey
	if f.ik == nil {
		f.ik = bbHex(t, trNumsHex)
	}
	f.commit = trBtcdCommit(t, f.ik, f.leaf, f.net)
	f.toSpendT = bbToSpend(msg, f.commit.pkScript)
	return f
}

func (f *trFix) toSign() *wire.MsgTx {
	return bbToSign(f.toSpendT, f.version, []byte{txscript.OP_RETURN})
}

func (f *trFix) request(t testing.TB) *multisig.Request {
	t.Helper()
	r, err := multisig.NewRequest(f.params())
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return r
}

func (f *trFix) params() multisig.RequestParams {
	return multisig.RequestParams{Address: f.commit.address, ScriptType: multisig.P2TR, Script: f.leaf,
		ControlBlock: f.commit.controlBlock, Message: f.msg, TxVersion: f.version, Net: f.net}
}

// trDigest is the tapscript digest of input 0 of tx spending pkScript (value
// 0) through leaf, with btcd.
func trDigest(t testing.TB, tx *wire.MsgTx, pkScript, leaf []byte, ht txscript.SigHashType, opts ...txscript.TaprootSigHashOption) []byte {
	t.Helper()
	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, 0)
	d, err := txscript.CalcTapscriptSignaturehash(txscript.NewTxSigHashes(tx, fetcher), ht, tx, 0, fetcher,
		txscript.NewBaseTapLeaf(leaf), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// trSign is a BIP-340 signature over digest; hashType 0 gives 64 bytes,
// anything else 64 bytes followed by that byte.
func trSign(t testing.TB, priv *btcec.PrivateKey, digest []byte, hashType byte) []byte {
	t.Helper()
	sig, err := schnorr.Sign(priv, digest, schnorr.CustomNonce([32]byte{}))
	if err != nil {
		t.Fatal(err)
	}
	out := sig.Serialize()
	if hashType != 0 {
		out = append(out, hashType)
	}
	return out
}

// sigOver signs tx for the keys in idx with hash type ht, by script position.
func (f *trFix) sigOver(t testing.TB, tx *wire.MsgTx, ht txscript.SigHashType, idx ...int) map[int][]byte {
	t.Helper()
	d := trDigest(t, tx, f.commit.pkScript, f.leaf, ht)
	out := map[int][]byte{}
	for _, i := range idx {
		out[i] = trSign(t, f.privs[i], d, byte(ht))
	}
	return out
}

func (f *trFix) sigs(t testing.TB, idx ...int) map[int][]byte {
	t.Helper()
	return f.sigOver(t, f.toSign(), txscript.SigHashDefault, idx...)
}

// trSlots is the witness of spec §2.7: slot(n-1) ... slot(0), leaf, control
// block.
func trSlots(n int, sigs map[int][]byte, leaf, cb []byte) wire.TxWitness {
	var w wire.TxWitness
	for i := n - 1; i >= 0; i-- {
		w = append(w, append([]byte{}, sigs[i]...))
	}
	return append(w, append([]byte(nil), leaf...), append([]byte(nil), cb...))
}

// spend is tx with the witness of sigs.
func (f *trFix) spend(tx *wire.MsgTx, sigs map[int][]byte) *wire.MsgTx {
	tx.TxIn[0].Witness = trSlots(len(f.keys), sigs, f.leaf, f.commit.controlBlock)
	return tx
}

func (f *trFix) full(t testing.TB, idx ...int) string {
	t.Helper()
	return bbEncode(t, f.spend(f.toSign(), f.sigs(t, idx...)))
}

// trDecode reads a full signature back into a transaction (no checks).
func trDecode(t testing.TB, full string) *wire.MsgTx {
	t.Helper()
	if !strings.HasPrefix(full, "ful") {
		t.Fatalf("not a full signature")
	}
	raw, err := base64.StdEncoding.DecodeString(full[3:])
	if err != nil {
		t.Fatal(err)
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	return &tx
}

// trEngine runs btcd's script engine with the standard flags on input 0.
func trEngine(t testing.TB, tx *wire.MsgTx, pkScript []byte) error {
	t.Helper()
	return bbEngine(pkScript, tx)
}

// trFlip returns a copy of b with byte i xored with x.
func trFlip(b []byte, i int, x byte) []byte {
	c := append([]byte(nil), b...)
	c[i] ^= x
	return c
}

func trCat(parts ...[]byte) []byte { return bbCat(parts...) }

// trTaggedHash is BIP-340's tagged hash.
func trTaggedHash(tag string, msg ...[]byte) []byte {
	h := chainhash.TaggedHash([]byte(tag), msg...)
	return h[:]
}

// trCompactSize writes a Bitcoin CompactSize.
func trCompactSize(n int) []byte {
	switch {
	case n < 253:
		return []byte{byte(n)}
	case n <= 0xffff:
		b := []byte{0xfd, 0, 0}
		binary.LittleEndian.PutUint16(b[1:], uint16(n))
		return b
	}
	b := []byte{0xfe, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[1:], uint32(n))
	return b
}

// trBig32 is v as 32 big-endian bytes.
func trBig32(v *big.Int) []byte {
	b := make([]byte, 32)
	v.FillBytes(b)
	return b
}

// trSortedCopy sorts byte strings.
func trSortedCopy(keys [][]byte) [][]byte {
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = append([]byte(nil), k...)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

// trExpect is the status the API gives a partial signature (spec §3.6.4,
// API spec §3.6 order): length first, then CheckPartialSignature's answer.
func trExpect(sig []byte, err error) string {
	if len(sig) == 0 || len(sig) > 73 {
		return "malformed"
	}
	switch {
	case err == nil:
		return "ok"
	case bbErrIs(err, multisig.ErrKeyNotInScript):
		return "not_signer"
	case bbErrIs(err, multisig.ErrSignatureNotStrict):
		return "malformed"
	case bbErrIs(err, multisig.ErrTrezorVariant):
		return "trezor"
	case bbErrIs(err, multisig.ErrSignatureInvalid):
		return "wrong_message"
	}
	return "unexpected: " + err.Error()
}

func trHex(b []byte) string { return hex.EncodeToString(b) }
