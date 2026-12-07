package multisig

// The cross-language golden vectors for bc1p multisig: a single-leaf taproot
// script path whose leaf is a multi_a template (taproot multisig spec §3.10).
// This test writes testdata/frontend_golden_taproot_v1.json from the same
// public test seeds as frontend_golden_v1.json and checks every entry before
// it is written:
//
//   - against this package (DeriveWallet, BindWallet, TaprootCommit,
//     NewRequest, CheckPartialSignature, Assemble, VerifyFull);
//   - against a second computation that shares no code with it: keys derived
//     with hdkeychain, the leaf written byte by byte, the output key, address
//     and control block from btcd's txscript.ComputeTaprootOutputKey,
//     NewBaseTapLeaf and ControlBlock, the wallet hash preimage written out
//     here, every digest both from txscript.CalcTapscriptSignaturehash and
//     from the 212-byte BIP-341 message assembled here, every signature with
//     schnorr.Verify, and every full signature run through btcd's script
//     engine directly.
//
// The frontend copies the file unchanged and must reproduce each value byte
// for byte. frontend_golden_v1.json is not touched.
//
//   - go test ./internal/pkg/multisig -run TestFrontendGoldenTaproot
//     recomputes everything in memory and fails if the file differs.
//   - UPDATE_GOLDEN=1 go test ./internal/pkg/multisig -run TestFrontendGoldenTaproot
//     rewrites the file (only after every self-check passed).
//
// The PSBT and descriptor helpers of frontend_golden_test.go (fg...) are
// reused; everything new here starts with fgt.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

const (
	fgtPath      = "testdata/frontend_golden_taproot_v1.json"
	fgtSchema    = "koinvote/multisig-frontend-golden-taproot/v1"
	fgtGenerator = "internal/pkg/multisig/frontend_golden_taproot_test.go"

	// fgtAccount is the account path of every leaf key. A test convention
	// only: BIP-48 assigns no script type number to taproot.
	fgtAccount = "m/48'/0'/0'/3'"

	// fgtNumsChainCodeLabel: SHA-256 of it is the chain code of the NUMS
	// extended public key (depth 0, no parent, public key 02 || H).
	fgtNumsChainCodeLabel = "koinvote-frontend-golden/v1/nums-chaincode"

	fgtRegenerate = "UPDATE_GOLDEN=1 go test ./internal/pkg/multisig -run TestFrontendGoldenTaproot"
)

// fgtNumsHex is BIP-341's H, written out independently of NUMSKey.
const fgtNumsHex = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"

// ---------------------------------------------------------------- file shape

type fgtFile struct {
	Schema          string          `json:"schema"`
	Generator       string          `json:"generator"`
	Network         string          `json:"network"`
	Warning         string          `json:"warning"`
	NumsXOnlyHex    string          `json:"nums_x_only_hex"`
	NumsXPub        string          `json:"nums_xpub"`
	Signers         []fgSignerOut   `json:"signers"`
	Wallets         []fgtWalletOut  `json:"wallets"`
	Templates       []fgTemplateOut `json:"templates"`
	Requests        []fgtRequestOut `json:"requests"`
	SignatureChecks []fgSigCheckOut `json:"signature_checks"`
}

type fgtWalletOut struct {
	ID          string            `json:"id"`
	ScriptType  ScriptType        `json:"script_type"`
	Threshold   int               `json:"threshold"`
	Sorted      bool              `json:"sorted"`
	Keys        []fgtKeyOut       `json:"keys"`
	InternalKey fgtInternalKeyOut `json:"internal_key"`
	Texts       fgtTexts          `json:"texts"`
	Addresses   []fgtAddressOut   `json:"addresses"`
}

// fgtInternalKeyOut is the wallet's internal key as the frontend's
// TaprootInternalKey holds it: {kind: "xonly", x_only} or {kind: "xpub",
// key}. The NUMS extended key has signer "nums" and no origin.
type fgtInternalKeyOut struct {
	Kind  string     `json:"kind"`
	XOnly string     `json:"x_only,omitempty"`
	Key   *fgtKeyOut `json:"key,omitempty"`
}

// fgtKeyOut is fgKeyOut without the SLIP-132 spelling: no SLIP-132 version
// exists for taproot multisig.
type fgtKeyOut struct {
	Signer      string   `json:"signer"`
	AccountPath string   `json:"account_path"`
	Fingerprint string   `json:"fingerprint"`
	HasOrigin   bool     `json:"has_origin"`
	OriginPath  string   `json:"origin_path"`
	XPub        string   `json:"xpub"`
	Prefix      []uint32 `json:"prefix"`
	Chains      []uint32 `json:"chains"`
}

type fgtTexts struct {
	DescriptorMultipath   string `json:"descriptor_multipath"`
	DescriptorMultipathH  string `json:"descriptor_multipath_h"`
	DescriptorReceive     string `json:"descriptor_receive"`
	DescriptorChange      string `json:"descriptor_change"`
	DescriptorDoubleStar  string `json:"descriptor_double_star"`
	DescriptorNoChecksum  string `json:"descriptor_no_checksum"`
	DescriptorBadChecksum string `json:"descriptor_bad_checksum"`
	DescriptorPretty      string `json:"descriptor_pretty"`
	DescriptorXOnlyUpper  string `json:"descriptor_xonly_upper,omitempty"`
	BSMS                  string `json:"bsms,omitempty"`
	BSMSBadAddress        string `json:"bsms_bad_address,omitempty"`
}

type fgtAddressOut struct {
	Chain                       uint32         `json:"chain"`
	Index                       uint32         `json:"index"`
	Address                     string         `json:"address"`
	ScriptHex                   string         `json:"script_hex"`
	ScriptPubKeyHex             string         `json:"script_pubkey_hex"`
	InternalKeyHex              string         `json:"internal_key_hex"`
	LeafHashHex                 string         `json:"leaf_hash_hex"`
	OutputKeyHex                string         `json:"output_key_hex"`
	ControlBlockHex             string         `json:"control_block_hex"`
	Keys                        []fgDerivedOut `json:"keys"`
	Payload                     fgtPayload     `json:"payload"`
	WalletHashHex               string         `json:"wallet_hash_hex"`
	InternalKeyKnownUnspendable bool           `json:"internal_key_known_unspendable"`
}

// fgtPayload is the wallet object of POST /multisig-replies/requests for a
// p2tr wallet: keys in script order, and internal_key with exactly
// {xpub, child_path} or {x_only}.
type fgtPayload struct {
	ScriptType  ScriptType     `json:"script_type"`
	Threshold   int            `json:"threshold"`
	Sorted      bool           `json:"sorted"`
	Keys        []fgPayloadKey `json:"keys"`
	InternalKey fgtPayloadIK   `json:"internal_key"`
}

type fgtPayloadIK struct {
	XPub      string   `json:"xpub,omitempty"`
	ChildPath []uint32 `json:"child_path,omitempty"`
	XOnly     string   `json:"x_only,omitempty"`
}

type fgtRequestOut struct {
	ID                      string        `json:"id"`
	Wallet                  string        `json:"wallet"`
	Chain                   uint32        `json:"chain"`
	Index                   uint32        `json:"index"`
	Address                 string        `json:"address"`
	ScriptType              ScriptType    `json:"script_type"`
	ScriptHex               string        `json:"script_hex"`
	ScriptPubKeyHex         string        `json:"script_pubkey_hex"`
	InternalKeyHex          string        `json:"internal_key_hex"`
	LeafHashHex             string        `json:"leaf_hash_hex"`
	OutputKeyHex            string        `json:"output_key_hex"`
	ControlBlockHex         string        `json:"control_block_hex"`
	Signers                 []fgReqSigner `json:"signers"`
	Kind                    string        `json:"kind"`
	Answer                  string        `json:"answer"`
	AnswerHash              string        `json:"answer_hash"`
	Plaintext               string        `json:"plaintext"`
	TxVersion               int32         `json:"tx_version"`
	MessageHashHex          string        `json:"message_hash_hex"`
	ToSpendHex              string        `json:"to_spend_hex"`
	ToSpendTxid             string        `json:"to_spend_txid"`
	ToSignHex               string        `json:"to_sign_hex"`
	ToSignTxid              string        `json:"to_sign_txid"`
	SighashDefaultHex       string        `json:"sighash_default_hex"`
	SighashAllHex           string        `json:"sighash_all_hex"`
	SighashTrezorDefaultHex string        `json:"sighash_trezor_default_hex"`
	SighashTrezorAllHex     string        `json:"sighash_trezor_all_hex"`
	PartialSigsDefault      []fgSigOut    `json:"partial_sigs_default"`
	PartialSigsAll          []fgSigOut    `json:"partial_sigs_all"`
	TrezorSig               fgSigOut      `json:"trezor_sig"`
	PSBTs                   []fgPSBTOut   `json:"psbts"`
	Full                    string        `json:"full"`
	FullAll                 string        `json:"full_all"`
}

// ---------------------------------------------------------------- wallets

// fgtIKDef says what a wallet's internal key is.
type fgtIKDef struct {
	kind   string // "xonly-nums", "nums-xpub", "signer"
	signer int    // for "signer": whose key, at fgtAccount with origin
}

type fgtWalletDef struct {
	id        string
	m         int
	sorted    bool
	signers   []int
	prefix    []uint32 // leaf keys only
	ik        fgtIKDef
	addresses [][2]uint32
	bsms      bool
}

var fgtAllAddresses = [][2]uint32{{0, 0}, {0, 1}, {0, 5}, {1, 0}, {1, 3}}

func fgtWalletDefs() []fgtWalletDef {
	all15 := make([]int, 15)
	for i := range all15 {
		all15[i] = i
	}
	nums := fgtIKDef{kind: "xonly-nums"}
	numsXPub := fgtIKDef{kind: "nums-xpub"}
	return []fgtWalletDef{
		{id: "w-tr-2of3-nums", m: 2, sorted: true, signers: []int{0, 1, 2}, ik: nums, addresses: fgtAllAddresses, bsms: true},
		{id: "w-tr-2of3-numsxpub", m: 2, sorted: true, signers: []int{0, 1, 2}, ik: numsXPub, addresses: fgtAllAddresses},
		{id: "w-tr-2of3-real", m: 2, sorted: true, signers: []int{0, 1, 2}, ik: fgtIKDef{kind: "signer", signer: 3}, addresses: fgtAllAddresses},
		{id: "w-tr-3of5-multi", m: 3, sorted: false, signers: []int{3, 4, 5, 6, 7}, ik: nums, addresses: fgtAllAddresses},
		{id: "w-tr-15of15", m: 15, sorted: true, signers: all15, ik: nums, addresses: [][2]uint32{{0, 0}, {1, 0}}},
		{id: "w-tr-1of1", m: 1, sorted: false, signers: []int{8}, ik: nums, addresses: fgtAllAddresses},
		{id: "w-tr-2of2-ikleaf", m: 2, sorted: true, signers: []int{9, 10}, ik: fgtIKDef{kind: "signer", signer: 9}, addresses: fgtAllAddresses},
		{id: "w-tr-2of2-prefix", m: 2, sorted: true, signers: []int{10, 11}, prefix: []uint32{7}, ik: numsXPub, addresses: fgtAllAddresses},
	}
}

// fgtNumsXPub is the NUMS extended public key: version xpub, depth 0, parent
// fingerprint 0, child number 0, chain code SHA-256(fgtNumsChainCodeLabel),
// public key 02 || H.
func fgtNumsXPub(t *testing.T) *hdkeychain.ExtendedKey {
	t.Helper()
	h, err := hex.DecodeString(fgtNumsHex)
	if err != nil {
		t.Fatal(err)
	}
	cc := sha256.Sum256([]byte(fgtNumsChainCodeLabel))
	k := hdkeychain.NewExtendedKey(fgNet.HDPublicKeyID[:], append([]byte{0x02}, h...), cc[:], []byte{0, 0, 0, 0}, 0, 0, false)
	if _, err := k.ECPubKey(); err != nil {
		t.Fatalf("02 || H is not a point: %v", err)
	}
	return k
}

// fgtIK is a wallet's internal key: x-only, or an extended key with chains
// (and the private account key when a signer holds it).
type fgtIK struct {
	xonly []byte // set for the x-only form
	key   *fgKey // set for the extended-key form (prefix empty, chains 0/1)
	pub   *hdkeychain.ExtendedKey
}

type fgtWallet struct {
	def  fgtWalletDef
	keys []fgKey // leaf keys, source order
	ik   fgtIK
}

func fgtXOnly(pub *btcec.PublicKey) []byte { return schnorr.SerializePubKey(pub) }

func fgtBuildWallet(t *testing.T, signers []*fgSigner, nums *hdkeychain.ExtendedKey, def fgtWalletDef) *fgtWallet {
	t.Helper()
	w := &fgtWallet{def: def}
	account := func(s *fgSigner, prefix []uint32) fgKey {
		steps := fgParsePath(t, fgtAccount)
		priv := fgDerivePriv(t, s.master, steps)
		pub, err := priv.Neuter()
		if err != nil {
			t.Fatal(err)
		}
		return fgKey{signer: s, accountPath: fgtAccount, account: priv, xpub: pub.String(),
			fingerprint: hex.EncodeToString(s.fp[:]), hasOrigin: true, originSteps: steps,
			prefix: append([]uint32{}, prefix...)}
	}
	for _, si := range def.signers {
		w.keys = append(w.keys, account(signers[si], def.prefix))
	}
	switch def.ik.kind {
	case "xonly-nums":
		w.ik.xonly, _ = hex.DecodeString(fgtNumsHex)
	case "nums-xpub":
		ec, err := nums.ECPubKey()
		if err != nil {
			t.Fatal(err)
		}
		k := fgKey{xpub: nums.String(), fingerprint: hex.EncodeToString(btcutil.Hash160(ec.SerializeCompressed())[:4]),
			prefix: []uint32{}}
		w.ik.key, w.ik.pub = &k, nums
	case "signer":
		k := account(signers[def.ik.signer], nil)
		pub, err := hdkeychain.NewKeyFromString(k.xpub)
		if err != nil {
			t.Fatal(err)
		}
		w.ik.key, w.ik.pub = &k, pub
	default:
		t.Fatalf("unknown internal key kind %q", def.ik.kind)
	}
	return w
}

func (w *fgtWallet) childPath(k fgKey, chain, index uint32) []uint32 {
	p := append([]uint32(nil), k.prefix...)
	return append(p, chain, index)
}

func (w *fgtWallet) ikChildPath(chain, index uint32) []uint32 {
	return w.childPath(*w.ik.key, chain, index)
}

// sourceWallet is the wallet in descriptor order, as multisig.Wallet.
func (w *fgtWallet) sourceWallet(chain, index uint32) Wallet {
	out := Wallet{ScriptType: P2TR, M: w.def.m, Sorted: w.def.sorted}
	for _, k := range w.keys {
		out.Keys = append(out.Keys, WalletKey{XPub: k.xpub, Fingerprint: k.fingerprint, OriginPath: k.accountPath,
			ChildPath: w.childPath(k, chain, index)})
	}
	out.InternalKey = w.internalKey(chain, index)
	return out
}

func (w *fgtWallet) internalKey(chain, index uint32) *InternalKey {
	if w.ik.xonly != nil {
		return &InternalKey{XOnly: append([]byte(nil), w.ik.xonly...)}
	}
	return &InternalKey{XPub: w.ik.key.xpub, ChildPath: w.ikChildPath(chain, index)}
}

func (w *fgtWallet) keyOut(k fgKey, signer string) fgtKeyOut {
	origin, acct := "", ""
	if k.hasOrigin {
		origin, acct = k.accountPath, k.accountPath
	}
	return fgtKeyOut{Signer: signer, AccountPath: acct, Fingerprint: k.fingerprint, HasOrigin: k.hasOrigin,
		OriginPath: origin, XPub: k.xpub, Prefix: append([]uint32{}, k.prefix...), Chains: []uint32{0, 1}}
}

func (w *fgtWallet) internalKeyOut() fgtInternalKeyOut {
	if w.ik.xonly != nil {
		return fgtInternalKeyOut{Kind: "xonly", XOnly: hex.EncodeToString(w.ik.xonly)}
	}
	signer := "nums"
	if w.ik.key.signer != nil {
		signer = w.ik.key.signer.id
	}
	k := w.keyOut(*w.ik.key, signer)
	return fgtInternalKeyOut{Kind: "xpub", Key: &k}
}

// knownUnspendable: the internal key is H itself, or an extended key whose
// public key is 02 || H.
func (w *fgtWallet) knownUnspendable(t *testing.T) bool {
	t.Helper()
	h, _ := hex.DecodeString(fgtNumsHex)
	if w.ik.xonly != nil {
		return bytes.Equal(w.ik.xonly, h)
	}
	ec, err := w.ik.pub.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(ec.SerializeCompressed(), append([]byte{0x02}, h...))
}

// ---------------------------------------------------------------- texts

func fgtKeyExpr(k fgKey, tail, mark string) string {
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
	}
	return b.String()
}

// descriptor writes tr(IKEY,[sorted]multi_a(m,K...)) as the frontend's
// formatDescriptor does: keys in source order, the x-only internal key in
// lowercase (upper when asked), the checksum appended when withChecksum.
func (w *fgtWallet) descriptor(t *testing.T, tail, mark string, withChecksum, upperXOnly bool) string {
	t.Helper()
	var keys []string
	for _, k := range w.keys {
		keys = append(keys, fgtKeyExpr(k, tail, mark))
	}
	fn := "multi_a"
	if w.def.sorted {
		fn = "sortedmulti_a"
	}
	var ik string
	if w.ik.xonly != nil {
		ik = hex.EncodeToString(w.ik.xonly)
		if upperXOnly {
			ik = strings.ToUpper(ik)
		}
	} else {
		ik = fgtKeyExpr(*w.ik.key, tail, mark)
	}
	body := fmt.Sprintf("tr(%s,%s(%d,%s))", ik, fn, w.def.m, strings.Join(keys, ","))
	if !withChecksum {
		return body
	}
	sum, ok := fgDescChecksum(body)
	if !ok {
		t.Fatalf("descriptor has a character outside the checksum charset")
	}
	return body + "#" + sum
}

func (w *fgtWallet) texts(t *testing.T, addr00, addr01 string) fgtTexts {
	t.Helper()
	multipath := w.descriptor(t, "multipath", "'", true, false)
	tx := fgtTexts{
		DescriptorMultipath:  multipath,
		DescriptorMultipathH: w.descriptor(t, "multipath", "h", true, false),
		DescriptorReceive:    w.descriptor(t, "receive", "'", true, false),
		DescriptorChange:     w.descriptor(t, "change", "'", true, false),
		DescriptorDoubleStar: w.descriptor(t, "doubleStar", "'", true, false),
		DescriptorNoChecksum: w.descriptor(t, "multipath", "'", false, false),
		DescriptorPretty:     strings.ReplaceAll(multipath, ",", ",\n  "),
	}
	last := multipath[len(multipath)-1]
	repl := byte('q')
	if last == 'q' {
		repl = 'p'
	}
	tx.DescriptorBadChecksum = multipath[:len(multipath)-1] + string(repl)
	if w.ik.xonly != nil {
		tx.DescriptorXOnlyUpper = w.descriptor(t, "multipath", "'", true, true)
	}
	if w.def.bsms {
		tx.BSMS = fgBSMS(tx.DescriptorDoubleStar, "/0/*,/1/*", addr00)
		tx.BSMSBadAddress = fgBSMS(tx.DescriptorDoubleStar, "/0/*,/1/*", addr01)
	}
	return tx
}

// ---------------------------------------------------------------- independent taproot pieces

// fgtLeaf writes the multi_a leaf byte by byte (spec §2.2), for keys already
// in script order.
func fgtLeaf(m int, keys [][]byte) []byte {
	var s []byte
	for i, k := range keys {
		s = append(s, 0x20)
		s = append(s, k...)
		if i == 0 {
			s = append(s, 0xac)
		} else {
			s = append(s, 0xba)
		}
	}
	return append(s, byte(0x50+m), 0x9c)
}

// fgtBtcdCommit is the output key, its parity, the leaf hash and the control
// block as btcd computes them.
type fgtCommit struct {
	leafHash     [32]byte
	outputKey    []byte
	controlBlock []byte
	address      string
	pkScript     []byte
}

func fgtBtcdCommit(t *testing.T, internalKey, leaf []byte) fgtCommit {
	t.Helper()
	ik, err := schnorr.ParsePubKey(internalKey)
	if err != nil {
		t.Fatalf("internal key: %v", err)
	}
	lh := txscript.NewBaseTapLeaf(leaf).TapHash()
	q := txscript.ComputeTaprootOutputKey(ik, lh[:])
	cb := txscript.ControlBlock{InternalKey: ik, OutputKeyYIsOdd: q.SerializeCompressed()[0] == 0x03,
		LeafVersion: txscript.BaseLeafVersion}
	cbBytes, err := cb.ToBytes()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := btcutil.NewAddressTaproot(fgtXOnly(q), fgNet)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatal(err)
	}
	var out fgtCommit
	copy(out.leafHash[:], lh[:])
	out.outputKey, out.controlBlock, out.address, out.pkScript = fgtXOnly(q), cbBytes, addr.EncodeAddress(), pk
	return out
}

// fgtWalletHash writes the wallet hash preimage of spec §2.8 from nodes
// derived with hdkeychain.
func fgtWalletHash(m int, parents []*hdkeychain.ExtendedKey, ikParent *hdkeychain.ExtendedKey, ikXOnly []byte) ([32]byte, error) {
	var pre bytes.Buffer
	pre.WriteString("koinvote/multisig-lookup/v1")
	pre.WriteByte(0x00)
	pre.WriteString("tr")
	pre.Write([]byte{0x00, byte(m), 0x00})
	for _, p := range parents {
		ec, err := p.ECPubKey()
		if err != nil {
			return [32]byte{}, err
		}
		pre.Write(p.ChainCode())
		pre.Write(ec.SerializeCompressed())
	}
	pre.WriteByte(0x00)
	if ikParent != nil {
		ec, err := ikParent.ECPubKey()
		if err != nil {
			return [32]byte{}, err
		}
		pre.WriteByte(0x01)
		pre.Write(ikParent.ChainCode())
		pre.Write(ec.SerializeCompressed())
	} else {
		pre.WriteByte(0x02)
		pre.Write(ikXOnly)
	}
	return sha256.Sum256(pre.Bytes()), nil
}

func fgtDerivePub(t *testing.T, k *hdkeychain.ExtendedKey, path []uint32) *hdkeychain.ExtendedKey {
	t.Helper()
	for _, s := range path {
		var err error
		if k, err = k.Derive(s); err != nil {
			t.Fatalf("derive: %v", err)
		}
	}
	return k
}

// ---------------------------------------------------------------- derivation

type fgtDerived struct {
	chain, index uint32
	dw           *DerivedWallet
	commit       fgtCommit
	privs        []*btcec.PrivateKey // script order
	payload      fgtPayload
	unspendable  bool
}

func (w *fgtWallet) derive(t *testing.T, chain, index uint32) *fgtDerived {
	t.Helper()
	id := fmt.Sprintf("%s (%d,%d)", w.def.id, chain, index)
	src := w.sourceWallet(chain, index)
	dw, err := DeriveWallet(src, fgNet)
	if err != nil {
		t.Fatalf("%s: DeriveWallet: %v", id, err)
	}
	d := &fgtDerived{chain: chain, index: index, dw: dw, unspendable: w.knownUnspendable(t)}

	// Leaf keys: hdkeychain from the private account keys, x-only.
	type xk struct {
		x      []byte
		input  int
		priv   *btcec.PrivateKey
		parent *hdkeychain.ExtendedKey
	}
	var xs []xk
	for i, k := range w.keys {
		path := w.childPath(k, chain, index)
		priv, err := fgDerivePriv(t, k.account, path).ECPrivKey()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := hdkeychain.NewKeyFromString(k.xpub)
		if err != nil {
			t.Fatal(err)
		}
		xs = append(xs, xk{x: fgtXOnly(priv.PubKey()), input: i, priv: priv, parent: fgtDerivePub(t, pub, path[:len(path)-1])})
	}
	if w.def.sorted {
		sort.SliceStable(xs, func(a, b int) bool { return bytes.Compare(xs[a].x, xs[b].x) < 0 })
	}
	if len(dw.Keys) != len(xs) {
		t.Fatalf("%s: %d keys derived, want %d", id, len(dw.Keys), len(xs))
	}
	var scriptKeys [][]byte
	var parents []*hdkeychain.ExtendedKey
	for pos, x := range xs {
		dk := dw.Keys[pos]
		k := w.keys[x.input]
		if !bytes.Equal(dk.PubKey, x.x) || dk.InputIndex != x.input || dk.Fingerprint != k.fingerprint {
			t.Fatalf("%s: script key %d differs from the hdkeychain derivation", id, pos)
		}
		scriptKeys = append(scriptKeys, x.x)
		parents = append(parents, x.parent)
		d.privs = append(d.privs, x.priv)
	}

	// Internal key: the x-only key, or the extended key derived along its
	// chains with hdkeychain.
	var ikX []byte
	var ikParent *hdkeychain.ExtendedKey
	if w.ik.xonly != nil {
		ikX = w.ik.xonly
	} else {
		path := w.ikChildPath(chain, index)
		ikParent = fgtDerivePub(t, w.ik.pub, path[:len(path)-1])
		ec, err := fgtDerivePub(t, ikParent, path[len(path)-1:]).ECPubKey()
		if err != nil {
			t.Fatal(err)
		}
		ikX = fgtXOnly(ec)
	}
	if !bytes.Equal(dw.InternalKey, ikX) {
		t.Fatalf("%s: internal key differs from the hdkeychain derivation", id)
	}

	// Leaf, commitment and address: written here and computed by btcd.
	leaf := fgtLeaf(w.def.m, scriptKeys)
	if !bytes.Equal(dw.Script, leaf) {
		t.Fatalf("%s: the leaf differs from the one written byte by byte", id)
	}
	d.commit = fgtBtcdCommit(t, ikX, leaf)
	if dw.Address != d.commit.address || !bytes.Equal(dw.ControlBlock, d.commit.controlBlock) {
		t.Fatalf("%s: address or control block differs from btcd's", id)
	}
	c, err := TaprootCommit(ikX, leaf)
	if err != nil {
		t.Fatalf("%s: TaprootCommit: %v", id, err)
	}
	if !bytes.Equal(c.InternalKey, ikX) || c.LeafHash != d.commit.leafHash || !bytes.Equal(c.OutputKey, d.commit.outputKey) ||
		!bytes.Equal(c.ControlBlock, d.commit.controlBlock) {
		t.Fatalf("%s: TaprootCommit differs from btcd's", id)
	}
	if _, err := BindTaprootAddress(dw.Address, leaf, dw.ControlBlock, fgNet); err != nil {
		t.Fatalf("%s: BindTaprootAddress: %v", id, err)
	}

	// Wallet hash: the preimage written here.
	want, err := fgtWalletHash(w.def.m, parents, ikParent, ikX)
	if err != nil {
		t.Fatal(err)
	}
	if dw.WalletHash != want {
		t.Fatalf("%s: wallet hash differs from the preimage written out", id)
	}

	// Payload: keys in script order; BindWallet must agree.
	d.payload = fgtPayload{ScriptType: P2TR, Threshold: w.def.m, Sorted: w.def.sorted}
	bound := Wallet{ScriptType: P2TR, M: w.def.m, Sorted: w.def.sorted, InternalKey: w.internalKey(chain, index)}
	for _, dk := range dw.Keys {
		k := w.keys[dk.InputIndex]
		o := k.accountPath
		pk := fgPayloadKey{XPub: k.xpub, Fingerprint: k.fingerprint, OriginPath: &o, ChildPath: w.childPath(k, chain, index)}
		d.payload.Keys = append(d.payload.Keys, pk)
		bound.Keys = append(bound.Keys, WalletKey{XPub: pk.XPub, Fingerprint: pk.Fingerprint, OriginPath: o, ChildPath: pk.ChildPath})
	}
	if w.ik.xonly != nil {
		d.payload.InternalKey = fgtPayloadIK{XOnly: hex.EncodeToString(w.ik.xonly)}
	} else {
		d.payload.InternalKey = fgtPayloadIK{XPub: w.ik.key.xpub, ChildPath: w.ikChildPath(chain, index)}
	}
	bw, err := BindWallet(bound, dw.Address, fgNet)
	if err != nil {
		t.Fatalf("%s: BindWallet(payload): %v", id, err)
	}
	if !bytes.Equal(bw.Script, dw.Script) || bw.Address != dw.Address || bw.WalletHash != dw.WalletHash ||
		!bytes.Equal(bw.InternalKey, dw.InternalKey) || !bytes.Equal(bw.ControlBlock, dw.ControlBlock) || len(bw.Keys) != len(dw.Keys) {
		t.Fatalf("%s: the payload binds to another wallet", id)
	}
	for i := range bw.Keys {
		if !bytes.Equal(bw.Keys[i].PubKey, dw.Keys[i].PubKey) || bw.Keys[i].FullPath != dw.Keys[i].FullPath ||
			bw.Keys[i].Fingerprint != dw.Keys[i].Fingerprint {
			t.Fatalf("%s: payload key %d differs", id, i)
		}
	}
	return d
}

func (d *fgtDerived) out() fgtAddressOut {
	o := fgtAddressOut{
		Chain: d.chain, Index: d.index, Address: d.dw.Address,
		ScriptHex: hex.EncodeToString(d.dw.Script), ScriptPubKeyHex: hex.EncodeToString(d.commit.pkScript),
		InternalKeyHex: hex.EncodeToString(d.dw.InternalKey), LeafHashHex: hex.EncodeToString(d.commit.leafHash[:]),
		OutputKeyHex: hex.EncodeToString(d.commit.outputKey), ControlBlockHex: hex.EncodeToString(d.dw.ControlBlock),
		Payload: d.payload, WalletHashHex: hex.EncodeToString(d.dw.WalletHash[:]), InternalKeyKnownUnspendable: d.unspendable,
	}
	for _, k := range d.dw.Keys {
		o.Keys = append(o.Keys, fgDerivedOut{PubKey: hex.EncodeToString(k.PubKey), Fingerprint: k.Fingerprint,
			Path: k.FullPath, InputIndex: k.InputIndex})
	}
	return o
}

// ---------------------------------------------------------------- templates

func fgtTemplates(t *testing.T, signers []*fgSigner) []fgTemplateOut {
	t.Helper()
	key := func(i int) []byte {
		pub, err := signers[i].master.ECPubKey()
		if err != nil {
			t.Fatal(err)
		}
		return fgtXOnly(pub)
	}
	var keysN [][]byte
	for i := 0; i < 15; i++ {
		keysN = append(keysN, key(i))
	}
	cat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	// body writes the key part of a leaf: 20 <key> ac, then 20 <key> ba.
	body := func(keys ...[]byte) []byte {
		var b []byte
		for i, k := range keys {
			b = append(b, 0x20)
			b = append(b, k...)
			if i == 0 {
				b = append(b, 0xac)
			} else {
				b = append(b, 0xba)
			}
		}
		return b
	}
	tail := func(m int) []byte { return []byte{byte(0x50 + m), 0x9c} }
	k0, k1, k2 := key(0), key(1), key(2)

	// The first x counting up from 1 with no point on the curve.
	var noLift []byte
	for x := byte(1); ; x++ {
		cand := make([]byte, 32)
		cand[31] = x
		if _, err := schnorr.ParsePubKey(cand); err != nil {
			noLift = cand
			break
		}
	}
	allFF := bytes.Repeat([]byte{0xff}, 32)
	extra, err := fgDerivePriv(t, signers[0].master, []uint32{hdkeychain.HardenedKeyStart}).ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	sixteen := append(append([][]byte{}, keysN...), fgtXOnly(extra))
	ec0, err := signers[0].master.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}

	ok2of3 := cat(body(k0, k1, k2), tail(2))
	cases := []struct {
		id     string
		script []byte
	}{
		{"ok-1of1", cat(body(k0), tail(1))},
		{"ok-2of3", ok2of3},
		{"ok-15of15", cat(body(keysN...), tail(15))},
		{"empty", nil},
		{"no-keys", []byte{0x51, 0x9c}},
		{"first-key-checksigadd", cat([]byte{0x20}, k0, []byte{0xba}, []byte{0x20}, k1, []byte{0xba}, tail(2))},
		{"second-key-checksig", cat([]byte{0x20}, k0, []byte{0xac}, []byte{0x20}, k1, []byte{0xac}, tail(2))},
		{"second-key-checksigverify", cat([]byte{0x20}, k0, []byte{0xac}, []byte{0x20}, k1, []byte{0xad}, tail(2))},
		{"numequalverify", cat(body(k0, k1, k2), []byte{0x52, 0x9d})},
		{"trailing-byte", cat(ok2of3, []byte{0x00})},
		{"no-numequal", cat(body(k0, k1, k2), []byte{0x52})},
		{"threshold-op0", cat(body(k0, k1, k2), []byte{0x00, 0x9c})},
		{"threshold-1negate", cat(body(k0, k1, k2), []byte{0x4f, 0x9c})},
		{"threshold-pushed", cat(body(k0, k1, k2), []byte{0x01, 0x02, 0x9c})},
		{"op16-with-15-keys", cat(body(keysN...), tail(16))},
		{"m-greater-than-n", cat(body(k0, k1), tail(3))},
		{"sixteen-keys", cat(body(sixteen...), tail(1))},
		{"duplicate-key", cat(body(k0, k0), tail(2))},
		{"x-all-ff", cat(body(allFF), tail(1))},
		{"x-not-on-curve", cat(body(noLift), tail(1))},
		{"compressed-33", cat([]byte{0x21}, ec0.SerializeCompressed(), []byte{0xac}, tail(1))},
		{"pushdata1-key", cat([]byte{0x4c, 0x20}, k0, []byte{0xac}, tail(1))},
		{"checkmultisig-template", cat([]byte{0x51, 0x21}, ec0.SerializeCompressed(), []byte{0x51, 0xae})},
		{"truncated-last-key", cat([]byte{0x20}, k0, []byte{0xac}, []byte{0x20}, k1[:31])},
		{"op-success-80", cat([]byte{0x20}, k0, []byte{0xac}, []byte{0x50}, []byte{0x20}, k1, []byte{0xba}, tail(2))},
		{"op-success-bb", cat([]byte{0x20}, k0, []byte{0xac}, []byte{0xbb}, []byte{0x20}, k1, []byte{0xba}, tail(2))},
	}
	wantOK := map[string]bool{"ok-1of1": true, "ok-2of3": true, "ok-15of15": true}
	var out []fgTemplateOut
	for _, c := range cases {
		o := fgTemplateOut{ID: c.id, ScriptHex: hex.EncodeToString(c.script)}
		tmpl, err := ParseMultiATemplate(c.script)
		switch {
		case err == nil:
			o.OK, o.M, o.N = true, tmpl.M, tmpl.N()
		case errors.Is(err, ErrTooManyKeys):
			if !errors.Is(err, ErrTemplateInvalid) {
				t.Fatalf("template %s: ErrTooManyKeys without ErrTemplateInvalid", c.id)
			}
			o.GoError = "ErrTooManyKeys"
		case errors.Is(err, ErrTemplateInvalid):
			o.GoError = "ErrTemplateInvalid"
		default:
			t.Fatalf("template %s: unexpected error class: %v", c.id, err)
		}
		if o.OK != wantOK[c.id] {
			t.Fatalf("template %s: ParseMultiATemplate ok=%v, the case expects %v", c.id, o.OK, wantOK[c.id])
		}
		if (c.id == "sixteen-keys") != (o.GoError == "ErrTooManyKeys") {
			t.Fatalf("template %s: error %q", c.id, o.GoError)
		}
		if o.OK {
			again, err := BuildMultiAScript(tmpl.M, tmpl.Keys)
			if err != nil || !bytes.Equal(again, c.script) {
				t.Fatalf("template %s: BuildMultiAScript does not give it back", c.id)
			}
		}
		out = append(out, o)
	}
	return out
}

// ---------------------------------------------------------------- digests, written out

// fgtSigMsg is the BIP-341/342 message of spec §2.5 for this to_sign,
// assembled byte by byte: one input, one output, no ANYONECANPAY, no annex,
// tapscript, key_version 0, no OP_CODESEPARATOR.
func fgtSigMsg(tx *wire.MsgTx, pkScript []byte, leafHash [32]byte, hashType byte) []byte {
	sum := func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	var m bytes.Buffer
	m.WriteByte(0x00)
	m.WriteByte(hashType)
	var u4 [4]byte
	binary.LittleEndian.PutUint32(u4[:], uint32(tx.Version))
	m.Write(u4[:])
	binary.LittleEndian.PutUint32(u4[:], tx.LockTime)
	m.Write(u4[:])
	op := tx.TxIn[0].PreviousOutPoint
	prev := append(append([]byte(nil), op.Hash[:]...), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(prev[32:], op.Index)
	m.Write(sum(prev))
	m.Write(sum(make([]byte, 8)))
	m.Write(sum(append([]byte{byte(len(pkScript))}, pkScript...)))
	binary.LittleEndian.PutUint32(u4[:], tx.TxIn[0].Sequence)
	m.Write(sum(u4[:]))
	var outs bytes.Buffer
	for _, o := range tx.TxOut {
		var v [8]byte
		binary.LittleEndian.PutUint64(v[:], uint64(o.Value))
		outs.Write(v[:])
		outs.WriteByte(byte(len(o.PkScript)))
		outs.Write(o.PkScript)
	}
	m.Write(sum(outs.Bytes()))
	m.WriteByte(0x02)
	m.Write([]byte{0, 0, 0, 0})
	m.Write(leafHash[:])
	m.WriteByte(0x00)
	m.Write([]byte{0xff, 0xff, 0xff, 0xff})
	return m.Bytes()
}

func fgtTaggedHash(tag string, msg []byte) []byte {
	th := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(th[:])
	h.Write(th[:])
	h.Write(msg)
	return h.Sum(nil)
}

// fgtDigest is the digest key signs for tx, computed twice: by btcd and from
// the message written out; the two must agree.
func fgtDigest(t *testing.T, tx *wire.MsgTx, pkScript, leaf []byte, hashType txscript.SigHashType) []byte {
	t.Helper()
	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, 0)
	d, err := txscript.CalcTapscriptSignaturehash(txscript.NewTxSigHashes(tx, fetcher), hashType, tx, 0, fetcher, txscript.NewBaseTapLeaf(leaf))
	if err != nil {
		t.Fatal(err)
	}
	lh := txscript.NewBaseTapLeaf(leaf).TapHash()
	msg := fgtSigMsg(tx, pkScript, lh, byte(hashType))
	if len(msg) != 212 {
		t.Fatalf("signature message is %d bytes, want 212", len(msg))
	}
	if !bytes.Equal(d, fgtTaggedHash("TapSighash", msg)) {
		t.Fatalf("btcd's tapscript digest differs from the message written out (hash type %#x)", byte(hashType))
	}
	return d
}

// fgtSchnorr signs with aux_rand 32 zero bytes (spec §3.10.2), and checks the
// signature with btcec's verifier.
func fgtSchnorr(t *testing.T, priv *btcec.PrivateKey, digest []byte) []byte {
	t.Helper()
	sig, err := schnorr.Sign(priv, digest, schnorr.CustomNonce([32]byte{}))
	if err != nil {
		t.Fatal(err)
	}
	if !sig.Verify(digest, priv.PubKey()) {
		t.Fatal("schnorr signature does not verify")
	}
	return sig.Serialize()
}

// fgtEngine runs btcd's script engine on a full signature directly.
func fgtEngine(t *testing.T, full string, pkScript []byte) error {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(full, FullPrefix))
	if err != nil {
		t.Fatal(err)
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, 0)
	vm, err := txscript.NewEngine(pkScript, &tx, 0, txscript.StandardVerifyFlags, nil, txscript.NewTxSigHashes(&tx, fetcher), 0, fetcher)
	if err != nil {
		return err
	}
	return vm.Execute()
}

// ---------------------------------------------------------------- requests

type fgtRequestDef struct {
	id      string
	wallet  string
	chain   uint32
	index   uint32
	version int32
	kind    string
}

func fgtRequestDefs() []fgtRequestDef {
	var out []fgtRequestDef
	for _, w := range []string{"w-tr-2of3-nums", "w-tr-2of3-numsxpub", "w-tr-2of3-real"} {
		for _, v := range []int32{0, 2} {
			for _, k := range []string{"single", "open"} {
				out = append(out, fgtRequestDef{id: fmt.Sprintf("r-%s-v%d-%s", strings.TrimPrefix(w, "w-"), v, k),
					wallet: w, chain: 0, index: 5, version: v, kind: k})
			}
		}
	}
	return append(out,
		fgtRequestDef{id: "r-tr-3of5-multi-v0-single", wallet: "w-tr-3of5-multi", chain: 0, index: 1, version: 0, kind: "single"},
		fgtRequestDef{id: "r-tr-15of15-v2-single", wallet: "w-tr-15of15", chain: 0, index: 0, version: 2, kind: "single"},
		fgtRequestDef{id: "r-tr-1of1-v0-open", wallet: "w-tr-1of1", chain: 1, index: 3, version: 0, kind: "open"},
		fgtRequestDef{id: "r-tr-2of2-ikleaf-v0-single", wallet: "w-tr-2of2-ikleaf", chain: 0, index: 0, version: 0, kind: "single"},
		fgtRequestDef{id: "r-tr-2of2-prefix-v0-single", wallet: "w-tr-2of2-prefix", chain: 0, index: 0, version: 0, kind: "single"},
	)
}

type fgtReq struct {
	def            fgtRequestDef
	w              *fgtWallet
	d              *fgtDerived
	req            *Request
	plaintext      string
	toSpend        *wire.MsgTx
	toSign         *wire.MsgTx
	d0, d1, t0, t1 []byte
	sigs64, sigs65 [][]byte // script order
	out            fgtRequestOut
}

// fgtToSpend and fgtToSign are BIP-322's transactions written here.
func fgtToSpend(message string, pkScript []byte) *wire.MsgTx {
	h := fgtTaggedHash("BIP0322-signed-message", []byte(message))
	tx := &wire.MsgTx{Version: 0}
	tx.TxIn = []*wire.TxIn{{PreviousOutPoint: wire.OutPoint{Index: 0xffffffff},
		SignatureScript: append([]byte{0x00, 0x20}, h...)}}
	tx.TxOut = []*wire.TxOut{{Value: 0, PkScript: append([]byte(nil), pkScript...)}}
	return tx
}

func fgtToSign(toSpend *wire.MsgTx, version int32, out []byte) *wire.MsgTx {
	tx := &wire.MsgTx{Version: version}
	tx.TxIn = []*wire.TxIn{{PreviousOutPoint: wire.OutPoint{Hash: toSpend.TxHash(), Index: 0}}}
	tx.TxOut = []*wire.TxOut{{Value: 0, PkScript: append([]byte(nil), out...)}}
	return tx
}

func fgtNewRequest(t *testing.T, d *fgtDerived, plaintext string, version int32) *Request {
	t.Helper()
	req, err := NewRequest(RequestParams{
		Address: d.dw.Address, ScriptType: P2TR, Script: d.dw.Script, ControlBlock: d.dw.ControlBlock,
		Message: plaintext, TxVersion: version, Net: fgNet,
	})
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return req
}

func fgtSigOuts(d *fgtDerived, sigs [][]byte) []fgSigOut {
	var out []fgSigOut
	for i, s := range sigs {
		out = append(out, fgSigOut{KeyIndex: i, PubKey: hex.EncodeToString(d.dw.Keys[i].PubKey), SignatureHex: hex.EncodeToString(s)})
	}
	return out
}

// fgtCheckFull checks a full signature made from the signatures of keys
// 0..m-1: the witness is [slot n-1, ..., slot 0, leaf, control block] with
// exactly those slots filled, the package verifies it with the expected
// result, and btcd's engine accepts it on its own.
func (r *fgtReq) checkFull(t *testing.T, full string, sigs [][]byte) {
	t.Helper()
	m, n := r.w.def.m, len(r.d.dw.Keys)
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(full, FullPrefix))
	if err != nil {
		t.Fatal(err)
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	want := r.toSign.Copy()
	var w wire.TxWitness
	for i := n - 1; i >= 0; i-- {
		if i < m {
			w = append(w, sigs[i])
		} else {
			w = append(w, []byte{})
		}
	}
	w = append(w, r.d.dw.Script, r.d.dw.ControlBlock)
	want.TxIn[0].Witness = w
	var wb bytes.Buffer
	if err := want.Serialize(&wb); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wb.Bytes(), raw) {
		t.Fatalf("%s: the full signature is not [slots n-1..0, leaf, control block] of keys 0..m-1", r.def.id)
	}
	res, err := r.req.VerifyFull(full)
	if err != nil {
		t.Fatalf("%s: VerifyFull: %v", r.def.id, err)
	}
	var idx []int
	for i := 0; i < m; i++ {
		idx = append(idx, i)
	}
	if res.ScriptType != P2TR || res.M != m || res.N != n || res.ValidSignatures != m || fmt.Sprint(res.KeyIndices) != fmt.Sprint(idx) ||
		res.TxVersion != r.def.version {
		t.Fatalf("%s: VerifyFull result %+v", r.def.id, res)
	}
	if err := fgtEngine(t, full, r.d.commit.pkScript); err != nil {
		t.Fatalf("%s: btcd's script engine refuses the full signature: %v", r.def.id, err)
	}
}

func fgtBuildRequest(t *testing.T, def fgtRequestDef, w *fgtWallet) *fgtReq {
	t.Helper()
	d := w.derive(t, def.chain, def.index)
	answer := fgAnswerFor(def.kind)
	_, hash := fgAnswerHash(def.kind, answer)
	plaintext := fgPlaintext(def.kind, hash)
	req := fgtNewRequest(t, d, plaintext, def.version)
	r := &fgtReq{def: def, w: w, d: d, req: req, plaintext: plaintext}

	r.toSpend = fgtToSpend(plaintext, d.commit.pkScript)
	r.toSign = fgtToSign(r.toSpend, def.version, []byte{0x6a})
	trezor := fgtToSign(r.toSpend, def.version, []byte{0x6a, 0x00})
	if !bytes.Equal(fgTxBytes(t, r.toSpend), fgTxBytes(t, buildToSpend(plaintext, d.commit.pkScript))) ||
		!bytes.Equal(fgTxBytes(t, r.toSign), fgTxBytes(t, buildToSign(r.toSpend.TxHash(), def.version, outputStandard))) {
		t.Fatalf("%s: to_spend or to_sign differs from the package's", def.id)
	}
	leaf := d.dw.Script
	r.d0 = fgtDigest(t, r.toSign, d.commit.pkScript, leaf, txscript.SigHashDefault)
	r.d1 = fgtDigest(t, r.toSign, d.commit.pkScript, leaf, txscript.SigHashAll)
	r.t0 = fgtDigest(t, trezor, d.commit.pkScript, leaf, txscript.SigHashDefault)
	r.t1 = fgtDigest(t, trezor, d.commit.pkScript, leaf, txscript.SigHashAll)
	if !bytes.Equal(req.SigHash(), r.d0) {
		t.Fatalf("%s: Request.SigHash() is not the hash_type 0x00 standard digest", def.id)
	}
	for _, pair := range [][2][]byte{{r.d0, r.d1}, {r.d0, r.t0}, {r.d1, r.t1}, {r.t0, r.t1}} {
		if bytes.Equal(pair[0], pair[1]) {
			t.Fatalf("%s: two of the four digests are equal", def.id)
		}
	}
	mh := fgtTaggedHash("BIP0322-signed-message", []byte(plaintext))

	o := fgtRequestOut{
		ID: def.id, Wallet: w.def.id, Chain: def.chain, Index: def.index,
		Address: d.dw.Address, ScriptType: P2TR, ScriptHex: hex.EncodeToString(leaf),
		ScriptPubKeyHex: hex.EncodeToString(d.commit.pkScript), InternalKeyHex: hex.EncodeToString(d.dw.InternalKey),
		LeafHashHex: hex.EncodeToString(d.commit.leafHash[:]), OutputKeyHex: hex.EncodeToString(d.commit.outputKey),
		ControlBlockHex: hex.EncodeToString(d.dw.ControlBlock),
		Kind:            def.kind, Answer: answer, AnswerHash: hash, Plaintext: plaintext, TxVersion: def.version,
		MessageHashHex:          hex.EncodeToString(mh),
		ToSpendHex:              hex.EncodeToString(fgTxBytes(t, r.toSpend)),
		ToSpendTxid:             r.toSpend.TxHash().String(),
		ToSignHex:               hex.EncodeToString(fgTxBytes(t, r.toSign)),
		ToSignTxid:              r.toSign.TxHash().String(),
		SighashDefaultHex:       hex.EncodeToString(r.d0),
		SighashAllHex:           hex.EncodeToString(r.d1),
		SighashTrezorDefaultHex: hex.EncodeToString(r.t0),
		SighashTrezorAllHex:     hex.EncodeToString(r.t1),
	}
	for i, k := range d.dw.Keys {
		o.Signers = append(o.Signers, fgReqSigner{KeyIndex: i, PubKey: hex.EncodeToString(k.PubKey),
			Fingerprint: k.Fingerprint, Path: k.FullPath})
	}

	// Partial signatures of every key, 64 and 65 bytes.
	for i, priv := range d.privs {
		s64 := fgtSchnorr(t, priv, r.d0)
		s65 := append(fgtSchnorr(t, priv, r.d1), 0x01)
		for _, s := range [][]byte{s64, s65} {
			idx, err := req.CheckPartialSignature(d.dw.Keys[i].PubKey, s)
			if err != nil || idx != i {
				t.Fatalf("%s: %d-byte partial signature %d: index %d, %v", def.id, len(s), i, idx, err)
			}
		}
		r.sigs64 = append(r.sigs64, s64)
		r.sigs65 = append(r.sigs65, s65)
	}
	o.PartialSigsDefault = fgtSigOuts(d, r.sigs64)
	o.PartialSigsAll = fgtSigOuts(d, r.sigs65)

	ti := 1
	if len(d.privs) == 1 {
		ti = 0
	}
	tsig := fgtSchnorr(t, d.privs[ti], r.t0)
	if _, err := req.CheckPartialSignature(d.dw.Keys[ti].PubKey, tsig); !errors.Is(err, ErrTrezorVariant) {
		t.Fatalf("%s: the Trezor signature gives %v, want ErrTrezorVariant", def.id, err)
	}
	o.TrezorSig = fgSigOut{KeyIndex: ti, PubKey: hex.EncodeToString(d.dw.Keys[ti].PubKey), SignatureHex: hex.EncodeToString(tsig)}

	m := w.def.m
	first := func(sigs [][]byte) map[int][]byte {
		out := map[int][]byte{}
		for i := 0; i < m; i++ {
			out[i] = sigs[i]
		}
		return out
	}
	full, err := req.Assemble(first(r.sigs64))
	if err != nil {
		t.Fatalf("%s: Assemble: %v", def.id, err)
	}
	r.checkFull(t, full, r.sigs64)
	fullAll, err := req.Assemble(first(r.sigs65))
	if err != nil {
		t.Fatalf("%s: Assemble (65-byte): %v", def.id, err)
	}
	r.checkFull(t, fullAll, r.sigs65)
	o.Full, o.FullAll = full, fullAll

	empty := []int{}
	lowest := []int{0}
	firstM := make([]int, m)
	for i := range firstM {
		firstM[i] = i
	}
	o.PSBTs = []fgPSBTOut{
		{Label: "with09", IncludeSignedMessage: true, PartialSigs: &empty, Base64: base64.StdEncoding.EncodeToString(r.psbt(t, true, nil))},
		{Label: "no09", IncludeSignedMessage: false, PartialSigs: &empty, Base64: base64.StdEncoding.EncodeToString(r.psbt(t, false, nil))},
		{Label: "with09-sig-lowest", IncludeSignedMessage: true, PartialSigs: &lowest, Base64: base64.StdEncoding.EncodeToString(r.psbt(t, true, lowest))},
		{Label: "with09-finalized", IncludeSignedMessage: true, FinalizedWith: firstM, Base64: base64.StdEncoding.EncodeToString(r.finalizedPSBT(t, full))},
	}
	r.out = o
	return r
}

// ---------------------------------------------------------------- PSBT (spec §4.7)

const (
	fgtInTapScriptSig    = 0x14
	fgtInTapLeafScript   = 0x15
	fgtInTapBip32        = 0x16
	fgtInTapInternalKey  = 0x17
	fgtInTapKeySig       = 0x13
	fgtInTapMerkleRoot   = 0x18
	fgtLeafVersionC0Byte = 0xc0
)

func fgtSortMap(m fgMap) fgMap {
	sort.Slice(m, func(i, j int) bool { return bytes.Compare(m[i].key, m[j].key) < 0 })
	return m
}

// psbt is the unsigned PSBT of spec §4.7 with the 64-byte signatures of
// the key indices in partial.
func (r *fgtReq) psbt(t *testing.T, with09 bool, partial []int) []byte {
	t.Helper()
	p := &fgPSBT{tx: r.toSign.Copy()}
	p.global = fgMap{{key: []byte{fgGlobalUnsignedTx}, value: fgTxBytes(t, r.toSign)}}
	if with09 {
		p.global = append(p.global, fgKV{[]byte{fgGlobalSignedMsg}, []byte(r.plaintext)})
	}
	var toSpend bytes.Buffer
	if err := r.toSpend.Serialize(&toSpend); err != nil {
		t.Fatal(err)
	}
	lh := r.d.commit.leafHash
	in := fgMap{
		{key: []byte{fgInNonWitnessUtxo}, value: toSpend.Bytes()},
		{key: []byte{fgInWitnessUtxo}, value: fgSerializeTxOut(r.toSpend.TxOut[0])},
	}
	for _, i := range partial {
		k := append(append([]byte{fgtInTapScriptSig}, r.d.dw.Keys[i].PubKey...), lh[:]...)
		in = append(in, fgKV{k, r.sigs64[i]})
	}
	in = append(in, fgKV{append([]byte{fgtInTapLeafScript}, r.d.dw.ControlBlock...),
		append(append([]byte(nil), r.d.dw.Script...), fgtLeafVersionC0Byte)})
	for _, k := range r.d.dw.Keys {
		fp, err := hex.DecodeString(k.Fingerprint)
		if err != nil || len(fp) != 4 {
			t.Fatalf("fingerprint")
		}
		v := append([]byte{0x01}, lh[:]...)
		v = append(v, fgPathValue(fp, fgFullPathSteps(t, k.FullPath))...)
		in = append(in, fgKV{append([]byte{fgtInTapBip32}, k.PubKey...), v})
	}
	in = append(in, fgKV{[]byte{fgtInTapInternalKey}, append([]byte(nil), r.d.dw.InternalKey...)})
	p.inputs = []fgMap{fgtSortMap(in)}
	p.outputs = []fgMap{nil}
	raw := p.serialize()
	r.selfCheckPSBT(t, raw, with09, partial)
	return raw
}

func (r *fgtReq) selfCheckPSBT(t *testing.T, raw []byte, with09 bool, partial []int) {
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
	for _, absent := range []byte{fgInPartialSig, fgInSighashType, fgInRedeemScript, fgInWitnessScript, fgInBip32, fgtInTapKeySig, fgtInTapMerkleRoot} {
		if len(in.ofType(absent)) != 0 {
			t.Fatalf("%s: input has a field of type %#x", r.def.id, absent)
		}
	}
	leafs := in.ofType(fgtInTapLeafScript)
	if len(leafs) != 1 || !bytes.Equal(leafs[0].key[1:], r.d.dw.ControlBlock) {
		t.Fatalf("%s: tap leaf script entry", r.def.id)
	}
	v := leafs[0].value
	if len(v) == 0 || v[len(v)-1] != fgtLeafVersionC0Byte {
		t.Fatalf("%s: tap leaf script value does not end with the leaf version", r.def.id)
	}
	leaf := v[:len(v)-1]
	if ik, ok := in.getType(fgtInTapInternalKey); !ok || !bytes.Equal(ik, r.d.dw.InternalKey) {
		t.Fatalf("%s: tap internal key", r.def.id)
	}
	pk, amount, err := p.inputUtxo(0)
	if err != nil || amount != 0 {
		t.Fatalf("%s: utxo: %v", r.def.id, err)
	}
	if !bytes.Equal(fgtDigest(t, p.tx, pk, leaf, txscript.SigHashDefault), r.req.SigHash()) {
		t.Fatalf("%s: the PSBT's digest differs from Request.SigHash()", r.def.id)
	}
	sigs := in.ofType(fgtInTapScriptSig)
	if len(sigs) != len(partial) {
		t.Fatalf("%s: %d tap script signatures, want %d", r.def.id, len(sigs), len(partial))
	}
	for _, e := range sigs {
		if len(e.key) != 65 || !bytes.Equal(e.key[33:], r.d.commit.leafHash[:]) {
			t.Fatalf("%s: tap script signature key", r.def.id)
		}
		if _, err := r.req.CheckPartialSignature(e.key[1:33], e.value); err != nil {
			t.Fatalf("%s: tap script signature: %v", r.def.id, err)
		}
	}
	derivs := in.ofType(fgtInTapBip32)
	if len(derivs) != len(r.d.dw.Keys) {
		t.Fatalf("%s: %d tap bip32 entries, want one per leaf key", r.def.id, len(derivs))
	}
	for _, e := range derivs {
		if !fgtIsLeafKey(r.req, e.key[1:]) {
			t.Fatalf("%s: a tap bip32 entry is not a leaf key", r.def.id)
		}
		if len(e.value) < 1+32+4 || e.value[0] != 0x01 || !bytes.Equal(e.value[1:33], r.d.commit.leafHash[:]) {
			t.Fatalf("%s: tap bip32 value", r.def.id)
		}
	}
}

// fgtIsLeafKey: x is one of the request's 32-byte leaf keys.
func fgtIsLeafKey(r *Request, x []byte) bool {
	for _, k := range r.Keys() {
		if bytes.Equal(k, x) {
			return true
		}
	}
	return false
}

// finalizedPSBT finalizes input 0 as BIP-174/371 do with the full
// signature's witness: input 0 keeps only 00, 01 and 08; the global map 00
// and 09.
func (r *fgtReq) finalizedPSBT(t *testing.T, full string) []byte {
	t.Helper()
	spend, err := decodeFull(full)
	if err != nil {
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
	p.inputs = []fgMap{{
		{key: []byte{fgInNonWitnessUtxo}, value: toSpend.Bytes()},
		{key: []byte{fgInWitnessUtxo}, value: fgSerializeTxOut(r.toSpend.TxOut[0])},
		{key: []byte{fgInFinalWitness}, value: fgSerializeWitness(spend.TxIn[0].Witness)},
	}}
	p.outputs = []fgMap{nil}
	raw := p.serialize()

	back, err := fgParsePSBT(raw)
	if err != nil {
		t.Fatalf("%s: finalized PSBT does not parse: %v", r.def.id, err)
	}
	tx := back.tx.Copy()
	v, _ := back.inputs[0].getType(fgInFinalWitness)
	w, err := fgParseWitness(v)
	if err != nil {
		t.Fatal(err)
	}
	tx.TxIn[0].Witness = w
	got, err := encodeFull(tx)
	if err != nil {
		t.Fatal(err)
	}
	if got != full {
		t.Fatalf("%s: the finalized PSBT does not give the assembled full signature", r.def.id)
	}
	return raw
}

// ---------------------------------------------------------------- signature checks

// fgtNPlus1 is the group order plus one, 32 bytes.
func fgtNPlus1() []byte {
	v := new(big.Int).Add(btcec.S256().N, big.NewInt(1))
	b := make([]byte, 32)
	v.FillBytes(b)
	return b
}

func fgtSignatureChecks(t *testing.T, byID map[string]*fgtReq, s12 *fgSigner) []fgSigCheckOut {
	t.Helper()
	var out []fgSigCheckOut
	for _, rid := range []string{"r-tr-2of3-nums-v0-single", "r-tr-3of5-multi-v0-single"} {
		r := byID[rid]
		pub0 := r.d.dw.Keys[0].PubKey
		pub1 := r.d.dw.Keys[1].PubKey
		priv0 := r.d.privs[0]
		good64, good65 := r.sigs64[0], r.sigs65[0]

		// s12's key at the same account and child path: real, not a signer.
		k0 := r.w.keys[r.d.dw.Keys[0].InputIndex]
		s12priv, err := fgDerivePriv(t, fgDerivePriv(t, s12.master, fgParsePath(t, fgtAccount)),
			r.w.childPath(k0, r.d.chain, r.d.index)).ECPrivKey()
		if err != nil {
			t.Fatal(err)
		}
		s12pub := fgtXOnly(s12priv.PubKey())
		s12sig := fgtSchnorr(t, s12priv, r.d0)

		with := func(b []byte, last byte) []byte { return append(append([]byte(nil), b[:64]...), last) }
		rFF := append(bytes.Repeat([]byte{0xff}, 32), good64[32:]...)
		sN1 := append(append([]byte(nil), good64[:32]...), fgtNPlus1()...)
		tooLong := append(append([]byte(nil), good64...), make([]byte, 10)...)

		_, otherHash := fgAnswerHash("single", fgOtherAnswer)
		other := fgtNewRequest(t, r.d, fgPlaintext("single", otherHash), r.def.version)
		otherSig := fgtSchnorr(t, priv0, other.SigHash())
		v2 := fgtNewRequest(t, r.d, r.plaintext, 2)
		v2Sig := fgtSchnorr(t, priv0, v2.SigHash())

		cases := []struct {
			label  string
			pub    []byte
			sig    []byte
			expect string
		}{
			{"ok-64", pub0, good64, "ok"},
			{"ok-65", pub0, good65, "ok"},
			{"not-signer-s12", s12pub, s12sig, "not_signer"},
			{"not-signer-compressed-33", priv0.PubKey().SerializeCompressed(), good64, "not_signer"},
			{"sighash-00", pub0, with(good65, 0x00), "malformed"},
			{"sighash-02", pub0, with(good65, 0x02), "malformed"},
			{"sighash-81", pub0, with(good65, 0x81), "malformed"},
			{"length-63", pub0, good64[:63], "malformed"},
			{"length-66", pub0, append(append([]byte(nil), good65...), 0x01), "malformed"},
			{"r-all-ff", pub0, rFF, "malformed"},
			{"s-n-plus-1", pub0, sN1, "malformed"},
			{"other-key-index", pub1, good64, "wrong_message"},
			{"64-plus-01", pub0, append(append([]byte(nil), good64...), 0x01), "wrong_message"},
			{"wrong-message-other-answer", pub0, otherSig, "wrong_message"},
			{"wrong-message-v2", pub0, v2Sig, "wrong_message"},
			{"trezor-64", pub0, fgtSchnorr(t, priv0, r.t0), "trezor"},
			{"trezor-65", pub0, append(fgtSchnorr(t, priv0, r.t1), 0x01), "trezor"},
			{"empty", pub0, []byte{}, "malformed"},
			{"too-long-74", pub0, tooLong, "malformed"},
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

func fgtBuild(t *testing.T) []byte {
	t.Helper()
	signers := make([]*fgSigner, 15)
	for i := range signers {
		signers[i] = fgNewSigner(t, i)
	}
	nums := fgtNumsXPub(t)
	if hex.EncodeToString(NUMSKey[:]) != fgtNumsHex {
		t.Fatalf("NUMSKey is not BIP-341's H")
	}
	file := fgtFile{Schema: fgtSchema, Generator: fgtGenerator, Network: "mainnet", Warning: fgWarning,
		NumsXOnlyHex: fgtNumsHex, NumsXPub: nums.String()}
	for _, s := range signers {
		file.Signers = append(file.Signers, fgSignerOut{ID: s.id, SeedHex: hex.EncodeToString(s.seed),
			MasterFingerprint: hex.EncodeToString(s.fp[:])})
	}

	wallets := map[string]*fgtWallet{}
	for _, def := range fgtWalletDefs() {
		w := fgtBuildWallet(t, signers, nums, def)
		wallets[def.id] = w
		wo := fgtWalletOut{ID: def.id, ScriptType: P2TR, Threshold: def.m, Sorted: def.sorted, InternalKey: w.internalKeyOut()}
		for _, k := range w.keys {
			wo.Keys = append(wo.Keys, w.keyOut(k, k.signer.id))
		}
		a00 := w.derive(t, 0, 0)
		a01 := w.derive(t, 0, 1)
		wo.Texts = w.texts(t, a00.dw.Address, a01.dw.Address)
		for _, ci := range def.addresses {
			wo.Addresses = append(wo.Addresses, w.derive(t, ci[0], ci[1]).out())
		}
		file.Wallets = append(file.Wallets, wo)
	}

	file.Templates = fgtTemplates(t, signers)

	byID := map[string]*fgtReq{}
	for _, def := range fgtRequestDefs() {
		r := fgtBuildRequest(t, def, wallets[def.wallet])
		byID[def.id] = r
		file.Requests = append(file.Requests, r.out)
	}
	file.SignatureChecks = fgtSignatureChecks(t, byID, signers[12])

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(file); err != nil {
		t.Fatalf("encode: %v", err)
	}
	return buf.Bytes()
}

// fgtCompare is the comparison TestFrontendGoldenTaproot makes; its error
// says how to regenerate.
func fgtCompare(got, want []byte) error {
	if bytes.Equal(got, want) {
		return nil
	}
	return fmt.Errorf(`the taproot frontend golden vectors no longer match %s.

Something about the taproot multisig verification core or the wallet
derivation changed what the browser must reproduce. On purpose or by
accident:

  1. Confirm the change is intended (diff the regenerated file against it).
  2. Regenerate:  %s
  3. Copy the file unchanged to the frontend's
     src/utils/multisig/testdata/frontend_golden_taproot_v1.json and run its
     tests. If they fail, the two sides now disagree: find out which is
     right before touching either test.`, fgtPath, fgtRegenerate)
}

func TestFrontendGoldenTaproot(t *testing.T) {
	got := fgtBuild(t)
	if t.Failed() {
		return
	}
	// B-62: built twice, nothing may depend on time, randomness or map order.
	if again := fgtBuild(t); !bytes.Equal(got, again) {
		t.Fatalf("two builds of the taproot golden file differ")
	}
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll(filepath.Dir(fgtPath), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(fgtPath, got, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		t.Logf("%s rewritten: copy it unchanged to the frontend's src/utils/multisig/testdata/", fgtPath)
		return
	}
	want, err := os.ReadFile(fgtPath)
	if err != nil {
		t.Fatalf("read golden: %v (regenerate with %s)", err, fgtRegenerate)
	}
	if err := fgtCompare(got, want); err != nil {
		t.Fatal(err)
	}
}

// B-62: one byte edited by hand in the file must fail the comparison, and
// the failure must say how to regenerate.
func TestFrontendGoldenTaprootRefusesAnEditedFile(t *testing.T) {
	want, err := os.ReadFile(fgtPath)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if err := fgtCompare(want, append([]byte(nil), want...)); err != nil {
		t.Fatalf("the file compared with itself: %v", err)
	}
	for _, pos := range []int{len(want) / 3, len(want) / 2, len(want) - 2} {
		edited := append([]byte(nil), want...)
		edited[pos] ^= 0x01
		err := fgtCompare(edited, want)
		if err == nil {
			t.Fatalf("a file with byte %d changed compares equal", pos)
		}
		if !strings.Contains(err.Error(), "UPDATE_GOLDEN=1") {
			t.Errorf("the failure does not say how to regenerate: %v", err)
		}
	}
}
