package multisig_test

// Black-box tests written from the specification only (plan §5.2, §5.5,
// BIP-322). The implementation was not read. Every digest and
// every full signature used as an input is computed here with btcd primitives.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/multisig"
)

// ---------------------------------------------------------------- constants

func TestBlackboxConstants(t *testing.T) {
	if multisig.FullPrefix != "ful" {
		t.Errorf("FullPrefix = %q, BIP-322 says %q", multisig.FullPrefix, "ful")
	}
	if multisig.MaxKeys != 15 {
		t.Errorf("MaxKeys = %d, D9 says 15", multisig.MaxKeys)
	}
	if multisig.MaxTemplateSize != 513 {
		t.Errorf("MaxTemplateSize = %d, a 15-key template is 513 bytes", multisig.MaxTemplateSize)
	}
	if multisig.MaxSignatureSize != 73 {
		t.Errorf("MaxSignatureSize = %d, the spec says <= 73", multisig.MaxSignatureSize)
	}
	if multisig.MaxFullSignatureLength != 4096 {
		t.Errorf("MaxFullSignatureLength = %d, plan §5.5 says 4,096 characters", multisig.MaxFullSignatureLength)
	}
	// Plan §5.3: script_type column values.
	for typ, want := range map[multisig.ScriptType]string{multisig.P2WSH: "p2wsh", multisig.P2SHP2WSH: "p2sh-p2wsh", multisig.P2SH: "p2sh"} {
		if string(typ) != want {
			t.Errorf("script type constant %q, plan §5.3 stores %q", typ, want)
		}
	}
}

// ---------------------------------------------------------------- helper anchoring

// TestBlackboxHelpersAgreeWithOfficialVectors checks this file's own to_spend,
// to_sign and digest code against the official BIP-322 hashes and the Trezor
// emulator digests, so the rest of the suite stands on verified ground.
func TestBlackboxHelpersAgreeWithOfficialVectors(t *testing.T) {
	var basic struct {
		TxHashes []struct {
			Message     string `json:"message"`
			Address     string `json:"address"`
			MessageHash string `json:"message_hash"`
			ToSpend     string `json:"to_spend_tx_hash"`
			ToSign      string `json:"to_sign_tx_hash"`
		} `json:"tx_hashes"`
	}
	bbLoadJSON(t, "bip322-basic-test-vectors.json", &basic)
	if len(basic.TxHashes) != 3 {
		t.Fatalf("expected 3 tx_hashes vectors, got %d", len(basic.TxHashes))
	}
	for _, v := range basic.TxHashes {
		a, err := btcutil.DecodeAddress(v.Address, bbMain)
		if err != nil {
			t.Fatal(err)
		}
		spk, err := txscript.PayToAddrScript(a)
		if err != nil {
			t.Fatal(err)
		}
		mh := chainhash.TaggedHash([]byte(bbTag), []byte(v.Message))
		if got := hex.EncodeToString(mh[:]); got != v.MessageHash {
			t.Errorf("message hash %q: got %s want %s", v.Message, got, v.MessageHash)
		}
		spend := bbToSpend(v.Message, spk)
		if got := spend.TxHash().String(); got != v.ToSpend {
			t.Errorf("to_spend %q: got %s want %s", v.Message, got, v.ToSpend)
		}
		sign := bbToSign(spend, 0, []byte{txscript.OP_RETURN})
		if got := sign.TxHash().String(); got != v.ToSign {
			t.Errorf("to_sign %q: got %s want %s", v.Message, got, v.ToSign)
		}
	}

	for i, c := range bbTrezorCases(t) {
		script := bbHex(t, c.WitnessScript)
		typ := multisig.ScriptType(c.ScriptType)
		addr, spk := bbWrap(t, typ, script, bbMain)
		if addr != c.Address {
			t.Errorf("trezor case %d: our address %s, testdata %s", i, addr, c.Address)
		}
		spend := bbToSpend(c.Message, spk)
		if spend.TxHash().String() != c.ToSpendTxid {
			t.Errorf("trezor case %d: to_spend %s, testdata %s", i, spend.TxHash(), c.ToSpendTxid)
		}
		std := bbToSign(spend, int32(c.TxVersion), []byte{0x6a})
		if got := hex.EncodeToString(bbDigest(t, typ, script, spk, std, txscript.SigHashAll)); got != c.SighashStandard {
			t.Errorf("trezor case %d: standard digest %s, testdata %s", i, got, c.SighashStandard)
		}
		tz := bbToSign(spend, int32(c.TxVersion), []byte{0x6a, 0x00})
		if got := hex.EncodeToString(bbDigest(t, typ, script, spk, tz, txscript.SigHashAll)); got != c.SighashTrezor {
			t.Errorf("trezor case %d: 6a00 digest %s, testdata %s", i, got, c.SighashTrezor)
		}
		if !bbVerifies(bbHex(t, c.Signature), bbHex(t, c.SighashTrezor), bbHex(t, c.Pubkey)) {
			t.Errorf("trezor case %d: testdata signature does not verify over its 6a00 digest", i)
		}
	}
}

// ---------------------------------------------------------------- the matrix

// TestBlackboxMatrix: every script type × to_sign version 0/2 × 2-of-3, 3-of-5,
// 15-of-15 × sorted and fixed key order, end to end.
func TestBlackboxMatrix(t *testing.T) {
	configs := [][2]int{{1, 1}, {1, 3}, {2, 2}, {2, 3}, {3, 5}, {15, 15}}
	for _, typ := range bbTypes {
		for _, version := range []int32{0, 2} {
			for _, cfg := range configs {
				for _, sorted := range []bool{true, false} {
					order := "fixed"
					if sorted {
						order = "sorted"
					}
					name := fmt.Sprintf("%s/v%d/%dof%d/%s", typ, version, cfg[0], cfg[1], order)
					t.Run(name, func(t *testing.T) {
						bbMatrixCase(t, bbNew(t, typ, cfg[0], cfg[1], sorted, "matrix-"+name, version), sorted)
					})
				}
			}
		}
	}
}

func bbMatrixCase(t *testing.T, f *bbFix, sorted bool) {
	m, n := f.m, f.n()

	// Script building.
	got, err := multisig.BuildScript(m, f.keys)
	if err != nil {
		t.Fatalf("BuildScript: %v", err)
	}
	if !bytes.Equal(got, f.script) {
		t.Errorf("BuildScript(keys in script order) = %x, want %x", got, f.script)
	}
	if sorted {
		shuffled := make([][]byte, n)
		for i := range f.keys {
			shuffled[(i*7+3)%n] = f.keys[i]
		}
		if n%7 != 0 { // 7 is coprime to n, so the shuffle is a permutation
			sk := multisig.SortedKeys(shuffled)
			if !reflect.DeepEqual(sk, f.keys) {
				t.Errorf("SortedKeys did not restore BIP-67 order")
			}
			got, err := multisig.BuildScript(m, sk)
			if err != nil || !bytes.Equal(got, f.script) {
				t.Errorf("BuildScript(m, SortedKeys(shuffled)) = %x, %v; want %x", got, err, f.script)
			}
		}
	}
	if len(f.script) != 3+34*n {
		// 1-of-1 is 37 bytes, 15-of-15 is 513.
		t.Fatalf("fixture: script length %d", len(f.script))
	}

	// Template parsing.
	tpl, err := multisig.ParseTemplate(f.script)
	if err != nil {
		t.Fatalf("ParseTemplate: %v", err)
	}
	if tpl.M != m || tpl.N() != n {
		t.Errorf("ParseTemplate: M=%d N=%d, want %d %d", tpl.M, tpl.N(), m, n)
	}
	if !reflect.DeepEqual(tpl.Keys, f.keys) {
		t.Errorf("ParseTemplate: keys not in script order")
	}
	for i, k := range f.keys {
		if idx, ok := tpl.KeyIndex(k); !ok || idx != i {
			t.Errorf("KeyIndex(key %d) = %d, %v", i, idx, ok)
		}
	}

	// Address binding.
	a, err := multisig.AddressFromScript(f.typ, f.script, f.net)
	if err != nil {
		t.Fatalf("AddressFromScript: %v", err)
	}
	if a.EncodeAddress() != f.addr {
		t.Errorf("AddressFromScript = %s, want %s", a.EncodeAddress(), f.addr)
	}
	if f.typ == multisig.P2WSH && len(a.EncodeAddress()) != 62 {
		t.Errorf("P2WSH mainnet address length %d, want 62", len(a.EncodeAddress()))
	}
	if b, err := multisig.BindAddress(f.addr, f.typ, f.script, f.net); err != nil || b.EncodeAddress() != f.addr {
		t.Errorf("BindAddress = %v, %v", b, err)
	}

	// Request.
	req := f.request(t)
	if req.M() != m || req.N() != n || req.TxVersion() != f.version {
		t.Errorf("Request M=%d N=%d TxVersion=%d, want %d %d %d", req.M(), req.N(), req.TxVersion(), m, n, f.version)
	}
	if !reflect.DeepEqual(req.Keys(), f.keys) {
		t.Errorf("Request.Keys not the script keys in script order")
	}
	if !bytes.Equal(req.SigHash(), f.digest(t)) {
		t.Errorf("Request.SigHash = %x, independent digest %x", req.SigHash(), f.digest(t))
	}

	// Partial signatures from every key.
	all := f.sigs(t)
	for i := 0; i < n; i++ {
		idx, err := req.CheckPartialSignature(f.keys[i], all[i])
		if err != nil || idx != i {
			t.Errorf("CheckPartialSignature(key %d) = %d, %v", i, idx, err)
		}
	}

	// Our own full signature, first m keys.
	for _, subset := range [][]int{f.firstM(), f.lastM()} {
		mine := f.full(t, subset...)
		if len(mine) > multisig.MaxFullSignatureLength {
			t.Errorf("our full signature is %d chars, over the documented cap", len(mine))
		}
		res, err := multisig.VerifyFull(f.addr, f.msg, mine, f.net)
		if err != nil {
			t.Fatalf("VerifyFull(our full, keys %v): %v", subset, err)
		}
		if res.M != m || res.N != n || res.ValidSignatures != m || res.ScriptType != f.typ || res.TxVersion != f.version {
			t.Errorf("VerifyFull result %+v, want M=%d N=%d valid=%d type=%s version=%d", res, m, n, m, f.typ, f.version)
		}
		if !reflect.DeepEqual(res.KeyIndices, subset) {
			t.Errorf("VerifyFull KeyIndices %v, want %v", res.KeyIndices, subset)
		}

		sub := map[int][]byte{}
		for _, i := range subset {
			sub[i] = all[i]
		}
		asm, err := req.Assemble(sub)
		if err != nil {
			t.Fatalf("Assemble(keys %v): %v", subset, err)
		}
		if asm != mine {
			t.Errorf("Assemble(keys %v) differs from the independently assembled full signature\n got %s\nwant %s", subset, asm, mine)
		}
		if _, err := multisig.VerifyFull(f.addr, f.msg, asm, f.net); err != nil {
			t.Errorf("VerifyFull(Assemble output): %v", err)
		}
	}

	// All n signatures offered.
	asm, err := req.Assemble(all)
	if err != nil {
		t.Fatalf("Assemble(all %d): %v", n, err)
	}
	if res, err := multisig.VerifyFull(f.addr, f.msg, asm, f.net); err != nil || res.ValidSignatures != m {
		t.Errorf("VerifyFull(Assemble(all)) = %+v, %v", res, err)
	}
	if mine := f.full(t, f.firstM()...); asm != mine {
		t.Errorf("DOC(Assemble uses the lowest key indices): Assemble(all) differs from full(first m)")
	}
	asmd, err := req.AssembleAnyCombination(all)
	anyFull, idx := asmd.Full, asmd.KeyIndices
	if err != nil {
		t.Fatalf("AssembleAnyCombination(all): %v", err)
	}
	if len(idx) != m {
		t.Errorf("AssembleAnyCombination returned %d indices, want %d", len(idx), m)
	}
	if res, err := multisig.VerifyFull(f.addr, f.msg, anyFull, f.net); err != nil || !reflect.DeepEqual(res.KeyIndices, idx) {
		t.Errorf("VerifyFull(AssembleAnyCombination) = %+v, %v; indices %v", res, err, idx)
	}
}

// TestBlackboxAssemblePlacesInScriptOrder: map order must not matter; the
// signatures go in script key order.
func TestBlackboxAssemblePlacesInScriptOrder(t *testing.T) {
	for _, typ := range bbTypes {
		f := bbNew(t, typ, 2, 3, false, "order-"+string(typ), 0)
		req := f.request(t)
		all := f.sigs(t)
		got, err := req.Assemble(map[int][]byte{2: all[2], 0: all[0]})
		if err != nil {
			t.Fatalf("%s: Assemble: %v", typ, err)
		}
		if want := f.full(t, 0, 2); got != want {
			t.Errorf("%s: Assemble({2,0}) is not keys 0,2 in script order", typ)
		}
		res, err := multisig.VerifyFull(f.addr, f.msg, got, f.net)
		if err != nil || !reflect.DeepEqual(res.KeyIndices, []int{0, 2}) {
			t.Errorf("%s: VerifyFull = %+v, %v", typ, res, err)
		}
	}
}

// ---------------------------------------------------------------- messages

// TestBlackboxMessageBytes: the message is hashed as-is (no normalisation,
// no trimming), so look-alike messages give different digests.
func TestBlackboxMessageBytes(t *testing.T) {
	msgs := []string{
		"",
		"Hello World",
		"UTF-8 support: öäüéàè 测试文本 😄",
		"café",  // precomposed
		"café", // decomposed
		"trailing newline\n",
		"trailing newline",
		"nul\x00inside",
		strings.Repeat("x", 600),
	}
	seen := map[string]string{}
	for _, typ := range bbTypes {
		base := bbNew(t, typ, 2, 3, true, "msgbytes-"+string(typ), 0)
		for _, msg := range msgs {
			f := base.withMsg(t, msg)
			req := f.request(t)
			if !bytes.Equal(req.SigHash(), f.digest(t)) {
				t.Errorf("%s %q: SigHash differs from independent digest", typ, msg)
			}
			if prev, ok := seen[string(req.SigHash())]; ok {
				t.Errorf("%s: messages %q and %q share a digest", typ, prev, msg)
			}
			seen[string(req.SigHash())] = msg
			if _, err := multisig.VerifyFull(f.addr, f.msg, f.full(t, 0, 1), f.net); err != nil {
				t.Errorf("%s %q: VerifyFull: %v", typ, msg, err)
			}
		}
	}
}

// ---------------------------------------------------------------- official vectors

type bbVec struct {
	Message       string   `json:"message"`
	PrivateKeys   []string `json:"private_keys"`
	Address       string   `json:"address"`
	Type          string   `json:"type"`
	WitnessScript string   `json:"witness_script"`
	Sigs          []string `json:"bip322_signatures"`
	SigScript     string   `json:"sig_script"`
	TxVersion     int      `json:"tx_version"`
	LockTime      int64    `json:"lock_time"`
	Sequence      int64    `json:"sequence"`
}

type bbErrVec struct {
	Description string `json:"description"`
	Message     string `json:"message"`
	Address     string `json:"address"`
	Signature   string `json:"signature"`
}

type bbVecFile struct {
	Simple []bbVec    `json:"simple"`
	Full   []bbVec    `json:"full"`
	PoF    []bbVec    `json:"proof_of_funds"`
	Error  []bbErrVec `json:"error"`
}

// bbVecType maps "p2sh-p2wsh-multisig-2of2" to (P2SHP2WSH, 2, 2).
func bbVecType(t testing.TB, s string) (multisig.ScriptType, int, int, bool) {
	t.Helper()
	i := strings.Index(s, "-multisig-")
	if i < 0 {
		return "", 0, 0, false
	}
	var typ multisig.ScriptType
	switch s[:i] {
	case "p2wsh":
		typ = multisig.P2WSH
	case "p2sh-p2wsh":
		typ = multisig.P2SHP2WSH
	case "p2sh":
		typ = multisig.P2SH
	default:
		t.Fatalf("unknown vector type %q", s)
	}
	mn := strings.Split(s[i+len("-multisig-"):], "of")
	m, _ := strconv.Atoi(mn[0])
	n, _ := strconv.Atoi(mn[1])
	return typ, m, n, true
}

func (v bbVec) script(t testing.TB, typ multisig.ScriptType) []byte {
	if typ == multisig.P2SH {
		return bbHex(t, v.SigScript)
	}
	return bbHex(t, v.WitnessScript)
}

// bbVecFixture rebuilds an official multisig vector as a fixture with the
// vector's own keys in the vector's script order.
func bbVecFixture(t testing.TB, v bbVec, version int32) *bbFix {
	t.Helper()
	typ, m, n, _ := bbVecType(t, v.Type)
	script := v.script(t, typ)
	tpl, err := multisig.ParseTemplate(script)
	if err != nil {
		t.Fatalf("%s: ParseTemplate(official script): %v", v.Type, err)
	}
	privs := make([]*btcec.PrivateKey, n)
	for _, w := range v.PrivateKeys {
		wif, err := btcutil.DecodeWIF(w)
		if err != nil {
			t.Fatal(err)
		}
		for i, k := range tpl.Keys {
			if bytes.Equal(k, wif.PrivKey.PubKey().SerializeCompressed()) {
				privs[i] = wif.PrivKey
			}
		}
	}
	for i := range privs {
		if privs[i] == nil {
			t.Fatalf("%s: no private key for script key %d", v.Type, i)
		}
	}
	f := bbFromPrivs(t, typ, m, privs, v.Message, version, bbMain)
	if !bytes.Equal(f.script, script) {
		t.Fatalf("%s: our template %x differs from the official script %x", v.Type, f.script, script)
	}
	if f.addr != v.Address {
		t.Fatalf("%s: our address %s, official %s", v.Type, f.addr, v.Address)
	}
	return f
}

func TestBlackboxOfficialVectors(t *testing.T) {
	var gen, basic bbVecFile
	bbLoadJSON(t, "bip322-generated-test-vectors.json", &gen)
	bbLoadJSON(t, "bip322-basic-test-vectors.json", &basic)

	t.Run("full multisig vectors are time-locked and must be refused for that reason only", func(t *testing.T) {
		count := 0
		for _, v := range gen.Full {
			typ, m, n, ok := bbVecType(t, v.Type)
			if !ok {
				continue
			}
			count++
			if v.LockTime == 0 && v.Sequence == 0 {
				t.Fatalf("%s: expected the official vector to carry time locks", v.Type)
			}
			for _, s := range v.Sigs {
				res, err := multisig.VerifyFull(v.Address, v.Message, s, bbMain)
				bbWant(t, v.Type, err, multisig.ErrTimeLockNotAllowed)
				if res.M != m || res.N != n || res.ValidSignatures != m || res.ScriptType != typ || res.TxVersion != int32(v.TxVersion) {
					t.Errorf("%s: DOC(result filled on ErrTimeLockNotAllowed): got %+v, want M=%d N=%d valid=%d type=%s v=%d", v.Type, res, m, n, m, typ, v.TxVersion)
				}
			}
		}
		if count != 4 {
			t.Errorf("expected 4 official multisig full vectors, found %d", count)
		}
	})

	t.Run("full non-multisig vectors are refused, never as time-lock", func(t *testing.T) {
		for _, v := range gen.Full {
			if _, _, _, ok := bbVecType(t, v.Type); ok {
				continue
			}
			for _, s := range v.Sigs {
				_, err := multisig.VerifyFull(v.Address, v.Message, s, bbMain)
				switch v.Type {
				case "p2pkh", "p2wpkh":
					bbWant(t, v.Type, err, multisig.ErrUnsupportedScriptType)
				case "p2tr":
					// A key-path spend: one witness item, not a script path.
					bbWant(t, v.Type, err, multisig.ErrMalformedSignature)
				case "p2tr-time-lock":
					// A script path whose leaf is not multi_a.
					bbWant(t, v.Type, err, multisig.ErrTemplateInvalid)
				case "p2wsh-time-lock":
					// A 62-character bc1q whose script is not a template:
					// it must be refused (spec: never accept a non-template
					// script). Its witness is not shaped like a multisig
					// spend either, so the spec does not pin which check
					// fires first.
					bbWant(t, v.Type, err, multisig.ErrTemplateInvalid, multisig.ErrMalformedSignature)
					t.Logf("%s refused as %s", v.Type, bbClassify(err))
				default:
					bbWant(t, v.Type, err)
				}
				if bbErrIs(err, multisig.ErrTimeLockNotAllowed, multisig.ErrTrezorVariant) {
					t.Errorf("%s: refused as %s, which claims everything else verified", v.Type, bbClassify(err))
				}
			}
		}
	})

	t.Run("error vectors with ful prefix are refused", func(t *testing.T) {
		for _, v := range append(gen.Error, basic.Error...) {
			if !strings.HasPrefix(v.Signature, "ful") {
				continue
			}
			_, err := multisig.VerifyFull(v.Address, v.Message, v.Signature, bbMain)
			bbWant(t, v.Description, err)
			if bbErrIs(err, multisig.ErrTimeLockNotAllowed, multisig.ErrTrezorVariant) {
				t.Errorf("%s: refused as %s, which claims everything else verified", v.Description, bbClassify(err))
			}
		}
	})

	t.Run("simple and proof-of-funds strings are not full signatures", func(t *testing.T) {
		for _, v := range append(append(append([]bbVec{}, gen.Simple...), basic.Simple...), gen.PoF...) {
			for _, s := range v.Sigs {
				_, err := multisig.VerifyFull(v.Address, v.Message, s, bbMain)
				if _, _, _, ok := bbVecType(t, v.Type); ok {
					bbWant(t, v.Type+" "+s[:3], err, multisig.ErrMalformedSignature)
				} else {
					bbWant(t, v.Type+" "+s[:3], err)
				}
			}
		}
	})

	// The simple variant is a witness over the default to_sign (v0, locktime 0,
	// sequence 0): exactly Koinvote's shape. Re-encoded as "ful" it must verify,
	// and each official partial signature must pass CheckPartialSignature.
	t.Run("official simple multisig witnesses re-encoded as full", func(t *testing.T) {
		n := 0
		for _, v := range append(append([]bbVec{}, gen.Simple...), basic.Simple...) {
			typ, m, keys, ok := bbVecType(t, v.Type)
			if !ok {
				continue
			}
			for _, s := range v.Sigs {
				n++
				stack := bbParseSimple(t, s)
				script := stack[len(stack)-1]
				addr, spk := bbWrap(t, typ, script, bbMain)
				if addr != v.Address {
					t.Fatalf("%s: script does not give the vector address", v.Type)
				}
				tx := bbToSign(bbToSpend(v.Message, spk), 0, []byte{0x6a})
				tx.TxIn[0].Witness = stack
				if err := bbEngine(spk, tx); err != nil {
					t.Fatalf("fixture: btcd engine refuses the official simple witness: %v", err)
				}
				res, err := multisig.VerifyFull(v.Address, v.Message, bbEncode(t, tx), bbMain)
				if err != nil {
					t.Errorf("%s: VerifyFull(official simple witness as ful): %v", v.Type, err)
				} else if res.M != m || res.N != keys || res.ValidSignatures != m || res.TxVersion != 0 {
					t.Errorf("%s: result %+v", v.Type, res)
				}

				req, err := multisig.NewRequest(multisig.RequestParams{Address: v.Address, ScriptType: typ, Script: script, Message: v.Message, TxVersion: 0, Net: bbMain})
				if err != nil {
					t.Fatalf("%s: NewRequest: %v", v.Type, err)
				}
				digest := bbDigest(t, typ, script, spk, bbToSign(bbToSpend(v.Message, spk), 0, []byte{0x6a}), txscript.SigHashAll)
				if !bytes.Equal(req.SigHash(), digest) {
					t.Errorf("%s: SigHash differs from independent digest", v.Type)
				}
				tpl, _ := multisig.ParseTemplate(script)
				for _, sig := range stack[1 : len(stack)-1] {
					found := -1
					for i, k := range tpl.Keys {
						if bbVerifies(sig, digest, k) {
							found = i
						}
					}
					if found < 0 {
						t.Fatalf("fixture: official signature verifies under no key")
					}
					idx, err := req.CheckPartialSignature(tpl.Keys[found], sig)
					if err != nil || idx != found {
						t.Errorf("%s: CheckPartialSignature(official sig, key %d) = %d, %v", v.Type, found, idx, err)
					}
				}
			}
		}
		if n < 3 {
			t.Errorf("expected at least 3 official simple multisig signatures, found %d", n)
		}
	})

	t.Run("official multisig keys re-signed without time locks", func(t *testing.T) {
		for _, v := range gen.Full {
			if _, _, _, ok := bbVecType(t, v.Type); !ok {
				continue
			}
			for _, version := range []int32{0, 2} {
				f := bbVecFixture(t, v, version)
				req := f.request(t)
				if !bytes.Equal(req.SigHash(), f.digest(t)) {
					t.Errorf("%s v%d: SigHash differs from independent digest", v.Type, version)
				}
				mine := f.full(t, f.firstM()...)
				if _, err := multisig.VerifyFull(f.addr, f.msg, mine, bbMain); err != nil {
					t.Errorf("%s v%d: VerifyFull: %v", v.Type, version, err)
				}
				sub := map[int][]byte{}
				for _, i := range f.firstM() {
					sub[i] = f.sig(t, i)
					if _, err := req.CheckPartialSignature(f.keys[i], sub[i]); err != nil {
						t.Errorf("%s v%d: CheckPartialSignature(%d): %v", v.Type, version, i, err)
					}
				}
				if asm, err := req.Assemble(sub); err != nil || asm != mine {
					t.Errorf("%s v%d: Assemble = %v (equal to ours: %v)", v.Type, version, err, asm == mine)
				}
			}
		}
	})
}

// bbParseSimple decodes an "smp" signature into its witness stack.
func bbParseSimple(t testing.TB, s string) wire.TxWitness {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "smp"))
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(raw)
	cnt, err := wire.ReadVarInt(r, 0)
	if err != nil {
		t.Fatal(err)
	}
	w := wire.TxWitness{}
	for i := uint64(0); i < cnt; i++ {
		b, err := wire.ReadVarBytes(r, 0, 10000, "item")
		if err != nil {
			t.Fatal(err)
		}
		w = append(w, b)
	}
	if r.Len() != 0 {
		t.Fatal("trailing bytes in simple signature")
	}
	return w
}

// ---------------------------------------------------------------- replay

// TestBlackboxReplay: a signature is valid for exactly one (message, address,
// script, script type, to_sign version). Anything else is ErrSignatureInvalid,
// never accepted and never mistaken for the Trezor variant.
func TestBlackboxReplay(t *testing.T) {
	for _, typ := range bbTypes {
		for _, version := range []int32{0, 2} {
			a := bbNew(t, typ, 2, 3, true, "replay", version)
			other := bbPriv("replay/outsider")
			rev := make([]*btcec.PrivateKey, len(a.privs))
			for i := range a.privs {
				rev[i] = a.privs[len(a.privs)-1-i]
			}
			variants := map[string]*bbFix{
				"other answer":       a.withMsg(t, bbMessage("event-replay", "no")),
				"other event":        a.withMsg(t, bbMessage("event-replay-2", "yes")),
				"other nonce":        a.withMsg(t, strings.Replace(a.msg, "r4nd0mc0de", "r4nd0mc0dF", 1)),
				"trailing space":     a.withMsg(t, a.msg+" "),
				"other version":      a.withVersion(2 - version),
				"other key order":    bbFromPrivs(t, typ, 2, rev, a.msg, version, bbMain),
				"other threshold":    bbFromPrivs(t, typ, 1, a.privs, a.msg, version, bbMain),
				"other cosigner set": bbFromPrivs(t, typ, 2, []*btcec.PrivateKey{a.privs[0], a.privs[1], other}, a.msg, version, bbMain),
			}
			for _, ot := range bbTypes {
				if ot != typ {
					variants["as "+string(ot)] = a.withType(t, ot)
				}
			}
			aReq := a.request(t)
			aFull := a.full(t, 0, 1)
			for name, b := range variants {
				ctx := fmt.Sprintf("%s v%d %s", typ, version, name)
				bReq := b.request(t)
				if bytes.Equal(bReq.SigHash(), aReq.SigHash()) {
					t.Errorf("%s: digest did not change", ctx)
				}
				// Partial: every key A shares with B.
				for i, k := range a.keys {
					tpl, _ := multisig.ParseTemplate(b.script)
					if _, ok := tpl.KeyIndex(k); !ok {
						continue
					}
					_, err := bReq.CheckPartialSignature(k, a.sig(t, i))
					bbWant(t, ctx+fmt.Sprintf(" key %d A->B", i), err, multisig.ErrSignatureInvalid)
					if errors.Is(err, multisig.ErrTrezorVariant) {
						t.Errorf("%s: replay misreported as Trezor variant", ctx)
					}
					j, _ := tpl.KeyIndex(k)
					_, err = aReq.CheckPartialSignature(k, b.sig(t, j))
					bbWant(t, ctx+fmt.Sprintf(" key %d B->A", i), err, multisig.ErrSignatureInvalid)
				}
				// Full: A's full signature against B's address/message.
				// (A version-only variant has the same address and message;
				// the full signature carries its own version, so it stays
				// valid there by design.)
				if b.addr == a.addr && b.msg == a.msg {
					continue
				}
				_, err := multisig.VerifyFull(b.addr, b.msg, aFull, bbMain)
				bbWant(t, ctx+" full A under B", err)
				if b.addr != a.addr {
					_, err = multisig.VerifyFull(b.addr, a.msg, aFull, bbMain)
					bbWant(t, ctx+" full A under B's address", err)
				}
				if b.msg != a.msg {
					_, err = multisig.VerifyFull(a.addr, b.msg, aFull, bbMain)
					bbWant(t, ctx+" full A under B's message", err)
				}
			}
		}
	}
}

// TestBlackboxReplayWrongDigest: signatures over the right to_sign but with
// the wrong digest rule (legacy vs BIP-143, amount, script code) are invalid.
func TestBlackboxReplayWrongDigest(t *testing.T) {
	for _, typ := range bbTypes {
		for _, version := range []int32{0, 2} {
			f := bbNew(t, typ, 2, 3, false, "wrongdigest", version)
			req := f.request(t)
			tx := f.toSign()
			fetch := txscript.NewCannedPrevOutputFetcher(f.spk, 0)
			hashes := txscript.NewTxSigHashes(tx, fetch)
			digests := map[string][]byte{}
			if typ == multisig.P2SH {
				d, _ := txscript.CalcWitnessSigHash(f.script, hashes, txscript.SigHashAll, tx, 0, 0)
				digests["BIP-143 digest for a legacy P2SH request"] = d
			} else {
				d, _ := txscript.CalcSignatureHash(f.script, txscript.SigHashAll, tx, 0)
				digests["legacy digest for a segwit request"] = d
				d, _ = txscript.CalcWitnessSigHash(f.script, hashes, txscript.SigHashAll, tx, 0, 1)
				digests["BIP-143 with amount 1"] = d
				d, _ = txscript.CalcWitnessSigHash(f.script, hashes, txscript.SigHashAll, tx, 0, 21e14)
				digests["BIP-143 with amount 21e14"] = d
				d, _ = txscript.CalcWitnessSigHash(f.spk, hashes, txscript.SigHashAll, tx, 0, 0)
				digests["BIP-143 with the scriptPubKey as script code"] = d
			}
			d, _ := txscript.CalcSignatureHash(f.spk, txscript.SigHashAll, tx, 0)
			digests["legacy digest with the scriptPubKey as script code"] = d
			for name, d := range digests {
				if bytes.Equal(d, req.SigHash()) {
					t.Fatalf("fixture: %s equals the real digest", name)
				}
				_, err := req.CheckPartialSignature(f.keys[0], bbSign(f.privs[0], d, 0x01))
				bbWant(t, fmt.Sprintf("%s %s", f.label(), name), err, multisig.ErrSignatureInvalid)
			}
		}
	}
}

// ---------------------------------------------------------------- template rules

type bbBadScript struct {
	name    string
	script  []byte
	tooMany bool
}

func bbNotOnCurveX(t testing.TB) []byte {
	for i := 1; i < 1000; i++ {
		x := make([]byte, 32)
		x[31] = byte(i)
		x[30] = byte(i >> 8)
		if _, err := btcec.ParsePubKey(append([]byte{0x02}, x...)); err != nil {
			return append([]byte{0x02}, x...)
		}
	}
	t.Fatal("no off-curve x found")
	return nil
}

func bbBadScripts(t testing.TB) []bbBadScript {
	privs := bbKeyPrivs("tpl", 20)
	k := bbPubs(privs)
	p := func(key []byte) []byte { return append([]byte{0x21}, key...) }
	tpl23 := bbTemplate(2, k[:3])
	tpl15 := bbTemplate(15, k[:15])
	nops := func(n int) []byte { return bytes.Repeat([]byte{txscript.OP_NOP}, n) }
	x := k[0][1:]
	fieldP := bytes.Repeat([]byte{0xff}, 32)

	twentyKeys := []byte{txscript.OP_1}
	for _, kk := range k[:20] {
		twentyKeys = append(twentyKeys, p(kk)...)
	}
	twentyKeys = append(twentyKeys, 0x01, 20, txscript.OP_CHECKMULTISIG)

	keysOnly := func(keys [][]byte) []byte {
		var out []byte
		for _, kk := range keys {
			out = append(out, p(kk)...)
		}
		return out
	}

	return []bbBadScript{
		{"empty", nil, false},
		{"only OP_CHECKMULTISIG", []byte{0xae}, false},
		{"0-of-0", []byte{0x00, 0x00, 0xae}, false},
		{"0-of-1", bbCat([]byte{0x00}, p(k[0]), []byte{0x51, 0xae}), false},
		{"0-of-2", bbCat([]byte{0x00}, p(k[0]), p(k[1]), []byte{0x52, 0xae}), false},
		{"OP_RESERVED as m", bbCat([]byte{0x50}, p(k[0]), []byte{0x51, 0xae}), false},
		{"OP_1NEGATE as m", bbCat([]byte{0x4f}, p(k[0]), []byte{0x51, 0xae}), false},
		{"m pushed as data", bbCat([]byte{0x01, 0x02}, p(k[0]), p(k[1]), []byte{0x52, 0xae}), false},
		{"n pushed as data", bbCat([]byte{0x52}, p(k[0]), p(k[1]), []byte{0x01, 0x02, 0xae}), false},
		{"n is OP_0", bbCat([]byte{0x51}, p(k[0]), []byte{0x00, 0xae}), false},
		{"3-of-2 (m > n)", bbCat([]byte{0x53}, p(k[0]), p(k[1]), []byte{0x52, 0xae}), false},
		{"16-of-15 (m > n)", bbCat([]byte{0x60}, keysOnly(k[:15]), []byte{0x5f, 0xae}), false},
		{"n says 3 with 2 keys", bbCat([]byte{0x52}, p(k[0]), p(k[1]), []byte{0x53, 0xae}), false},
		{"n says 1 with 2 keys", bbCat([]byte{0x51}, p(k[0]), p(k[1]), []byte{0x51, 0xae}), false},
		{"n says 16 with 15 keys", bbCat([]byte{0x51}, keysOnly(k[:15]), []byte{0x60, 0xae}), false},
		{"16-of-16", bbTemplate(16, k[:16]), true},
		{"1-of-16", bbTemplate(1, k[:16]), true},
		{"1-of-20 with n pushed as data", twentyKeys, false},
		{"key in PUSHDATA1", bbCat([]byte{0x51, 0x4c, 0x21}, k[0], []byte{0x51, 0xae}), false},
		{"key in PUSHDATA2", bbCat([]byte{0x51, 0x4d, 0x21, 0x00}, k[0], []byte{0x51, 0xae}), false},
		{"key in PUSHDATA4", bbCat([]byte{0x51, 0x4e, 0x21, 0, 0, 0}, k[0], []byte{0x51, 0xae}), false},
		{"PUSHDATA1 key among direct pushes", bbCat([]byte{0x52}, p(k[0]), []byte{0x4c, 0x21}, k[1], []byte{0x52, 0xae}), false},
		{"1 OP_SWAP 1 CHECKMULTISIG", []byte{0x51, 0x7c, 0x51, 0xae}, false},
		{"OP_1 in key slot", []byte{0x51, 0x51, 0x51, 0xae}, false},
		{"OP_0 in key slot", []byte{0x51, 0x00, 0x51, 0xae}, false},
		{"32-byte key", bbCat([]byte{0x51, 0x20}, x, []byte{0x51, 0xae}), false},
		{"uncompressed key", bbCat([]byte{0x51, 0x41}, bbUncompressed(privs[0]), []byte{0x51, 0xae}), false},
		{"hybrid key", bbCat([]byte{0x51, 0x41}, bbHybrid(privs[0]), []byte{0x51, 0xae}), false},
		{"33-byte key with prefix 04", bbCat([]byte{0x51, 0x21, 0x04}, x, []byte{0x51, 0xae}), false},
		{"33-byte key with prefix 05", bbCat([]byte{0x51, 0x21, 0x05}, x, []byte{0x51, 0xae}), false},
		{"33-byte key with prefix 00", bbCat([]byte{0x51, 0x21, 0x00}, x, []byte{0x51, 0xae}), false},
		{"33-byte key with prefix 06", bbCat([]byte{0x51, 0x21, 0x06}, x, []byte{0x51, 0xae}), false},
		{"02 key whose x is not on the curve", bbCat([]byte{0x51, 0x21}, bbNotOnCurveX(t), []byte{0x51, 0xae}), false},
		{"02 key whose x >= field prime", bbCat([]byte{0x51, 0x21, 0x02}, fieldP, []byte{0x51, 0xae}), false},
		{"duplicate key 2-of-2", bbCat([]byte{0x52}, p(k[0]), p(k[0]), []byte{0x52, 0xae}), false},
		{"duplicate key among three", bbCat([]byte{0x52}, p(k[0]), p(k[1]), p(k[0]), []byte{0x53, 0xae}), false},
		{"trailing OP_NOP", bbCat(tpl23, []byte{0x61}), false},
		{"trailing 0x00", bbCat(tpl23, []byte{0x00}), false},
		{"trailing OP_CHECKMULTISIG", bbCat(tpl23, []byte{0xae}), false},
		{"trailing key push", bbCat(tpl23, p(k[5])), false},
		{"leading OP_NOP", bbCat([]byte{0x61}, tpl23), false},
		{"leading OP_0", bbCat([]byte{0x00}, tpl23), false},
		{"OP_CHECKMULTISIGVERIFY", bbCat(tpl23[:len(tpl23)-1], []byte{0xaf}), false},
		{"OP_CHECKSIG instead", bbCat(tpl23[:len(tpl23)-1], []byte{0xac}), false},
		{"missing OP_CHECKMULTISIG", tpl23[:len(tpl23)-1], false},
		{"missing n and OP_CHECKMULTISIG", tpl23[:len(tpl23)-2], false},
		{"junk push in key slot (1 <5B> <pk> 2)", bbCat([]byte{0x51, 0x05, 1, 2, 3, 4, 5}, p(k[0]), []byte{0x52, 0xae}), false},
		{"junk push after key (1 <pk> <5B> 2)", bbCat([]byte{0x51}, p(k[0]), []byte{0x05, 1, 2, 3, 4, 5}, []byte{0x52, 0xae}), false},
		{"truncated inside a key", tpl23[:20], false},
		{"key push of 0x21 with 32 bytes left", bbCat([]byte{0x51, 0x21}, k[0][:32], []byte{0x51, 0xae}), false},
		{"key-like push after n", bbCat([]byte{0x51}, p(k[0]), []byte{0x51}, p(k[1]), []byte{0xae}), false},
		{"520-byte script (15-key template + 7 OP_NOP)", bbCat(tpl15, nops(7)), false},
		{"521-byte script (15-key template + 8 OP_NOP)", bbCat(tpl15, nops(8)), false},
		{"OP_TRUE", []byte{0x51}, false},
	}
}

func TestBlackboxTemplateRules(t *testing.T) {
	bad := bbBadScripts(t)
	for _, c := range bad {
		if c.name == "520-byte script (15-key template + 7 OP_NOP)" && len(c.script) != 520 {
			t.Fatalf("fixture: %s is %d bytes", c.name, len(c.script))
		}
		if c.name == "521-byte script (15-key template + 8 OP_NOP)" && len(c.script) != 521 {
			t.Fatalf("fixture: %s is %d bytes", c.name, len(c.script))
		}
		t.Run(c.name, func(t *testing.T) {
			tpl, err := multisig.ParseTemplate(c.script)
			bbWant(t, "ParseTemplate", err, multisig.ErrTemplateInvalid)
			if tpl != nil && err == nil {
				t.Errorf("ParseTemplate accepted: M=%d N=%d", tpl.M, tpl.N())
			}
			if c.tooMany && !errors.Is(err, multisig.ErrTooManyKeys) {
				t.Errorf("ParseTemplate: got %q, want it to wrap ErrTooManyKeys too", err)
			}
			for _, typ := range bbTypes {
				addr, _ := bbWrap(t, typ, c.script, bbMain)
				_, err := multisig.NewRequest(multisig.RequestParams{Address: addr, ScriptType: typ, Script: c.script, Message: "m", TxVersion: 0, Net: bbMain})
				bbWant(t, "NewRequest "+string(typ), err, multisig.ErrTemplateInvalid)
				_, err = multisig.AddressFromScript(typ, c.script, bbMain)
				bbWant(t, "AddressFromScript "+string(typ), err, multisig.ErrTemplateInvalid)
				_, err = multisig.BindAddress(addr, typ, c.script, bbMain)
				bbWant(t, "BindAddress "+string(typ), err)
			}
		})
	}

	t.Run("valid templates", func(t *testing.T) {
		k := bbPubs(bbKeyPrivs("tpl-ok", 15))
		for _, mn := range [][2]int{{1, 1}, {1, 2}, {2, 2}, {1, 15}, {8, 15}, {15, 15}} {
			s := bbTemplate(mn[0], k[:mn[1]])
			tpl, err := multisig.ParseTemplate(s)
			if err != nil {
				t.Errorf("%d-of-%d: %v", mn[0], mn[1], err)
				continue
			}
			if tpl.M != mn[0] || tpl.N() != mn[1] || !reflect.DeepEqual(tpl.Keys, k[:mn[1]]) {
				t.Errorf("%d-of-%d: parsed M=%d N=%d", mn[0], mn[1], tpl.M, tpl.N())
			}
			if b, err := multisig.BuildScript(mn[0], k[:mn[1]]); err != nil || !bytes.Equal(b, s) {
				t.Errorf("%d-of-%d: BuildScript = %x, %v", mn[0], mn[1], b, err)
			}
			for _, typ := range bbTypes {
				if _, err := multisig.AddressFromScript(typ, s, bbMain); err != nil {
					t.Errorf("%d-of-%d %s: AddressFromScript: %v", mn[0], mn[1], typ, err)
				}
			}
		}
		if len(bbTemplate(15, k)) != 513 {
			t.Errorf("15-key template is %d bytes", len(bbTemplate(15, k)))
		}
	})

	t.Run("BuildScript refuses", func(t *testing.T) {
		privs := bbKeyPrivs("tpl-build", 16)
		k := bbPubs(privs)
		cases := []struct {
			name    string
			m       int
			keys    [][]byte
			tooMany bool
		}{
			{"m=0", 0, k[:2], false},
			{"m<0", -1, k[:2], false},
			{"m>n", 3, k[:2], false},
			{"no keys", 1, nil, false},
			{"16 keys", 1, k[:16], true},
			{"16-of-16", 16, k[:16], true},
			{"duplicate", 2, [][]byte{k[0], k[0]}, false},
			{"uncompressed", 1, [][]byte{bbUncompressed(privs[0])}, false},
			{"hybrid", 1, [][]byte{bbHybrid(privs[0])}, false},
			{"32 bytes", 1, [][]byte{k[0][1:]}, false},
			{"off curve", 1, [][]byte{bbNotOnCurveX(t)}, false},
			{"empty key", 1, [][]byte{{}}, false},
		}
		for _, c := range cases {
			s, err := multisig.BuildScript(c.m, c.keys)
			bbWant(t, "BuildScript "+c.name, err, multisig.ErrTemplateInvalid, multisig.ErrTooManyKeys)
			if err == nil {
				t.Errorf("BuildScript %s returned %x", c.name, s)
			}
			if c.tooMany && !errors.Is(err, multisig.ErrTooManyKeys) {
				t.Errorf("BuildScript %s: %q should wrap ErrTooManyKeys", c.name, err)
			}
		}
	})

	t.Run("SortedKeys", func(t *testing.T) {
		k := bbPubs(bbKeyPrivs("tpl-sort", 6))
		in := [][]byte{k[3], k[0], k[5], k[1], k[4], k[2]}
		before := make([][]byte, len(in))
		copy(before, in)
		out := multisig.SortedKeys(in)
		if !reflect.DeepEqual(in, before) {
			t.Errorf("SortedKeys modified its input order")
		}
		for i := 1; i < len(out); i++ {
			if bytes.Compare(out[i-1], out[i]) >= 0 {
				t.Errorf("SortedKeys output not lexicographic at %d", i)
			}
		}
		if len(out) != len(in) {
			t.Errorf("SortedKeys changed the number of keys")
		}
	})
}

// ---------------------------------------------------------------- address binding

func TestBlackboxAddressBinding(t *testing.T) {
	for _, typ := range bbTypes {
		x := bbNew(t, typ, 2, 3, true, "bind-x", 0)
		y := bbNew(t, typ, 2, 3, true, "bind-y", 0)

		_, err := multisig.NewRequest(multisig.RequestParams{Address: y.addr, ScriptType: typ, Script: x.script, Message: x.msg, TxVersion: 0, Net: bbMain})
		bbWant(t, string(typ)+" NewRequest other script's address", err, multisig.ErrAddressMismatch)
		_, err = multisig.BindAddress(y.addr, typ, x.script, bbMain)
		bbWant(t, string(typ)+" BindAddress other script's address", err, multisig.ErrAddressMismatch)

		for _, wrapAs := range bbTypes {
			if wrapAs == typ {
				continue
			}
			other := x.withType(t, wrapAs)
			_, err := multisig.NewRequest(multisig.RequestParams{Address: other.addr, ScriptType: typ, Script: x.script, Message: x.msg, TxVersion: 0, Net: bbMain})
			bbWant(t, fmt.Sprintf("%s script declared but address is %s", typ, wrapAs), err, multisig.ErrAddressMismatch)
			_, err = multisig.BindAddress(other.addr, typ, x.script, bbMain)
			bbWant(t, fmt.Sprintf("BindAddress %s declared, %s address", typ, wrapAs), err, multisig.ErrAddressMismatch)
		}

		// Network is a parameter.
		for _, net := range []*chaincfg.Params{&chaincfg.TestNet3Params, &chaincfg.RegressionNetParams, &chaincfg.SigNetParams} {
			xn := bbNewNet(t, typ, 2, 3, true, "bind-net", 0, net)
			a, err := multisig.AddressFromScript(typ, xn.script, net)
			if err != nil || a.EncodeAddress() != xn.addr {
				t.Errorf("%s %s: AddressFromScript = %v, %v; want %s", typ, net.Name, a, err, xn.addr)
			}
			req := xn.request(t)
			if !bytes.Equal(req.SigHash(), xn.digest(t)) {
				t.Errorf("%s %s: SigHash differs", typ, net.Name)
			}
			if _, err := req.CheckPartialSignature(xn.keys[1], xn.sig(t, 1)); err != nil {
				t.Errorf("%s %s: CheckPartialSignature: %v", typ, net.Name, err)
			}
			full := xn.full(t, 0, 1)
			if _, err := multisig.VerifyFull(xn.addr, xn.msg, full, net); err != nil {
				t.Errorf("%s %s: VerifyFull: %v", typ, net.Name, err)
			}
			_, err = multisig.VerifyFull(xn.addr, xn.msg, full, bbMain)
			bbWant(t, fmt.Sprintf("%s %s address verified with mainnet params", typ, net.Name), err)
			_, err = multisig.NewRequest(multisig.RequestParams{Address: xn.addr, ScriptType: typ, Script: xn.script, Message: xn.msg, Net: bbMain})
			bbWant(t, fmt.Sprintf("%s %s address in a mainnet request", typ, net.Name), err, multisig.ErrAddressMismatch)
			_, err = multisig.NewRequest(multisig.RequestParams{Address: x.addr, ScriptType: typ, Script: x.script, Message: x.msg, Net: net})
			bbWant(t, fmt.Sprintf("%s mainnet address in a %s request", typ, net.Name), err, multisig.ErrAddressMismatch)
			_, err = multisig.VerifyFull(x.addr, x.msg, x.full(t, 0, 1), net)
			bbWant(t, fmt.Sprintf("%s mainnet full verified with %s params", typ, net.Name), err)
		}

		// Unsupported script types.
		for _, bogus := range []multisig.ScriptType{"", "p2tr", "P2WSH", "p2wpkh", "p2sh-p2wpkh", "p2wsh "} {
			_, err := multisig.NewRequest(multisig.RequestParams{Address: x.addr, ScriptType: bogus, Script: x.script, Message: x.msg, Net: bbMain})
			if bogus == "p2tr" {
				// p2tr is a type now; this script is not its multi_a leaf.
				bbWant(t, fmt.Sprintf("NewRequest type %q", bogus), err, multisig.ErrTemplateInvalid)
			} else {
				bbWant(t, fmt.Sprintf("NewRequest type %q", bogus), err, multisig.ErrUnsupportedScriptType)
			}
			_, err = multisig.AddressFromScript(bogus, x.script, bbMain)
			bbWant(t, fmt.Sprintf("AddressFromScript type %q", bogus), err, multisig.ErrUnsupportedScriptType)
			_, err = multisig.BindAddress(x.addr, bogus, x.script, bbMain)
			bbWant(t, fmt.Sprintf("BindAddress type %q", bogus), err, multisig.ErrUnsupportedScriptType)
		}
	}

	// Address spelling (plan §5.5: standard spelling only).
	x := bbNew(t, multisig.P2WSH, 2, 3, true, "bind-x", 0)
	for name, a := range map[string]string{
		"upper-case bech32": strings.ToUpper(x.addr),
		"mixed-case bech32": strings.ToUpper(x.addr[:4]) + x.addr[4:],
		"leading space":     " " + x.addr,
		"trailing newline":  x.addr + "\n",
		"garbage":           "not-an-address",
		"empty":             "",
	} {
		_, err := multisig.NewRequest(multisig.RequestParams{Address: a, ScriptType: multisig.P2WSH, Script: x.script, Message: x.msg, Net: bbMain})
		bbWant(t, "NewRequest "+name, err, multisig.ErrAddressMismatch, multisig.ErrUnsupportedScriptType)
		_, err = multisig.BindAddress(a, multisig.P2WSH, x.script, bbMain)
		bbWant(t, "BindAddress "+name, err, multisig.ErrAddressMismatch, multisig.ErrUnsupportedScriptType)
		_, err = multisig.VerifyFull(a, x.msg, x.full(t, 0, 1), bbMain)
		bbWant(t, "VerifyFull "+name, err)
	}

	// Addresses of other kinds.
	k := bbPriv("bind-single")
	pkh := btcutil.Hash160(bbPub(k))
	wpkh, _ := btcutil.NewAddressWitnessPubKeyHash(pkh, bbMain)
	p2pkh, _ := btcutil.NewAddressPubKeyHash(pkh, bbMain)
	tr, _ := btcutil.NewAddressTaproot(bbPub(k)[1:], bbMain)
	for _, a := range []btcutil.Address{wpkh, p2pkh, tr} {
		for _, typ := range bbTypes {
			_, err := multisig.NewRequest(multisig.RequestParams{Address: a.EncodeAddress(), ScriptType: typ, Script: x.script, Message: x.msg, Net: bbMain})
			bbWant(t, fmt.Sprintf("NewRequest %T as %s", a, typ), err, multisig.ErrAddressMismatch, multisig.ErrUnsupportedScriptType)
		}
		_, err := multisig.VerifyFull(a.EncodeAddress(), x.msg, x.full(t, 0, 1), bbMain)
		if _, ok := a.(*btcutil.AddressTaproot); ok {
			// SPEC-AMBIGUITY: not in the taproot spec's list of tests to
			// change (§3.9). A bc1p address is now read (§3.4 step 1), so
			// a full signature made for another address fails where the
			// to_sign does not spend this address's to_spend (step 2).
			bbWant(t, fmt.Sprintf("VerifyFull %T", a), err, multisig.ErrSignatureInvalid)
			continue
		}
		bbWant(t, fmt.Sprintf("VerifyFull %T", a), err, multisig.ErrUnsupportedScriptType, multisig.ErrAddressMismatch)
	}

	// TxVersion must be 0 or 2.
	for _, v := range []int32{1, 3, -1, 0x7fffffff} {
		p := x.params()
		p.TxVersion = v
		_, err := multisig.NewRequest(p)
		bbWant(t, fmt.Sprintf("NewRequest TxVersion %d", v), err)
	}
}

// bbSha is a tiny helper for tests that need a different script hash.
func bbSha(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
