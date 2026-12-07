package multisig_test

// Black-box tests of bc1p multisig full signatures: assembling, the witness
// slot order, VerifyFull's P2TR branch and its fixed order of checks
// (taproot multisig spec §2.7, §3.3, §3.4; test list §5.1 B-21 to B-31).

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/multisig"
)

// trGoldenPrivs derives, from the golden seeds, the private key of each
// script position of a golden request (matched by master fingerprint).
func trGoldenPrivs(t testing.TB, r *trGRequest) []*btcec.PrivateKey {
	t.Helper()
	byFP := map[string]int{}
	for i := 0; i < 15; i++ {
		pub, err := trSigner(t, i).ECPubKey()
		if err != nil {
			t.Fatal(err)
		}
		byFP[trHex(btcutil.Hash160(pub.SerializeCompressed())[:4])] = i
	}
	var out []*btcec.PrivateKey
	for _, s := range r.Signers {
		i, ok := byFP[s.Fingerprint]
		if !ok {
			t.Fatalf("%s: signer %d has no golden seed", r.ID, s.KeyIndex)
		}
		var steps []uint32
		for _, p := range strings.Split(strings.TrimPrefix(s.Path, "m/"), "/") {
			var v uint32
			h := strings.HasSuffix(p, "'")
			fmt.Sscanf(strings.TrimSuffix(p, "'"), "%d", &v)
			if h {
				v += trH
			}
			steps = append(steps, v)
		}
		priv := trPrivOf(t, trDerive(t, trSigner(t, i), steps...))
		if trHex(schnorr.SerializePubKey(priv.PubKey())) != s.PubKey {
			t.Fatalf("%s: derived key %d is not the golden key", r.ID, s.KeyIndex)
		}
		out = append(out, priv)
	}
	return out
}

// trGFix is a golden request as a fixture: its keys, leaf, control block,
// and the private keys.
func trGoldenFix(t testing.TB, id string) (*trFix, *trGRequest) {
	t.Helper()
	g := trLoadGolden(t)
	r := g.request(t, id)
	f := &trFix{msg: r.Plaintext, version: r.TxVersion, net: bbMain}
	f.privs = trGoldenPrivs(t, r)
	for _, p := range f.privs {
		f.keys = append(f.keys, schnorr.SerializePubKey(p.PubKey()))
	}
	f.leaf = bbHex(t, r.ScriptHex)
	m, _, ok := trParseLeaf(f.leaf)
	if !ok {
		t.Fatal("golden leaf")
	}
	f.m = m
	f.ik = bbHex(t, r.InternalKeyHex)
	f.commit = trBtcdCommit(t, f.ik, f.leaf, bbMain)
	if f.commit.address != r.Address || trHex(f.commit.controlBlock) != r.ControlBlockHex {
		t.Fatal("golden commitment")
	}
	f.toSpendT = bbToSpend(f.msg, f.commit.pkScript)
	return f, r
}

func trFirstM(m int) []int {
	out := make([]int, m)
	for i := range out {
		out[i] = i
	}
	return out
}

// ---------------------------------------------------------------- B-21, B-30

// B-21: Assemble of the first m 64-byte signatures is the golden full, of
// the 65-byte ones full_all; both verify with ScriptType P2TR, M, N,
// ValidSignatures m and KeyIndices ascending, and btcd's engine accepts
// them on its own. B-30: KeyIndices are the keys that actually signed.
func TestTaprootGoldenFull(t *testing.T) {
	g := trLoadGolden(t)
	for i := range g.Requests {
		r := &g.Requests[i]
		id := "B-21 " + r.ID
		req := trGoldenRequest(t, r)
		m, n := req.M(), req.N()
		pick := func(set []trGSig) map[int][]byte {
			out := map[int][]byte{}
			for _, s := range set[:m] {
				out[s.KeyIndex] = bbHex(t, s.SignatureHex)
			}
			return out
		}
		for _, c := range []struct {
			name string
			sigs map[int][]byte
			want string
		}{{"64-byte", pick(r.PartialSigsDefault), r.Full}, {"65-byte", pick(r.PartialSigsAll), r.FullAll}} {
			full, err := req.Assemble(c.sigs)
			if err != nil {
				t.Errorf("%s %s: Assemble: %v", id, c.name, err)
				continue
			}
			if full != c.want {
				t.Errorf("%s %s: Assemble differs from the golden full signature", id, c.name)
			}
			tx := trDecode(t, c.want)
			want := trSlots(n, c.sigs, bbHex(t, r.ScriptHex), bbHex(t, r.ControlBlockHex))
			if !reflect.DeepEqual(tx.TxIn[0].Witness, want) || len(tx.TxIn[0].SignatureScript) != 0 {
				t.Errorf("%s %s: the witness is not [slot n-1, ..., slot 0, leaf, control block]", id, c.name)
			}
			if err := trEngine(t, tx, bbHex(t, r.ScriptPubKeyHex)); err != nil {
				t.Fatalf("%s %s: btcd's engine refuses the golden full signature: %v", id, c.name, err)
			}
			for _, verify := range []func() (multisig.FullResult, error){
				func() (multisig.FullResult, error) {
					return multisig.VerifyFull(r.Address, r.Plaintext, c.want, bbMain)
				},
				func() (multisig.FullResult, error) { return req.VerifyFull(c.want) },
			} {
				res, err := verify()
				if err != nil {
					t.Errorf("%s %s: VerifyFull: %v", id, c.name, err)
					continue
				}
				if res.ScriptType != multisig.P2TR || res.M != m || res.N != n || res.ValidSignatures != m ||
					fmt.Sprint(res.KeyIndices) != fmt.Sprint(trFirstM(m)) || res.TxVersion != r.TxVersion {
					t.Errorf("%s %s: result %+v", id, c.name, res)
				}
			}
		}
	}
}

// B-30: a full signature of any m keys reports exactly those keys, as the
// engine sees them.
func TestTaprootKeyIndicesAreTheSigners(t *testing.T) {
	f, r := trGoldenFix(t, "r-tr-3of5-multi-v0-single")
	for _, pick := range [][]int{{0, 1, 2}, {2, 3, 4}, {0, 2, 4}, {1, 3, 4}} {
		full := f.full(t, pick...)
		if err := trEngine(t, trDecode(t, full), f.commit.pkScript); err != nil {
			t.Fatalf("B-30 %v: the engine refuses: %v", pick, err)
		}
		res, err := multisig.VerifyFull(r.Address, r.Plaintext, full, bbMain)
		if err != nil || fmt.Sprint(res.KeyIndices) != fmt.Sprint(pick) || res.ValidSignatures != 3 {
			t.Errorf("B-30 %v: KeyIndices %v valid %d, %v", pick, res.KeyIndices, res.ValidSignatures, err)
		}
		req := trGoldenRequest(t, r)
		sigs := f.sigs(t, pick...)
		got, err := req.Assemble(sigs)
		if err != nil || got != full {
			t.Errorf("B-30 %v: Assemble %v; differs from the witness of spec §2.7", pick, err)
		}
	}
}

// ---------------------------------------------------------------- B-22, B-23

// B-22: 64- and 65-byte signatures mix in one full signature.
func TestTaprootMixedSignatureLengths(t *testing.T) {
	f, r := trGoldenFix(t, "r-tr-2of3-nums-v0-single")
	req := trGoldenRequest(t, r)
	sigs := map[int][]byte{0: f.sigs(t, 0)[0], 2: f.sigOver(t, f.toSign(), txscript.SigHashAll, 2)[2]}
	if len(sigs[0]) != 64 || len(sigs[2]) != 65 {
		t.Fatal("fixture")
	}
	full, err := req.Assemble(sigs)
	if err != nil {
		t.Fatalf("B-22 Assemble: %v", err)
	}
	res, err := multisig.VerifyFull(r.Address, r.Plaintext, full, bbMain)
	if err != nil || fmt.Sprint(res.KeyIndices) != "[0 2]" {
		t.Errorf("B-22 VerifyFull: %v %+v", err, res)
	}
	if err := trEngine(t, trDecode(t, full), f.commit.pkScript); err != nil {
		t.Errorf("B-22: the engine refuses: %v", err)
	}
}

// B-23: AssembleAnyCombination drops a stored signature that no longer
// passes and assembles from the others; with too few left it fails.
func TestTaprootAssembleAnyCombination(t *testing.T) {
	f, r := trGoldenFix(t, "r-tr-2of3-nums-v0-single")
	req := trGoldenRequest(t, r)
	good := f.sigs(t, 0, 1, 2)
	// Key 1's signature over another plaintext of the same address.
	f2 := *f
	f2.msg = "another plaintext"
	f2.toSpendT = bbToSpend(f2.msg, f.commit.pkScript)
	bad := f2.sigs(t, 1)[1]

	res, err := req.AssembleAnyCombination(map[int][]byte{0: good[0], 1: bad, 2: good[2]})
	if err != nil {
		t.Fatalf("B-23: %v", err)
	}
	if !(res.Tries > 1 || (len(res.Dropped) == 1 && res.Dropped[0] == 1)) {
		t.Errorf("B-23: tries %d dropped %v; the bad signature must be dropped or tried around", res.Tries, res.Dropped)
	}
	if fmt.Sprint(res.KeyIndices) != "[0 2]" {
		t.Errorf("B-23: used %v, want [0 2]", res.KeyIndices)
	}
	if _, err := req.VerifyFull(res.Full); err != nil {
		t.Errorf("B-23: the result does not verify: %v", err)
	}
	_, err = req.AssembleAnyCombination(map[int][]byte{0: good[0], 1: bad})
	bbWant(t, "B-23 two stored, one bad", err, multisig.ErrNotEnoughSignatures)

	// Assemble: too few, or an index outside the leaf.
	_, err = req.Assemble(map[int][]byte{0: good[0]})
	bbWant(t, "B-23 Assemble one of two", err, multisig.ErrNotEnoughSignatures)
	_, err = req.Assemble(map[int][]byte{0: good[0], 3: good[1]})
	bbWant(t, "B-23 Assemble index 3 of 3 keys", err, multisig.ErrKeyNotInScript)
	// More than m stored: the m lowest indices are used.
	full, err := req.Assemble(good)
	if err != nil {
		t.Fatalf("B-23 Assemble three: %v", err)
	}
	res2, err := req.VerifyFull(full)
	if err != nil || fmt.Sprint(res2.KeyIndices) != "[0 1]" {
		t.Errorf("B-23 Assemble three: used %v, %v; want the lowest two", res2.KeyIndices, err)
	}
}

// B-23: at submit every stored signature is checked again, against the key
// it is stored under, before the engine sees any. One that does not verify
// there is dropped and reported, and the first combination of the others
// is accepted: one try. Had it been handed to the engine and tried around
// (more than one try, nothing dropped), the check would have been skipped.
func TestTaprootAssembleAnyCombinationDropsStoredSignaturesThatDoNotVerify(t *testing.T) {
	f, r := trGoldenFix(t, "r-tr-2of3-nums-v0-single")
	req := trGoldenRequest(t, r)
	short := f.sigs(t, 0, 1, 2)
	long := f.sigOver(t, f.toSign(), txscript.SigHashAll, 0, 1, 2)
	other := *f
	other.msg = "another plaintext"
	other.toSpendT = bbToSpend(other.msg, f.commit.pkScript)
	bad := map[string][]byte{
		"key 1's signature over another plaintext":              other.sigs(t, 1)[1],
		"key 1's 65-byte signature over another plaintext":      other.sigOver(t, other.toSign(), txscript.SigHashAll, 1)[1],
		"key 0's signature stored under key 1":                  short[0],
		"key 1's 64-byte signature with 0x01 added":             append(append([]byte(nil), short[1]...), 0x01),
		"key 1's 65-byte signature without its 0x01":            long[1][:64],
		"key 1's signature over the 6a00 to_sign (Trezor)":      f.sigOver(t, bbToSign(f.toSpendT, f.version, []byte{txscript.OP_RETURN, 0x00}), txscript.SigHashDefault, 1)[1],
		"key 1's signature over the to_sign of version 2":       f.sigOver(t, bbToSign(f.toSpendT, 2, []byte{txscript.OP_RETURN}), txscript.SigHashDefault, 1)[1],
		"key 1's signature with its last byte changed":          trFlip(short[1], 63, 0x01),
		"key 1's 65-byte signature with its first byte changed": trFlip(long[1], 0, 0x01),
	}
	for name, sig := range bad {
		for form, good := range map[string]map[int][]byte{"64-byte": short, "65-byte": long} {
			if _, err := req.CheckPartialSignature(f.keys[1], sig); err == nil {
				t.Fatalf("%s: the upload check accepts it; the case checks nothing", name)
			}
			res, err := req.AssembleAnyCombination(map[int][]byte{0: good[0], 1: sig, 2: good[2]})
			if err != nil {
				t.Fatalf("B-23 %s, %s others: %v", name, form, err)
			}
			if fmt.Sprint(res.Dropped) != "[1]" || res.Tries != 1 || fmt.Sprint(res.KeyIndices) != "[0 2]" {
				t.Errorf("B-23 %s, %s others: dropped %v after %d tries, used %v; want key 1 dropped, one try, keys 0 and 2",
					name, form, res.Dropped, res.Tries, res.KeyIndices)
			}
			if _, err := req.VerifyFull(res.Full); err != nil {
				t.Errorf("B-23 %s, %s others: the result does not verify: %v", name, form, err)
			}
		}
	}
}

// ---------------------------------------------------------------- B-24

// trMutate decodes full, applies mod, and encodes it again.
func trMutate(t testing.TB, full string, mod func(tx *wire.MsgTx)) string {
	t.Helper()
	tx := trDecode(t, full)
	mod(tx)
	return bbEncode(t, tx)
}

// B-24: VerifyFull's P2TR checks in the order of spec §3.4, each case one
// change to the golden full signature (2-of-3, H, version 0). Cases that
// change what is signed are signed again with the golden keys.
func TestTaprootVerifyFullRefusals(t *testing.T) {
	f, r := trGoldenFix(t, "r-tr-2of3-nums-v0-single")
	full := r.Full
	n := 3
	if _, err := multisig.VerifyFull(r.Address, r.Plaintext, full, bbMain); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	w := trDecode(t, full).TxIn[0].Witness
	leaf, cb := w[n], w[n+1]
	wsh := bbNew(t, multisig.P2WSH, 1, 1, true, "tr-b24", 0)
	setW := func(items ...[]byte) func(tx *wire.MsgTx) {
		return func(tx *wire.MsgTx) {
			var nw wire.TxWitness
			for _, it := range items {
				nw = append(nw, append([]byte{}, it...))
			}
			tx.TxIn[0].Witness = nw
		}
	}
	slot := func(j int) []byte { return w[j] }
	sig0, sig1 := w[2], w[1] // key 0 is in the last slot, key 1 before it
	if len(w[0]) != 0 || len(sig0) != 64 || len(sig1) != 64 {
		t.Fatal("golden witness layout")
	}
	sig2 := f.sigs(t, 2)[2]

	cases := []struct {
		name string
		mod  func(tx *wire.MsgTx)
		want error
	}{
		{"scriptSig not empty", func(tx *wire.MsgTx) { tx.TxIn[0].SignatureScript = []byte{txscript.OP_0} }, multisig.ErrMalformedSignature},
		{"witness of 2 items", setW(leaf, cb), multisig.ErrMalformedSignature},
		{"witness of 1 item (key path)", setW(sig0), multisig.ErrMalformedSignature},
		{"empty witness", setW(), multisig.ErrMalformedSignature},
		{"annex appended", setW(slot(0), slot(1), slot(2), leaf, cb, []byte{0x50, 0x01, 0x02}), multisig.ErrMalformedSignature},
		{"33-byte annex appended", setW(slot(0), slot(1), slot(2), leaf, cb, trCat([]byte{0x50}, bytes.Repeat([]byte{7}, 32))), multisig.ErrMalformedSignature},
		{"control block of 65 bytes", setW(slot(0), slot(1), slot(2), leaf, trCat(cb, bytes.Repeat([]byte{0x11}, 32))), multisig.ErrMalformedSignature},
		{"control block of 32 bytes", setW(slot(0), slot(1), slot(2), leaf, cb[:32]), multisig.ErrMalformedSignature},
		{"control block of 34 bytes", setW(slot(0), slot(1), slot(2), leaf, trCat(cb, []byte{0})), multisig.ErrMalformedSignature},
		{"leaf version 0xc2", setW(slot(0), slot(1), slot(2), leaf, trFlip(cb, 0, 0x02)), multisig.ErrMalformedSignature},
		{"leaf version 0x40", setW(slot(0), slot(1), slot(2), leaf, trFlip(cb, 0, 0x80)), multisig.ErrMalformedSignature},
		{"internal key all ff", setW(slot(0), slot(1), slot(2), leaf, trCat(cb[:1], bytes.Repeat([]byte{0xff}, 32))), multisig.ErrMalformedSignature},
		{"internal key without lift_x", setW(slot(0), slot(1), slot(2), leaf, trCat(cb[:1], trNoLiftX(t))), multisig.ErrMalformedSignature},
		{"leaf replaced by a bc1q template", setW(slot(0), slot(1), slot(2), wsh.script, cb), multisig.ErrTemplateInvalid},
		{"leaf with a trailing byte", setW(slot(0), slot(1), slot(2), trCat(leaf, []byte{0}), cb), multisig.ErrTemplateInvalid},
		{"one slot fewer", setW(slot(1), slot(2), leaf, cb), multisig.ErrMalformedSignature},
		{"one slot more", setW([]byte{}, slot(0), slot(1), slot(2), leaf, cb), multisig.ErrMalformedSignature},
		{"parity flipped", setW(slot(0), slot(1), slot(2), leaf, trFlip(cb, 0, 0x01)), multisig.ErrAddressMismatch},
		{"another internal key", setW(slot(0), slot(1), slot(2), leaf, trCat(cb[:1], trXOnlyOf(t, trNeuter(t, trAccount(t, 9))))), multisig.ErrAddressMismatch},
		{"another valid leaf (3-of-3 of the same keys)", setW(slot(0), slot(1), slot(2), trLeaf(3, f.keys), cb), multisig.ErrAddressMismatch},
		{"a 63-byte slot", setW(slot(0), sig1[:63], slot(2), leaf, cb), multisig.ErrSignatureNotStrict},
		{"a 66-byte slot", setW(slot(0), trCat(sig1, []byte{1, 1}), slot(2), leaf, cb), multisig.ErrSignatureNotStrict},
		{"a 65-byte slot ending 0x00", setW(slot(0), trCat(sig1, []byte{0x00}), slot(2), leaf, cb), multisig.ErrSignatureNotStrict},
		{"a 65-byte slot ending 0x02", setW(slot(0), trCat(sig1, []byte{0x02}), slot(2), leaf, cb), multisig.ErrSignatureNotStrict},
		{"a 65-byte slot ending 0x81", setW(slot(0), trCat(sig1, []byte{0x81}), slot(2), leaf, cb), multisig.ErrSignatureNotStrict},
		{"m-1 signatures", setW(slot(0), []byte{}, slot(2), leaf, cb), multisig.ErrNotEnoughSignatures},
		{"no signatures", setW([]byte{}, []byte{}, []byte{}, leaf, cb), multisig.ErrNotEnoughSignatures},
		{"m+1 valid signatures", setW(sig2, slot(1), slot(2), leaf, cb), multisig.ErrMalformedSignature},
		{"two signatures swapped", setW(slot(0), sig0, sig1, leaf, cb), multisig.ErrSignatureInvalid},
		{"a signature moved to the empty slot", setW(sig1, []byte{}, slot(2), leaf, cb), multisig.ErrSignatureInvalid},
		{"a 64-byte signature with 0x01 added (B-31)", setW(slot(0), trCat(sig1, []byte{0x01}), slot(2), leaf, cb), multisig.ErrSignatureInvalid},
		{"one signature's bit flipped", setW(slot(0), trFlip(sig1, 40, 0x01), slot(2), leaf, cb), multisig.ErrSignatureInvalid},
		// The order of spec §3.4 where two things are wrong at once.
		{"order: control block 65 bytes and a bc1q leaf", setW(slot(0), slot(1), slot(2), wsh.script, trCat(cb, bytes.Repeat([]byte{0x11}, 32))), multisig.ErrMalformedSignature},
		{"order: leaf version and a bc1q leaf", setW(slot(0), slot(1), slot(2), wsh.script, trFlip(cb, 0, 0x02)), multisig.ErrMalformedSignature},
		{"order: a bc1q leaf and one slot fewer", setW(slot(1), slot(2), wsh.script, cb), multisig.ErrTemplateInvalid},
		{"order: parity flipped and a 63-byte slot", setW(slot(0), sig1[:63], slot(2), leaf, trFlip(cb, 0, 0x01)), multisig.ErrAddressMismatch},
		{"order: a 63-byte slot and m-1 signatures", setW([]byte{}, sig1[:63], []byte{}, leaf, cb), multisig.ErrSignatureNotStrict},
		{"order: m+1 signatures, one of them invalid", setW(trFlip(sig2, 40, 1), slot(1), slot(2), leaf, cb), multisig.ErrMalformedSignature},
		{"order: m-1 signatures, one of them invalid", setW([]byte{}, trFlip(sig1, 40, 1), []byte{}, leaf, cb), multisig.ErrNotEnoughSignatures},
		{"order: swapped signatures and an OP_RETURN OP_0 output", func(tx *wire.MsgTx) {
			setW(slot(0), sig0, sig1, leaf, cb)(tx)
			tx.TxOut[0].PkScript = []byte{txscript.OP_RETURN, txscript.OP_0}
		}, multisig.ErrSignatureInvalid},
		{"order: nLockTime 1 under the old signatures", func(tx *wire.MsgTx) { tx.LockTime = 1 }, multisig.ErrSignatureInvalid},
	}
	for _, c := range cases {
		bad := trMutate(t, full, c.mod)
		_, err := multisig.VerifyFull(r.Address, r.Plaintext, bad, bbMain)
		bbWant(t, "B-24 "+c.name, err, c.want)
		if c.want != multisig.ErrTemplateInvalid && bbErrIs(err, multisig.ErrTemplateInvalid) {
			t.Errorf("B-24 %s: also ErrTemplateInvalid", c.name)
		}
		if bbErrIs(err, multisig.ErrTimeLockNotAllowed, multisig.ErrTrezorVariant) {
			t.Errorf("B-24 %s: refused as %s, which claims everything else verified", c.name, bbClassify(err))
		}
	}

	// Another plaintext: the to_sign does not spend its to_spend.
	_, err := multisig.VerifyFull(r.Address, r.Plaintext+" ", full, bbMain)
	bbWant(t, "B-24 another plaintext", err, multisig.ErrSignatureInvalid)
	// Another address of the same wallet, or a bc1q address.
	g := trLoadGolden(t)
	_, err = multisig.VerifyFull(g.request(t, "r-tr-2of3-numsxpub-v0-single").Address, r.Plaintext, full, bbMain)
	bbWant(t, "B-24 another bc1p address", err, multisig.ErrSignatureInvalid, multisig.ErrAddressMismatch)
	_, err = multisig.VerifyFull(strings.ToUpper(r.Address), r.Plaintext, full, bbMain)
	bbWant(t, "B-24 the address in capitals", err, multisig.ErrAddressMismatch)
	// A P2TR address on another network.
	tn, _ := btcutil.NewAddressTaproot(bbHex(t, r.OutputKeyHex), &chaincfg.TestNet3Params)
	_, err = multisig.VerifyFull(tn.EncodeAddress(), r.Plaintext, full, bbMain)
	bbWant(t, "B-24 testnet bc1p address on mainnet", err, multisig.ErrAddressMismatch)

	// Signed over the OP_RETURN OP_0 to_sign: everything else verifies, the
	// result is filled, the refusal is ErrTrezorVariant.
	trezor := bbToSign(f.toSpendT, f.version, []byte{txscript.OP_RETURN, txscript.OP_0})
	tz := bbEncode(t, f.spend(trezor.Copy(), f.sigOver(t, trezor, txscript.SigHashDefault, 0, 1)))
	if err := trEngine(t, trDecode(t, tz), f.commit.pkScript); err != nil {
		t.Fatalf("fixture: the engine refuses the 6a00 spend: %v", err)
	}
	res, err := multisig.VerifyFull(r.Address, r.Plaintext, tz, bbMain)
	bbWant(t, "B-24 6a00 output", err, multisig.ErrTrezorVariant)
	if bbErrIs(err, multisig.ErrSignatureInvalid) || res.ScriptType != multisig.P2TR || res.M != 2 || res.N != 3 ||
		res.ValidSignatures != 2 || fmt.Sprint(res.KeyIndices) != "[0 1]" {
		t.Errorf("B-24 6a00 output: result %+v", res)
	}

	// nLockTime 1 or nSequence 1, signed as such: ErrTimeLockNotAllowed with
	// the result filled.
	for name, mod := range map[string]func(tx *wire.MsgTx){
		"nLockTime 1": func(tx *wire.MsgTx) { tx.LockTime = 1 },
		"nSequence 1": func(tx *wire.MsgTx) { tx.TxIn[0].Sequence = 1 },
	} {
		tx := f.toSign()
		mod(tx)
		lt := bbEncode(t, f.spend(tx.Copy(), f.sigOver(t, tx, txscript.SigHashDefault, 0, 1)))
		if err := trEngine(t, trDecode(t, lt), f.commit.pkScript); err != nil {
			t.Fatalf("fixture %s: the engine refuses: %v", name, err)
		}
		res, err := multisig.VerifyFull(r.Address, r.Plaintext, lt, bbMain)
		bbWant(t, "B-24 "+name, err, multisig.ErrTimeLockNotAllowed)
		if res.ScriptType != multisig.P2TR || res.M != 2 || res.N != 3 || res.ValidSignatures != 2 {
			t.Errorf("B-24 %s: result %+v", name, res)
		}
	}
}

// ---------------------------------------------------------------- B-24, B-26: what the engine would accept

// B-24/B-26: an annex the signatures commit to is valid for btcd's engine,
// and VerifyFull still refuses it as malformed.
func TestTaprootAnnexIsRefusedEvenWhenSigned(t *testing.T) {
	f, r := trGoldenFix(t, "r-tr-2of3-nums-v0-single")
	annex := []byte{txscript.TaprootAnnexTag, 0xab, 0xcd}
	tx := f.toSign()
	d := trDigest(t, tx, f.commit.pkScript, f.leaf, txscript.SigHashDefault, txscript.WithAnnex(annex))
	sigs := map[int][]byte{0: trSign(t, f.privs[0], d, 0), 1: trSign(t, f.privs[1], d, 0)}
	f.spend(tx, sigs)
	tx.TxIn[0].Witness = append(tx.TxIn[0].Witness, annex)
	if err := trEngine(t, tx, f.commit.pkScript); err != nil {
		t.Fatalf("fixture: btcd's engine refuses the annexed spend: %v", err)
	}
	_, err := multisig.VerifyFull(r.Address, r.Plaintext, bbEncode(t, tx), bbMain)
	bbWant(t, "B-24 a signed annex", err, multisig.ErrMalformedSignature)
}

// B-26: a real two-leaf tree whose first leaf is a valid multi_a: the engine
// accepts the spend; VerifyFull refuses its 65-byte control block as
// malformed (spec §3.4 step 3.4), not as a mismatch.
func TestTaprootMultiLeafTreeIsRefused(t *testing.T) {
	f := trNewFix(t, "two-leaves", 2, 3, nil, "two leaves", 0)
	leafA := txscript.NewBaseTapLeaf(f.leaf)
	leafB := txscript.NewBaseTapLeaf(trLeaf(1, f.keys[:1]))
	tree := txscript.AssembleTaprootScriptTree(leafA, leafB)
	ik, err := schnorr.ParsePubKey(f.ik)
	if err != nil {
		t.Fatal(err)
	}
	root := tree.RootNode.TapHash()
	q := txscript.ComputeTaprootOutputKey(ik, root[:])
	addr, err := btcutil.NewAddressTaproot(schnorr.SerializePubKey(q), bbMain)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatal(err)
	}
	idx := tree.LeafProofIndex[leafA.TapHash()]
	cb := tree.LeafMerkleProofs[idx].ToControlBlock(ik)
	cbb, err := cb.ToBytes()
	if err != nil || len(cbb) != 65 {
		t.Fatalf("control block %d bytes, %v", len(cbb), err)
	}
	toSpend := bbToSpend(f.msg, pk)
	tx := bbToSign(toSpend, 0, []byte{txscript.OP_RETURN})
	d := trDigest(t, tx, pk, f.leaf, txscript.SigHashDefault)
	sigs := map[int][]byte{0: trSign(t, f.privs[0], d, 0), 1: trSign(t, f.privs[1], d, 0)}
	tx.TxIn[0].Witness = trSlots(3, sigs, f.leaf, cbb)
	if err := trEngine(t, tx, pk); err != nil {
		t.Fatalf("fixture: btcd's engine refuses the two-leaf spend: %v", err)
	}
	_, err = multisig.VerifyFull(addr.EncodeAddress(), f.msg, bbEncode(t, tx), bbMain)
	bbWant(t, "B-26 two-leaf tree", err, multisig.ErrMalformedSignature)
	if bbErrIs(err, multisig.ErrAddressMismatch) {
		t.Error("B-26: refused as an address mismatch; the 33-byte rule must come first")
	}
}

// B-25: the official BIP-322 vectors for P2TR: the key-path one is
// malformed (one witness item), the time-lock one has a leaf that is not
// multi_a.
func TestTaprootOfficialVectors(t *testing.T) {
	var gen struct {
		Full []struct {
			Type    string   `json:"type"`
			Address string   `json:"address"`
			Message string   `json:"message"`
			Sigs    []string `json:"bip322_signatures"`
		} `json:"full"`
	}
	bbLoadJSON(t, "bip322-generated-test-vectors.json", &gen)
	seen := map[string]int{}
	for _, v := range gen.Full {
		var want error
		switch v.Type {
		case "p2tr":
			want = multisig.ErrMalformedSignature
		case "p2tr-time-lock":
			want = multisig.ErrTemplateInvalid
		default:
			continue
		}
		for _, s := range v.Sigs {
			_, err := multisig.VerifyFull(v.Address, v.Message, s, bbMain)
			bbWant(t, "B-25 "+v.Type, err, want)
			if bbErrIs(err, multisig.ErrUnsupportedScriptType) {
				t.Errorf("B-25 %s: still ErrUnsupportedScriptType", v.Type)
			}
			seen[v.Type]++
		}
	}
	if seen["p2tr"] == 0 || seen["p2tr-time-lock"] == 0 {
		t.Fatalf("B-25: vectors found %v", seen)
	}
}

// ---------------------------------------------------------------- B-27

// trReplaceBytes walks v (through pointers, structs, interfaces, slices and
// arrays) and replaces every byte string equal to old by repl. It reaches
// unexported fields: the test stands in for a request whose stored leaf or
// control block differs from what its address commits to, which no input
// can produce (spec §3.3: a line of defence under the hash assumption).
func trReplaceBytes(v reflect.Value, old, repl []byte, seen map[uintptr]bool) int {
	switch v.Kind() {
	case reflect.Ptr:
		if v.IsNil() || seen[v.Pointer()] {
			return 0
		}
		seen[v.Pointer()] = true
		return trReplaceBytes(v.Elem(), old, repl, seen)
	case reflect.Interface:
		if v.IsNil() {
			return 0
		}
		return trReplaceBytes(v.Elem(), old, repl, seen)
	case reflect.Struct:
		n := 0
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if f.CanAddr() {
				f = reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
			}
			n += trReplaceBytes(f, old, repl, seen)
		}
		return n
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			if v.Len() == len(old) && bytes.Equal(v.Bytes(), old) && v.CanSet() {
				v.SetBytes(append([]byte(nil), repl...))
				return 1
			}
			return 0
		}
		n := 0
		for i := 0; i < v.Len(); i++ {
			n += trReplaceBytes(v.Index(i), old, repl, seen)
		}
		return n
	case reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			if v.Len() == len(old) && v.CanSet() {
				b := make([]byte, v.Len())
				reflect.Copy(reflect.ValueOf(b), v)
				if bytes.Equal(b, old) {
					reflect.Copy(v, reflect.ValueOf(repl))
					return 1
				}
			}
			return 0
		}
		n := 0
		for i := 0; i < v.Len(); i++ {
			n += trReplaceBytes(v.Index(i), old, repl, seen)
		}
		return n
	}
	return 0
}

// B-27: (*Request).VerifyFull also requires the witness's leaf and control
// block to be the request's own; and the version, as before.
//
// SPEC-AMBIGUITY: §5.1 B-27 says "directly constructed". No input gives a
// full signature that verifies for the request's address with another leaf
// or control block, so the request itself is altered: every stored copy of
// its leaf (resp. control block) is replaced, through reflection, by
// another well-formed one (the same keys as 3-of-3; the other parity). The
// full signature is then still valid for the address and message, and only
// the comparison can refuse it.
func TestTaprootRequestVerifyFullBindsLeafAndControlBlock(t *testing.T) {
	_, r := trGoldenFix(t, "r-tr-2of3-nums-v0-single")
	leaf, cb := bbHex(t, r.ScriptHex), bbHex(t, r.ControlBlockHex)
	_, keys, _ := trParseLeaf(leaf)
	cases := []struct {
		name      string
		old, repl []byte
	}{
		{"leaf", leaf, trLeaf(3, keys)},
		{"control block", cb, trFlip(cb, 0, 0x01)},
	}
	for _, c := range cases {
		if len(c.old) != len(c.repl) || bytes.Equal(c.old, c.repl) {
			t.Fatal("fixture")
		}
		req := trGoldenRequest(t, r)
		if _, err := req.VerifyFull(r.Full); err != nil {
			t.Fatalf("B-27 baseline: %v", err)
		}
		if n := trReplaceBytes(reflect.ValueOf(req), c.old, c.repl, map[uintptr]bool{}); n == 0 {
			t.Fatalf("B-27 %s: the request keeps no copy of its %s to compare the witness with", c.name, c.name)
		}
		if _, err := multisig.VerifyFull(r.Address, r.Plaintext, r.Full, bbMain); err != nil {
			t.Fatalf("B-27 %s: the package-level check no longer passes: %v", c.name, err)
		}
		_, err := req.VerifyFull(r.Full)
		bbWant(t, "B-27 another "+c.name+" in the request", err, multisig.ErrSignatureInvalid)
	}
	// The version: a version-2 full signature for a version-0 request.
	g := trLoadGolden(t)
	r2 := g.request(t, "r-tr-2of3-nums-v2-single")
	if r2.Plaintext != r.Plaintext {
		t.Fatal("fixture")
	}
	req := trGoldenRequest(t, r)
	_, err := req.VerifyFull(r2.Full)
	bbWant(t, "B-27 version 2 for a version-0 request", err, multisig.ErrSignatureInvalid)
	if _, err := multisig.VerifyFull(r.Address, r.Plaintext, r2.Full, bbMain); err != nil {
		t.Errorf("B-27: the version-2 full signature is valid on its own: %v", err)
	}
}

// ---------------------------------------------------------------- B-28

// B-28: the largest case, 15-of-15 with 65-byte signatures, is under the
// 4,096-character limit with 17 witness items, and verifies (the pre-scan
// lets it through).
func TestTaprootLargestFullSignature(t *testing.T) {
	g := trLoadGolden(t)
	r := g.request(t, "r-tr-15of15-v2-single")
	for name, full := range map[string]string{"full": r.Full, "full_all": r.FullAll} {
		if len(full) >= multisig.MaxFullSignatureLength {
			t.Errorf("B-28 %s: %d characters", name, len(full))
		}
		if n := len(trDecode(t, full).TxIn[0].Witness); n != 17 {
			t.Errorf("B-28 %s: %d witness items, want 17", name, n)
		}
		res, err := multisig.VerifyFull(r.Address, r.Plaintext, full, bbMain)
		if err != nil || res.M != 15 || res.N != 15 || res.ValidSignatures != 15 {
			t.Errorf("B-28 %s: %v %+v", name, err, res)
		}
	}
	if len(r.FullAll) < 2100 {
		t.Errorf("B-28: full_all is only %d characters; spec §2.7 estimates about 2,143", len(r.FullAll))
	}
}

// ---------------------------------------------------------------- B-29, B-31

// B-29: the slot of key i is witness position n-1-i, as the engine reads
// it. 1-of-2 signed by key 0: in the last slot it verifies; in the first
// slot VerifyFull refuses it and btcd's engine refuses it too, so the
// mapping is the engine's, not only ours.
//
// SPEC-AMBIGUITY: §5.1 B-29 asks to show the engine's verdict by taking
// step 6 out through a test double. verifyFull's parameter stands in for
// the engine, not for step 6, so the same evidence is taken directly: btcd's
// engine is run on the very witnesses VerifyFull is given.
func TestTaprootWitnessSlotOrder(t *testing.T) {
	f := trNewFix(t, "slots", 1, 2, nil, "slot order", 0)
	sig := f.sigs(t, 0)[0]
	right := f.toSign()
	right.TxIn[0].Witness = wire.TxWitness{{}, sig, f.leaf, f.commit.controlBlock}
	wrong := f.toSign()
	wrong.TxIn[0].Witness = wire.TxWitness{sig, {}, f.leaf, f.commit.controlBlock}

	if err := trEngine(t, right, f.commit.pkScript); err != nil {
		t.Fatalf("B-29: the engine refuses key 0 in the last slot: %v", err)
	}
	if err := trEngine(t, wrong, f.commit.pkScript); err == nil {
		t.Fatal("B-29: the engine accepts key 0 in the first slot")
	}
	res, err := multisig.VerifyFull(f.commit.address, f.msg, bbEncode(t, right), bbMain)
	if err != nil || fmt.Sprint(res.KeyIndices) != "[0]" {
		t.Errorf("B-29 last slot: %v %+v", err, res)
	}
	_, err = multisig.VerifyFull(f.commit.address, f.msg, bbEncode(t, wrong), bbMain)
	bbWant(t, "B-29 first slot", err, multisig.ErrSignatureInvalid)
	// Assemble writes the last slot.
	full, err := f.request(t).Assemble(map[int][]byte{0: sig})
	if err != nil || full != bbEncode(t, right) {
		t.Errorf("B-29: Assemble %v; not the engine's slot", err)
	}

	// 2-of-2 written in forward order: both the engine and VerifyFull refuse.
	g := trNewFix(t, "slots2", 2, 2, nil, "slot order", 0)
	s := g.sigs(t, 0, 1)
	fwd := g.toSign()
	fwd.TxIn[0].Witness = wire.TxWitness{s[0], s[1], g.leaf, g.commit.controlBlock}
	if err := trEngine(t, fwd, g.commit.pkScript); err == nil {
		t.Fatal("B-29: the engine accepts forward order")
	}
	_, err = multisig.VerifyFull(g.commit.address, g.msg, bbEncode(t, fwd), bbMain)
	bbWant(t, "B-29 forward order", err, multisig.ErrSignatureInvalid)
}

// B-31: a 64-byte signature followed by 0x01 names SIGHASH_ALL, whose digest
// it was not made for: refused, by the engine too.
func TestTaprootHashTypeIsBound(t *testing.T) {
	f := trNewFix(t, "bound", 2, 2, nil, "hash type bound", 0)
	s := f.sigs(t, 0, 1)
	s[0] = append(s[0], 0x01)
	tx := f.spend(f.toSign(), s)
	if err := trEngine(t, tx, f.commit.pkScript); err == nil {
		t.Fatal("B-31: the engine accepts a default signature relabelled SIGHASH_ALL")
	}
	_, err := multisig.VerifyFull(f.commit.address, f.msg, bbEncode(t, tx), bbMain)
	bbWant(t, "B-31", err, multisig.ErrSignatureInvalid)
}

// ---------------------------------------------------------------- log safety

// No error text carries the address, the leaf, a key, the control block or
// the message (spec §3.1, as for the other types).
func TestTaprootErrorsDoNotLeak(t *testing.T) {
	f, r := trGoldenFix(t, "r-tr-2of3-real-v0-single")
	var l bbLeak
	l.add("address", r.Address)
	l.add("leaf", r.ScriptHex)
	l.add("control block", r.ControlBlockHex)
	l.add("internal key", r.InternalKeyHex)
	l.add("output key", r.OutputKeyHex)
	l.add("message", r.Plaintext)
	for i, k := range f.keys {
		l.add(fmt.Sprintf("key %d", i), trHex(k))
	}
	leaf, cb := f.leaf, f.commit.controlBlock
	check := func(ctx string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: no error", ctx)
		}
		l.check(t, ctx, err)
	}
	_, err := multisig.ParseMultiATemplate(trCat(leaf, []byte{0}))
	check("ParseMultiATemplate", err)
	_, err = multisig.BuildMultiAScript(3, [][]byte{f.keys[0], f.keys[0]})
	check("BuildMultiAScript", err)
	_, err = multisig.TaprootCommit(cb[:31], leaf)
	check("TaprootCommit", err)
	_, err = multisig.BindTaprootAddress(r.Address, leaf, trFlip(cb, 0, 1), bbMain)
	check("BindTaprootAddress", err)
	p := f.params()
	p.ControlBlock = trFlip(cb, 0, 1)
	_, err = multisig.NewRequest(p)
	check("NewRequest", err)
	req := trGoldenRequest(t, r)
	for name, sig := range map[string][]byte{"short": f.sigs(t, 0)[0][:63], "other message": trFlip(f.sigs(t, 0)[0], 50, 1)} {
		_, err = req.CheckPartialSignature(f.keys[0], sig)
		check("CheckPartialSignature "+name, err)
	}
	for _, c := range []struct {
		name string
		mod  func(tx *wire.MsgTx)
	}{
		{"parity", func(tx *wire.MsgTx) { tx.TxIn[0].Witness[4] = trFlip(cb, 0, 1) }},
		{"leaf", func(tx *wire.MsgTx) { tx.TxIn[0].Witness[3] = trCat(leaf, []byte{0}) }},
		{"slot", func(tx *wire.MsgTx) { tx.TxIn[0].Witness[1] = tx.TxIn[0].Witness[1][:63] }},
		{"swapped", func(tx *wire.MsgTx) {
			w := tx.TxIn[0].Witness
			w[1], w[2] = w[2], w[1]
		}},
	} {
		_, err = multisig.VerifyFull(r.Address, r.Plaintext, trMutate(t, r.Full, c.mod), bbMain)
		check("VerifyFull "+c.name, err)
	}
	gw := trLoadGolden(t).wallet(t, "w-tr-2of3-real")
	w := trPayloadWallet(t, gw.address(t, 0, 5).Payload)
	l.add("internal xpub", w.InternalKey.XPub)
	for _, k := range w.Keys {
		l.add("xpub", k.XPub)
	}
	_, err = multisig.BindWallet(w, gw.address(t, 0, 1).Address, bbMain)
	check("BindWallet another address", err)
	w.InternalKey.ChildPath = nil
	_, err = multisig.DeriveWallet(w, bbMain)
	check("DeriveWallet no internal path", err)
}
