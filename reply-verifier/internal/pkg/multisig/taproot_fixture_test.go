package multisig

// A bc1p multisig wallet for the tests of this package that need its
// internals: a stand-in script engine, the digests a Request keeps, the
// engine on its own. The black-box tests have their own helpers
// (blackbox_taproot_helpers_test.go).

import (
	"errors"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// tapFix is a single-leaf bc1p multisig wallet on mainnet: the leaf keys in
// script order, their multi_a leaf, its commitment and the address.
type tapFix struct {
	privs   []*btcec.PrivateKey
	keys    [][]byte // x-only, script order
	leaf    []byte
	commit  *TaprootCommitment
	address string
}

// newTapFix makes an m-of-n multi_a wallet whose keys are fixed by label
// (testKey), in the order generated, under an internal key of its own.
func newTapFix(t testing.TB, label string, m, n int) *tapFix {
	t.Helper()
	f := &tapFix{}
	for i := 0; i < n; i++ {
		k := testKey("taproot/"+label, i)
		f.privs = append(f.privs, k)
		f.keys = append(f.keys, schnorr.SerializePubKey(k.PubKey()))
	}
	leaf, err := BuildMultiAScript(m, f.keys)
	if err != nil {
		t.Fatalf("BuildMultiAScript: %v", err)
	}
	f.leaf = leaf
	internal := schnorr.SerializePubKey(testKey("taproot/"+label+"/internal", 0).PubKey())
	if f.commit, err = TaprootCommit(internal, leaf); err != nil {
		t.Fatalf("TaprootCommit: %v", err)
	}
	addr, err := btcutil.NewAddressTaproot(f.commit.OutputKey, mainnet)
	if err != nil {
		t.Fatalf("NewAddressTaproot: %v", err)
	}
	f.address = addr.EncodeAddress()
	return f
}

func (f *tapFix) request(t testing.TB, message string, version int32) *Request {
	t.Helper()
	r, err := NewRequest(RequestParams{
		Address: f.address, ScriptType: P2TR, Script: f.leaf, ControlBlock: f.commit.ControlBlock,
		Message: message, TxVersion: version, Net: mainnet,
	})
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return r
}

// tapSign is a BIP-340 signature over digest, followed by the hash type byte
// unless ht is SIGHASH_DEFAULT. aux is the BIP-340 auxiliary randomness that
// picks the nonce; nil gives btcec's default nonce.
func tapSign(t testing.TB, key *btcec.PrivateKey, digest []byte, ht txscript.SigHashType, aux *[32]byte) []byte {
	t.Helper()
	var opts []schnorr.SignOption
	if aux != nil {
		opts = append(opts, schnorr.CustomNonce(*aux))
	}
	sig, err := schnorr.Sign(key, digest, opts...)
	if err != nil {
		t.Fatalf("schnorr.Sign: %v", err)
	}
	out := sig.Serialize()
	if ht != txscript.SigHashDefault {
		out = append(out, byte(ht))
	}
	return out
}

// sign is key k's signature for r as a wallet uploads it: 64 bytes over the
// SIGHASH_DEFAULT digest, or with all 65 bytes over the SIGHASH_ALL digest.
func (f *tapFix) sign(t testing.TB, r *Request, k int, all bool) []byte {
	t.Helper()
	if all {
		return tapSign(t, f.privs[k], r.digestAll, txscript.SigHashAll, nil)
	}
	return tapSign(t, f.privs[k], r.digest, txscript.SigHashDefault, nil)
}

// spend is r's to_sign with the witness [slot(n-1), ..., slot(0), leaf,
// control block]: the signature in sigs of each key index, empty for the
// others. It is written out here rather than with setTaprootSpend, so that
// the tests do not take the slot order from the code they test.
func (f *tapFix) spend(r *Request, sigs map[int][]byte) *wire.MsgTx {
	tx := r.toSign.Copy()
	var w wire.TxWitness
	for k := len(f.keys) - 1; k >= 0; k-- {
		w = append(w, append([]byte{}, sigs[k]...))
	}
	tx.TxIn[0].Witness = append(w, append([]byte(nil), f.leaf...), append([]byte(nil), f.commit.ControlBlock...))
	tx.TxIn[0].SignatureScript = nil
	return tx
}

// tapStrictForm reports whether sig is in the one form the upload check
// takes, BIP-322's for taproot: 64 bytes (SIGHASH_DEFAULT) or 65 ending in
// 0x01 (SIGHASH_ALL), with r below the field prime and s below the curve
// order (BIP-340). The script engine also accepts the other hash types, and
// reduces s modulo the curve order instead of refusing it (btcec's
// ParseSignature); there the upload check is stricter on purpose
// (parseStrictSchnorr).
func tapStrictForm(sig []byte) bool {
	switch {
	case len(sig) == schnorrSigLen:
	case len(sig) == schnorrSigLen+1 && sig[schnorrSigLen] == byte(txscript.SigHashAll):
	default:
		return false
	}
	curve := btcec.S256()
	return new(big.Int).SetBytes(sig[0:32]).Cmp(curve.P) < 0 && new(big.Int).SetBytes(sig[32:64]).Cmp(curve.N) < 0
}

// tapVerdict is how one signature fared in tapCompare.
type tapVerdict struct{ upload, engine bool }

// tapCompare checks one signature for key k of a 1-of-n wallet. For a 1-of-n
// leaf the engine's verdict on the spend whose only signature is sig, in key
// k's slot, is exactly its verdict on that signature, so:
//
//   - the upload check never accepts a signature the engine refuses;
//   - in the strict form (tapStrictForm), the upload check accepts sig
//     exactly when the engine accepts that spend;
//   - outside it, the upload check refuses sig as ErrSignatureNotStrict,
//     whatever the engine says;
//   - VerifyFull of that spend accepts exactly when the upload check does.
func tapCompare(t testing.TB, f *tapFix, r *Request, k int, label string, sig []byte) tapVerdict {
	t.Helper()
	_, upErr := r.CheckPartialSignature(f.keys[k], sig)
	tx := f.spend(r, map[int][]byte{k: sig})
	engErr := runEngine(r.pkScript, tx)
	v := tapVerdict{upload: upErr == nil, engine: engErr == nil}
	strict := tapStrictForm(sig)
	switch {
	case v.upload && !v.engine:
		t.Fatalf("%s (key %d of %d): the upload check accepts a signature the engine refuses (%v): %x", label, k, len(f.keys), engErr, sig)
	case strict && v.upload != v.engine:
		t.Fatalf("%s (key %d of %d): in the strict form, the upload check says %v, the engine %v: %x", label, k, len(f.keys), upErr, engErr, sig)
	case !strict && !errors.Is(upErr, ErrSignatureNotStrict):
		t.Fatalf("%s (key %d of %d): outside the strict form, the upload check says %v rather than not strict (engine %v): %x",
			label, k, len(f.keys), upErr, engErr, sig)
	}
	_, vErr := VerifyFull(f.address, r.message, fullOf(t, tx), mainnet)
	if (vErr == nil) != v.upload {
		t.Fatalf("%s (key %d of %d): VerifyFull says %v, the upload check %v: %x", label, k, len(f.keys), vErr, upErr, sig)
	}
	return v
}
