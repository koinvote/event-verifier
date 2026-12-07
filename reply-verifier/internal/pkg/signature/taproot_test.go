package signature

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	verifier "github.com/bitonicnl/verify-signed-message/pkg"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/config"
)

// BIP-322 "simple" signature for a P2TR address, from the BIP-322 test
// vectors (key-path spend, 64-byte Schnorr signature, SIGHASH_DEFAULT).
const (
	bip322TaprootAddress   = "bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3"
	bip322TaprootMessage   = "Hello World"
	bip322TaprootSignature = "AUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ=="
)

// bip322ToSign builds the BIP-322 to_sign transaction for message and the
// output script of address, and returns it with what signing it needs.
func bip322ToSign(t *testing.T, address btcutil.Address, message string) (*wire.MsgTx, []byte, *txscript.TxSigHashes) {
	t.Helper()
	pkScript, err := txscript.PayToAddrScript(address)
	if err != nil {
		t.Fatal(err)
	}
	h := chainhash.TaggedHash([]byte("BIP0322-signed-message"), []byte(message))
	scriptSig, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).AddData(h[:]).Script()
	if err != nil {
		t.Fatal(err)
	}
	toSpend := wire.NewMsgTx(0)
	in := wire.NewTxIn(wire.NewOutPoint(&chainhash.Hash{}, 0xFFFFFFFF), scriptSig, nil)
	in.Sequence = 0
	toSpend.AddTxIn(in)
	toSpend.AddTxOut(wire.NewTxOut(0, pkScript))

	toSpendHash := toSpend.TxHash()
	toSign := wire.NewMsgTx(0)
	signIn := wire.NewTxIn(wire.NewOutPoint(&toSpendHash, 0), nil, nil)
	signIn.Sequence = 0
	toSign.AddTxIn(signIn)
	toSign.AddTxOut(wire.NewTxOut(0, []byte{txscript.OP_RETURN}))

	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, 0)
	return toSign, pkScript, txscript.NewTxSigHashes(toSign, fetcher)
}

// encodeWitness serializes a witness stack the way a BIP-322 "simple"
// signature carries it, then base64-encodes it.
func encodeWitness(t *testing.T, items ...[]byte) string {
	t.Helper()
	var buf bytes.Buffer
	if err := wire.WriteVarInt(&buf, 0, uint64(len(items))); err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if err := wire.WriteVarBytes(&buf, 0, it); err != nil {
			t.Fatal(err)
		}
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// p2trKeyPath returns the BIP-86 (key-path only) taproot address of key.
func p2trKeyPath(t *testing.T, key *btcec.PrivateKey, net *chaincfg.Params) btcutil.Address {
	t.Helper()
	out := txscript.ComputeTaprootKeyNoScript(key.PubKey())
	a, err := btcutil.NewAddressTaproot(schnorr.SerializePubKey(out), net)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// signBIP322KeyPath signs message the way a taproot wallet does for a
// BIP-322 "simple" signature: one key-path Schnorr signature in the witness,
// 64 bytes for SIGHASH_DEFAULT and 65 (sighash byte appended) otherwise.
// It returns the raw Schnorr signature too, for building malformed variants.
func signBIP322KeyPath(t *testing.T, key *btcec.PrivateKey, address btcutil.Address, message string, hashType txscript.SigHashType) (string, []byte) {
	t.Helper()
	toSign, pkScript, sigHashes := bip322ToSign(t, address, message)
	sig, err := txscript.RawTxInTaprootSignature(toSign, sigHashes, 0, 0, pkScript, nil, hashType, key)
	if err != nil {
		t.Fatal(err)
	}
	return encodeWitness(t, sig), sig
}

// keylessTapscript returns a taproot address whose script tree holds one leaf,
// OP_1, and a BIP-322 "simple" signature that spends it by script path: the
// leaf script and its control block, and no signature at all. Nothing in it
// depends on the message.
func keylessTapscript(t *testing.T) (address, sig string) {
	t.Helper()
	internal := keyFrom(7).PubKey()
	leaf := txscript.NewBaseTapLeaf([]byte{txscript.OP_1})
	tree := txscript.AssembleTaprootScriptTree(leaf)
	root := tree.RootNode.TapHash()
	out := txscript.ComputeTaprootOutputKey(internal, root[:])
	a, err := btcutil.NewAddressTaproot(schnorr.SerializePubKey(out), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	cb := tree.LeafMerkleProofs[0].ToControlBlock(internal)
	cbBytes, err := cb.ToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return a.EncodeAddress(), encodeWitness(t, leaf.Script, cbBytes)
}

func TestVerifyBIP322TaprootVector(t *testing.T) {
	ok, err := VerifyBitcoinSignature(mainnet, bip322TaprootAddress, bip322TaprootMessage, bip322TaprootSignature)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if ok, _ := VerifyBitcoinSignature(mainnet, bip322TaprootAddress, bip322TaprootMessage+" - This should fail", bip322TaprootSignature); ok {
		t.Fatal("accepted for other text")
	}
}

// Every sighash type BIP-341 allows still verifies, on every network the
// backend runs on: the key-path check must not turn away a real signature.
func TestVerifyBIP322TaprootKeyPathAllSighashTypes(t *testing.T) {
	key := keyFrom(3)
	hashTypes := []txscript.SigHashType{
		txscript.SigHashDefault,
		txscript.SigHashAll,
		txscript.SigHashNone,
		txscript.SigHashSingle,
		txscript.SigHashAll | txscript.SigHashAnyOneCanPay,
		txscript.SigHashNone | txscript.SigHashAnyOneCanPay,
		txscript.SigHashSingle | txscript.SigHashAnyOneCanPay,
	}
	nets := []struct {
		cfg    *config.Config
		params *chaincfg.Params
	}{
		{mainnet, &chaincfg.MainNetParams},
		{testnet, &chaincfg.TestNet3Params},
		{&config.Config{Bitcoin: config.Bitcoin{Network: "regtest"}}, &chaincfg.RegressionNetParams},
	}
	for _, n := range nets {
		addr := p2trKeyPath(t, key, n.params)
		for _, ht := range hashTypes {
			sig, _ := signBIP322KeyPath(t, key, addr, "hello", ht)
			ok, err := VerifyBitcoinSignature(n.cfg, addr.EncodeAddress(), "hello", sig)
			if err != nil || !ok {
				t.Errorf("%s sighash %#x: ok=%v err=%v", n.params.Name, byte(ht), ok, err)
			}
		}
	}
}

// The hole this check closes. The library hands a BIP-322 witness to the
// script engine without looking at its shape, so a script-path spend of a
// leaf that needs no signature "verifies" for any message at all.
func TestVerifyRejectsKeylessTapscriptSpend(t *testing.T) {
	addr, sig := keylessTapscript(t)
	for _, msg := range []string{
		"koinvote.com | type:single | SHA256(aaaa) | ev | 1 | n1",
		"anything else",
	} {
		// Control: the library on its own accepts this, so a rejection below
		// is the wrapper's doing. If a library upgrade starts rejecting it
		// too, this control fails; the wrapper check can stay either way.
		if ok, err := verifier.VerifyWithChain(verifier.SignedMessage{Address: addr, Message: msg, Signature: sig}, &chaincfg.MainNetParams); !ok {
			t.Fatalf("control: library no longer accepts the keyless spend (err=%v)", err)
		}

		ok, err := VerifyBitcoinSignature(mainnet, addr, msg, sig)
		if ok {
			t.Fatalf("msg %q: keyless script-path spend accepted", msg)
		}
		if !errors.Is(err, errTaprootNotKeyPath) {
			t.Fatalf("msg %q: err = %v, want errTaprootNotKeyPath", msg, err)
		}
	}
}

// Anything but a single 64-byte signature, or 65 bytes ending in a sighash
// type BIP-341 allows, is refused before it reaches the script engine.
func TestVerifyRejectsTaprootWitnessesThatAreNotKeyPath(t *testing.T) {
	key := keyFrom(3)
	addr := p2trKeyPath(t, key, &chaincfg.MainNetParams)
	_, sig64 := signBIP322KeyPath(t, key, addr, "hello", txscript.SigHashDefault)
	withByte := func(b byte) []byte { return append(append([]byte{}, sig64...), b) }

	valid, err := base64.StdEncoding.DecodeString(encodeWitness(t, sig64))
	if err != nil {
		t.Fatal(err)
	}
	trailing := base64.StdEncoding.EncodeToString(append(valid, 0x00))

	// No 63-byte case: one 63-byte element serializes to 65 bytes, which the
	// library reads as a BIP-137 signature, so it never reaches BIP-322.
	cases := map[string]string{
		"empty witness":                   encodeWitness(t),
		"signature plus annex":            encodeWitness(t, sig64, []byte{0x50, 0x01}),
		"two signatures":                  encodeWitness(t, sig64, sig64),
		"62-byte element":                 encodeWitness(t, sig64[:62]),
		"66-byte element":                 encodeWitness(t, append(withByte(0x01), 0x01)),
		"explicit SIGHASH_DEFAULT (0x00)": encodeWitness(t, withByte(0x00)),
		"undefined sighash 0x04":          encodeWitness(t, withByte(0x04)),
		"bare ANYONECANPAY 0x80":          encodeWitness(t, withByte(0x80)),
		"undefined sighash 0x84":          encodeWitness(t, withByte(0x84)),
		"trailing bytes after witness":    trailing,
		"empty element":                   encodeWitness(t, []byte{}),
	}
	for name, sig := range cases {
		t.Run(name, func(t *testing.T) {
			ok, err := VerifyBitcoinSignature(mainnet, addr.EncodeAddress(), "hello", sig)
			if ok {
				t.Fatal("accepted")
			}
			if !errors.Is(err, errTaprootNotKeyPath) {
				t.Fatalf("err = %v, want errTaprootNotKeyPath", err)
			}
		})
	}
}
