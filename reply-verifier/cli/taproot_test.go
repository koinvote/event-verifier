package cli_test

// bc1p (P2TR) multisig through the command line: taproot multisig spec
// §3.11 and §5.3 (V-2 to V-6). Backend commit d9b0271 accepts a single-leaf
// taproot script path whose leaf is a multi_a template; the tool prints the
// lines it already has for it, with S-MS-TYPE naming bc1p.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/multisig"
	"koinvote/internal/pkg/signature"
)

// V-2: every golden bc1p full signature, 64-byte and 65-byte, passes, with
// the wallet's M and N and M valid signatures; the answer matches.
func TestRunGoldenTaproot(t *testing.T) {
	g := loadGoldenTaproot(t)
	for _, r := range g.Requests {
		m, n := g.shape(t, r)
		for _, f := range []struct{ name, full string }{{"full", r.Full}, {"full_all", r.FullAll}} {
			name := r.ID + " " + f.name
			if res, err := fullResult(r.Address, r.Plaintext, f.full); err != nil || res.M != m || res.N != n || res.ValidSignatures != m {
				t.Errorf("%s: the vendored VerifyFull gives %+v, %v; want %d-of-%d with %d valid", name, res, err, m, n, m)
			}
			got := run(t, nil, lines(r.Address, r.Plaintext, f.full, r.Answer))
			expect(t, name, got, v0+msOK(m, n, m)+pV1+anOK(r.AnswerHash), 0)
		}
	}
}

// --- surgery on a bc1p full signature ---------------------------------------

// taprootWitness returns the witness of a full signature's to_sign:
// [slot n-1, ..., slot 0, leaf, control block].
func taprootWitness(t *testing.T, full string) (*wire.MsgTx, wire.TxWitness) {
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
	if len(w) < 3 || len(w[len(w)-1]) != 33 {
		t.Fatalf("not a single-leaf script-path witness: %d items", len(w))
	}
	return &tx, w
}

func withWitness(t *testing.T, tx *wire.MsgTx, w wire.TxWitness) string {
	t.Helper()
	tx.TxIn[0].Witness = w
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return "ful" + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// The lines the tool already has, for bc1p full signatures that fail.
func TestRunTaprootFailureLines(t *testing.T) {
	g := loadGoldenTaproot(t)
	r := g.request(t, "r-tr-2of3-nums-v0-single")
	open := g.request(t, "r-tr-2of3-nums-v0-open")
	xpub := g.request(t, "r-tr-2of3-numsxpub-v0-single")
	if m, n := g.shape(t, r); m != 2 || n != 3 {
		t.Fatalf("%s is %d-of-%d, not 2-of-3", r.ID, m, n)
	}

	// The slots of a 2-of-3: two signatures and one empty slot.
	_, w := taprootWitness(t, r.Full)
	var signed, empty []int
	for i, s := range w[:3] {
		if len(s) == 0 {
			empty = append(empty, i)
		} else {
			signed = append(signed, i)
		}
	}
	if len(signed) != 2 || len(empty) != 1 {
		t.Fatalf("%s: %d signed and %d empty slots", r.ID, len(signed), len(empty))
	}

	t.Run("S-MS-FEW", func(t *testing.T) {
		tx, w := taprootWitness(t, r.Full)
		w[signed[0]] = []byte{}
		full := withWitness(t, tx, w)
		res, err := fullErr(t, r.Address, r.Plaintext, full, multisig.ErrNotEnoughSignatures)
		if res.M != 2 || res.N != 3 {
			t.Fatalf("FullResult %+v", res)
		}
		expect(t, "one slot emptied", run(t, nil, lines(r.Address, r.Plaintext, full, "Yes")), v1+msFew(2, 3)+detail(err)+pV1+anOK(r.AnswerHash), 1)
	})
	t.Run("S-MS-MALFORMED", func(t *testing.T) {
		tx, w := taprootWitness(t, r.Full)
		w[empty[0]] = append([]byte(nil), w[signed[0]]...)
		full := withWitness(t, tx, w)
		_, err := fullErr(t, r.Address, r.Plaintext, full, multisig.ErrMalformedSignature)
		expect(t, "three signatures for a 2-of-3", run(t, nil, lines(r.Address, r.Plaintext, full, "")), v1+msMalformed+msMalformedTip+detail(err)+pV1+anSkip, 1)
	})
	t.Run("S-MS-ADDR", func(t *testing.T) {
		// The leaf and control block of another 2-of-3 bc1p wallet.
		_, other := taprootWitness(t, xpub.Full)
		tx, w := taprootWitness(t, r.Full)
		w[3], w[4] = other[3], other[4]
		full := withWitness(t, tx, w)
		_, err := fullErr(t, r.Address, r.Plaintext, full, multisig.ErrAddressMismatch)
		expect(t, "another wallet's leaf", run(t, nil, lines(r.Address, r.Plaintext, full, "")), v1+msAddr+detail(err)+pV1+anSkip, 1)
	})
	t.Run("S-MS-INVALID", func(t *testing.T) {
		_, err := fullErr(t, r.Address, open.Plaintext, r.Full, multisig.ErrSignatureInvalid)
		expect(t, "another reply's plaintext", run(t, nil, lines(r.Address, open.Plaintext, r.Full, "")), v1+msInvalid+detail(err)+pV1+anSkip, 1)
	})
}

// V-3: the published full vectors for P2TR addresses. "p2tr" is a key-path
// spend, not a script path: S-MS-MALFORMED. "p2tr-time-lock" is a script
// path whose leaf is not multi_a: S-MS-TEMPLATE. Their messages are not
// Koinvote plaintexts.
func TestRunOfficialTaprootFull(t *testing.T) {
	v := bipVectorOf(t, generatedPath, "full", "p2tr", "")
	_, err := fullErr(t, v.Address, v.Message, v.Signatures[0], multisig.ErrMalformedSignature)
	expect(t, "official p2tr", run(t, nil, lines(v.Address, v.Message, v.Signatures[0], "")), v1+msMalformed+msMalformedTip+detail(err)+anSkip+nFmt, 1)

	v = bipVectorOf(t, generatedPath, "full", "p2tr-time-lock", "")
	_, err = fullErr(t, v.Address, v.Message, v.Signatures[0], multisig.ErrTemplateInvalid)
	expect(t, "official p2tr-time-lock", run(t, nil, lines(v.Address, v.Message, v.Signatures[0], "")), v1+msTemplate+detail(err)+anSkip+nFmt, 1)
}

// V-6: S-MS-TYPE names bc1p, word for word (taproot multisig spec §3.11),
// for a full signature from an address that cannot carry a multisig script.
// A bc1p address can: a P2WSH full signature for it is now read as a bc1p
// spend and is not made for that address.
func TestRunMultisigTypeLineNamesTaproot(t *testing.T) {
	const want = `Signature: NOT valid. A "ful" signature is accepted only from a multisig address: bc1q... with 62 characters, bc1p..., or 3...` + "\n"
	if msType != want {
		t.Fatalf("msType is %q", msType)
	}
	tr := loadGoldenTaproot(t).request(t, "r-tr-2of3-nums-v0-single")
	wsh := golden(t, "r-wsh-v0-single")
	k84 := qrSig(t, "krux-84-0-0")
	k44 := qrSig(t, "krux-44-0-0")

	for _, c := range []struct{ name, address, plaintext, full string }{
		{"bc1p full, P2WPKH address", k84.Address, tr.Plaintext, tr.Full},
		{"bc1p full, P2PKH address", k44.Address, tr.Plaintext, tr.Full},
		{"bc1q full, P2WPKH address", k84.Address, wsh.Plaintext, wsh.Full},
	} {
		_, err := fullErr(t, c.address, c.plaintext, c.full, multisig.ErrUnsupportedScriptType)
		expect(t, c.name, run(t, nil, lines(c.address, c.plaintext, c.full, "Yes")), v1+want+detail(err)+pV1+anOK(sha("Yes")), 1)
	}

	for _, id := range []string{"krux-86-0-0", "coldcard-86-0-0-as-bc1p"} {
		a := qrSig(t, id).Address
		_, err := fullErr(t, a, wsh.Plaintext, wsh.Full, multisig.ErrSignatureInvalid)
		expect(t, "bc1q full, bc1p address of "+id, run(t, nil, lines(a, wsh.Plaintext, wsh.Full, "")), v1+msInvalid+detail(err)+pV1+anSkip, 1)
	}
}

// --- a single-signature bc1p reply made here (V-4) --------------------------------

// testTaprootKey is a fixed test key. Its key-path address holds nothing.
func testTaprootKey() *btcec.PrivateKey {
	seed := sha256.Sum256([]byte("koinvote-reply-verifier/test-reply-key/taproot/v1"))
	k, _ := btcec.PrivKeyFromBytes(seed[:])
	return k
}

// signBIP322Taproot makes a BIP-322 "simple" signature with the key path of
// key's BIP-86 address, as a taproot wallet does: to_spend and to_sign of
// BIP-322, one Schnorr signature in the witness, 64 bytes for
// SIGHASH_DEFAULT and 65 otherwise.
func signBIP322Taproot(t *testing.T, key *btcec.PrivateKey, message string, hashType txscript.SigHashType) (address, sig string) {
	t.Helper()
	out := txscript.ComputeTaprootKeyNoScript(key.PubKey())
	a, err := btcutil.NewAddressTaproot(schnorr.SerializePubKey(out), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	pkScript, err := txscript.PayToAddrScript(a)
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

	hashes := txscript.NewTxSigHashes(toSign, txscript.NewCannedPrevOutputFetcher(pkScript, 0))
	s, err := txscript.RawTxInTaprootSignature(toSign, hashes, 0, 0, pkScript, nil, hashType, key)
	if err != nil {
		t.Fatal(err)
	}
	// The witness as BIP-322 "simple" carries it: an item count, then each
	// item with its length.
	var buf bytes.Buffer
	if err := wire.WriteVarInt(&buf, 0, 1); err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteVarBytes(&buf, 0, s); err != nil {
		t.Fatal(err)
	}
	return a.EncodeAddress(), base64.StdEncoding.EncodeToString(buf.Bytes())
}

// V-4: single-signature bc1p replies (key path) are not affected: the
// published P2TR simple vector, BIP-322 simple signatures over a Koinvote
// plaintext (64 and 65 bytes), and BIP-137 signatures from wallets.
func TestRunTaprootSingleSignature(t *testing.T) {
	v := bipVectorOf(t, basicPath, "simple", "p2tr", "")
	sig := strings.TrimPrefix(v.Signatures[0], "smp")
	expect(t, "official p2tr simple", run(t, nil, lines(v.Address, v.Message, sig, "")), v0+ssOK("BIP-322")+anSkip+nFmt, 0)

	plaintext := "koinvote.com | type:single | SHA256(" + sha("Yes") + ") | 01JRVTESTTAPROOT0000000001 | 1765065600 | Rv7TeSt9Tr"
	for _, ht := range []txscript.SigHashType{txscript.SigHashDefault, txscript.SigHashAll} {
		name := fmt.Sprintf("Koinvote plaintext, sighash %#x", ht)
		addr, sig := signBIP322Taproot(t, testTaprootKey(), plaintext, ht)
		if !strings.HasPrefix(addr, "bc1p") {
			t.Fatalf("%s: address %s", name, addr)
		}
		// One witness item: 64 bytes for SIGHASH_DEFAULT, 65 for SIGHASH_ALL.
		wantLen := 1 + 1 + 64
		if ht != txscript.SigHashDefault {
			wantLen++
		}
		if raw, err := base64.StdEncoding.DecodeString(sig); err != nil || len(raw) != wantLen {
			t.Fatalf("%s: witness of %d bytes (%v), want %d", name, len(raw), err, wantLen)
		}
		if ok, err := signature.VerifyBitcoinSignature(mainnetConfig, addr, plaintext, sig); !ok || err != nil {
			t.Fatalf("%s: the signature made here does not verify: %v", name, err)
		}
		expect(t, name, run(t, nil, lines(addr, plaintext, sig, "Yes")), v0+ssOK("BIP-322")+pV1+anOK(sha("Yes")), 0)
		expect(t, name+", no answer", run(t, nil, lines(addr, plaintext, sig, "")), v0+ssOK("BIP-322")+pV1+anSkip, 0)
	}

	for _, id := range []string{"krux-86-0-0", "coldcard-86-0-0-as-bc1p"} {
		s := qrSig(t, id)
		expect(t, id, run(t, nil, lines(s.Address, s.Message, s.Signature, "")), v0+ssOK("BIP-137")+pV1+anSkip, 0)
	}
}
