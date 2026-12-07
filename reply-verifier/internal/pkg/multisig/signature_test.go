package multisig

import (
	"errors"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/txscript"
)

// digestWithHashType is the digest for another sighash type, to make
// signatures that are valid but not SIGHASH_ALL.
func digestWithHashType(t *testing.T, r *Request, hashType txscript.SigHashType) []byte {
	t.Helper()
	pkScript, err := txscript.PayToAddrScript(r.address)
	if err != nil {
		t.Fatal(err)
	}
	tx := r.toSign
	var d []byte
	switch r.scriptType {
	case P2WSH, P2SHP2WSH:
		fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, 0)
		d, err = txscript.CalcWitnessSigHash(r.script, txscript.NewTxSigHashes(tx, fetcher), hashType, tx, 0, 0)
	case P2SH:
		d, err = txscript.CalcSignatureHash(r.script, hashType, tx, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The upload check must accept exactly what the script engine accepts at
// submit, or one co-signer could upload a signature that blocks
// the request forever. Each case is a signature for key 0 that is wrong in one
// way. The upload check must refuse it, and the script engine, given a full
// spend with that signature and a good one for key 1, must refuse it too:
// the two never disagree in the direction that matters. The engine accepts
// the cases marked engineAccepts; BIP-322 requires SIGHASH_ALL, so the rule
// layer refuses them before the engine runs.
func TestStrictSignatureAgreesWithEngine(t *testing.T) {
	for _, st := range allTypes {
		t.Run(string(st), func(t *testing.T) {
			f := newFixture(t, "strict", 2, 3, st, false, mainnet)
			msg := plaintext("single", "A", "ev-strict", "1", "n")
			r := f.request(t, msg, 0)
			good0 := signDigest(f.privs[0], r.SigHash())
			good1 := signDigest(f.privs[1], r.SigHash())
			der := good0[:len(good0)-1]
			rv, sv := derParts(t, der)
			n := btcec.S256().N

			highS := append(derEncode(derInt(rv), derInt(new(big.Int).Sub(n, sv))), 0x01)
			rPadded := append(derEncode(append([]byte{0}, derInt(rv)...), derInt(sv)), 0x01)
			negR := append([]byte{}, rv.Bytes()...)
			negR[0] |= 0x80
			trailing := append(append(append([]byte{}, der...), 0x00), 0x01)
			counted := append(append([]byte{}, der...), 0x00)
			counted[1]++
			counted = append(counted, 0x01)
			berLength := append(append([]byte{0x30, 0x81, der[1]}, der[2:]...), 0x01)
			wrongTag := append(append([]byte{0x31}, der[1:]...), 0x01)

			signWith := func(ht txscript.SigHashType) []byte {
				return append(ecdsa.Sign(f.privs[0], digestWithHashType(t, r, ht)).Serialize(), byte(ht))
			}

			cases := []struct {
				name          string
				sig           []byte
				engineAccepts bool
			}{
				{"high S", highS, false},
				{"R padded with a needless zero", rPadded, false},
				{"R negative", append(derEncode(negR, derInt(sv)), 0x01), false},
				{"byte after the DER length (ParseDERSignature ignores it)", trailing, false},
				{"extra byte counted in the length", counted, false},
				{"BER long-form length", berLength, false},
				{"not a SEQUENCE", wrongTag, false},
				{"R is zero", append(derEncode([]byte{0}, derInt(sv)), 0x01), false},
				{"R length leaves no S marker", []byte{0x30, 0x06, 0x02, 0x04, 1, 2, 3, 4, 0x01}, false},
				{"R length leaves no S length", []byte{0x30, 0x06, 0x02, 0x03, 1, 2, 3, 0x02, 0x01}, false},
				{"no sighash byte", der, false},
				{"sighash 0x00", append(append([]byte{}, der...), 0x00), false},
				{"sighash 0x41", append(append([]byte{}, der...), 0x41), false},
				{"74 bytes", append(append(append([]byte{}, der...), make([]byte, 73-len(der))...), 0x01), false},
				{"empty", []byte{}, false},
				{"SIGHASH_NONE, validly signed", signWith(txscript.SigHashNone), true},
				{"SIGHASH_ALL|ANYONECANPAY, validly signed", signWith(txscript.SigHashAll | txscript.SigHashAnyOneCanPay), true},
			}

			// The trailing-byte case is what parseStrictSignature guards
			// against beyond ecdsa.ParseDERSignature.
			if _, err := ecdsa.ParseDERSignature(trailing[:len(trailing)-1]); err != nil {
				t.Fatalf("expected ParseDERSignature to tolerate a trailing byte, got %v", err)
			}
			for _, c := range cases {
				if c.name == "74 bytes" && len(c.sig) != 74 {
					t.Fatalf("74-byte case is %d bytes", len(c.sig))
				}
			}

			pkScript, _ := txscript.PayToAddrScript(r.address)
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					if _, err := r.CheckPartialSignature(f.pub(0), c.sig); !errors.Is(err, ErrSignatureNotStrict) {
						t.Fatalf("upload check: got %v, want ErrSignatureNotStrict", err)
					}

					tx := toSignFor(r)
					if err := setSpend(tx.TxIn[0], st, f.script, [][]byte{c.sig, good1}); err != nil {
						if len(c.sig) == 0 {
							return // a P2SH scriptSig cannot even be written with an empty signature
						}
						t.Fatal(err)
					}
					engineErr := runEngine(pkScript, tx)
					if c.engineAccepts != (engineErr == nil) {
						t.Fatalf("script engine: got %v, engineAccepts=%v", engineErr, c.engineAccepts)
					}
					_, err := VerifyFull(f.address, msg, fullOf(t, tx), mainnet)
					if !errors.Is(err, ErrSignatureNotStrict) && !errors.Is(err, ErrMalformedSignature) {
						t.Fatalf("VerifyFull: got %v", err)
					}
				})
			}

			// Both good signatures pass both checks.
			tx := toSignFor(r)
			if err := setSpend(tx.TxIn[0], st, f.script, [][]byte{good0, good1}); err != nil {
				t.Fatal(err)
			}
			if err := runEngine(pkScript, tx); err != nil {
				t.Fatalf("good pair: %v", err)
			}
		})
	}
}

// Every structural refusal of checkStrictDER, including the two where R's
// declared length leaves no room for S's marker or length.
func TestStrictDERStructure(t *testing.T) {
	cases := map[string][]byte{
		"S type indicator missing": {0x30, 0x06, 0x02, 0x04, 1, 2, 3, 4},
		"S length missing":         {0x30, 0x06, 0x02, 0x03, 1, 2, 3, 0x02},
		"invalid S length":         {0x30, 0x06, 0x02, 0x01, 1, 0x02, 0x02, 1},
		"R marker":                 {0x30, 0x06, 0x03, 0x01, 1, 0x02, 0x01, 1},
		"S marker":                 {0x30, 0x06, 0x02, 0x01, 1, 0x03, 0x01, 1},
		"R length zero":            {0x30, 0x06, 0x02, 0x00, 0x02, 0x02, 0x01, 1},
		"S length zero":            {0x30, 0x06, 0x02, 0x02, 1, 1, 0x02, 0x00},
		"S negative":               {0x30, 0x06, 0x02, 0x01, 1, 0x02, 0x01, 0x81},
		"S padded":                 {0x30, 0x07, 0x02, 0x01, 1, 0x02, 0x02, 0x00, 1},
		"too short":                {0x30, 0x05, 0x02, 0x01, 1, 0x02, 0x00},
	}
	for name, der := range cases {
		if err := checkStrictDER(der); err == nil {
			t.Errorf("%s: accepted %x", name, der)
		}
		if _, err := parseStrictSignature(append(append([]byte{}, der...), 0x01)); !errors.Is(err, ErrSignatureNotStrict) {
			t.Errorf("%s: parseStrictSignature got %v", name, err)
		}
	}
	if err := checkStrictDER([]byte{0x30, 0x06, 0x02, 0x01, 1, 0x02, 0x01, 1}); err != nil {
		t.Fatalf("R = S = 1 is well formed: %v", err)
	}
}

// The low-S boundary is exactly half the group order, as in the engine.
func TestStrictDERLowSBoundary(t *testing.T) {
	one := []byte{1}
	if err := checkStrictDER(derEncode(one, derInt(halfOrder))); err != nil {
		t.Fatalf("S = N/2: %v", err)
	}
	if err := checkStrictDER(derEncode(one, derInt(new(big.Int).Add(halfOrder, big.NewInt(1))))); err == nil {
		t.Fatal("S = N/2 + 1 accepted")
	}
}

// A signature made with real ecdsa.Sign is always 70-72 bytes with its
// sighash byte, under the 73-byte limit; a high-S one can reach 73.
func TestSignatureLengths(t *testing.T) {
	f := newFixture(t, "len", 1, 1, P2WSH, false, mainnet)
	r := f.request(t, "m", 0)
	sig := signDigest(f.privs[0], r.SigHash())
	if len(sig) > MaxSignatureSize {
		t.Fatalf("signature of %d bytes", len(sig))
	}
	if _, err := r.CheckPartialSignature(f.pub(0), sig); err != nil {
		t.Fatal(err)
	}
}
