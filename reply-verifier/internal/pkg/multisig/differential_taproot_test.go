package multisig

import (
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/txscript"
)

// TestDifferentialTaprootUploadVsEngine is TestDifferentialUploadVsEngine
// for bc1p: for 1-of-n multi_a leaves the engine's verdict on a spend is
// exactly its verdict on the one signature in it. Compare it with the upload
// check (tapCompare) over genuine, edge-value and mutated signatures:
//
//	upload accepts  => engine accepts
//	strict form     => (upload accepts <=> engine accepts)
//	otherwise       => upload refuses as not strict
//
// Outside the strict form (tapStrictForm) the upload check is stricter than
// the engine on purpose: it refuses hash types other than SIGHASH_DEFAULT
// and SIGHASH_ALL, and s >= n, which the engine accepts. VerifyFull of each
// spend agrees with the upload check.
//
// By default it runs a few nonces and a hundred mutations for some of the
// keys of each leaf: about 2,200 cases, 2 s. MULTISIG_LONG_TESTS=1 runs
// every key with ten times as many: about 50,000 cases, 45 s.
func TestDifferentialTaprootUploadVsEngine(t *testing.T) {
	nonces, mutations, everyKey := 3, 100, false
	if os.Getenv("MULTISIG_LONG_TESTS") != "" {
		nonces, mutations, everyKey = 30, 1000, true
	}
	rng := rand.New(rand.NewSource(20261208))
	curveN, fieldP := btcec.S256().N, btcec.S256().P
	maxU := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	otherTypes := []txscript.SigHashType{txscript.SigHashNone, txscript.SigHashSingle,
		txscript.SigHashAll | txscript.SigHashAnyOneCanPay, txscript.SigHashNone | txscript.SigHashAnyOneCanPay,
		txscript.SigHashSingle | txscript.SigHashAnyOneCanPay}
	// Hash type bytes written over a genuine signature's: the valid ones,
	// 0x00 written out, and undefined ones.
	hashBytes := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x40, 0x41, 0x42, 0x80, 0x81, 0x82, 0x83, 0x84, 0xc1, 0xff}

	for i, n := range []int{1, 2, 5, 15} {
		version := int32(2 * (i % 2))
		t.Run(fmt.Sprintf("1-of-%d version %d", n, version), func(t *testing.T) {
			f := newTapFix(t, fmt.Sprintf("diff-1-of-%d", n), 1, n)
			msg := plaintext("single", "A", "ev-diff", "1", "n")
			r := f.request(t, msg, version)
			elsewhere := f.request(t, plaintext("single", "B", "ev-diff", "1", "n"), version)
			otherVersion := f.request(t, msg, 2-version)
			stranger := testKey("taproot/diff-stranger", n)

			keys := []int{0, n - 1, rng.Intn(n)}
			if everyKey {
				keys = keys[:0]
				for k := 0; k < n; k++ {
					keys = append(keys, k)
				}
			}
			seen := map[int]bool{}
			var total, bothAccept, bothRefuse, engineOnly int
			for _, k := range keys {
				if seen[k] {
					continue
				}
				seen[k] = true
				priv := f.privs[k]
				check := func(label string, sig []byte) {
					total++
					v := tapCompare(t, f, r, k, label, sig)
					switch {
					case v.upload && v.engine:
						bothAccept++
					case !v.upload && !v.engine:
						bothRefuse++
					default:
						engineOnly++
					}
				}

				// 1. Genuine signatures under many nonces, in every hash type,
				// and with their hash type byte added, replaced or dropped.
				good := f.sign(t, r, k, false)
				goodAll := f.sign(t, r, k, true)
				for j := 0; j < nonces; j++ {
					var aux [32]byte
					rng.Read(aux[:])
					def := tapSign(t, priv, r.digest, txscript.SigHashDefault, &aux)
					all := tapSign(t, priv, r.digestAll, txscript.SigHashAll, &aux)
					check("SIGHASH_DEFAULT", def)
					check("SIGHASH_ALL", all)
					for _, ht := range otherTypes {
						d, err := tapscriptSigHash(f.leaf, r.pkScript, r.toSign, ht)
						if err != nil {
							t.Fatal(err)
						}
						check(fmt.Sprintf("hash type %#x", byte(ht)), tapSign(t, priv, d, ht, &aux))
					}
					for _, b := range hashBytes {
						check(fmt.Sprintf("SIGHASH_DEFAULT with %#x added", b), append(append([]byte(nil), def...), b))
						check(fmt.Sprintf("SIGHASH_ALL with %#x in place of 0x01", b), append(append([]byte(nil), all[:64]...), b))
					}
					check("SIGHASH_ALL without its 0x01", all[:64])
				}

				// 2. Signatures over something else, or by another key.
				check("another plaintext", f.sign(t, elsewhere, k, false))
				check("another plaintext, SIGHASH_ALL", f.sign(t, elsewhere, k, true))
				check("the other to_sign version", f.sign(t, otherVersion, k, false))
				check("the 6a00 to_sign", tapSign(t, priv, r.trezorDigest, txscript.SigHashDefault, nil))
				check("the 6a00 to_sign, SIGHASH_ALL", tapSign(t, priv, r.trezorDigestAll, txscript.SigHashAll, nil))
				check("a key outside the leaf", tapSign(t, stranger, r.digest, txscript.SigHashDefault, nil))
				if n > 1 {
					check("another key of the leaf", f.sign(t, r, (k+1)%n, false))
				}

				// 3. Edge values of r and s, and lengths.
				withR := func(v *big.Int) []byte { return append(tapBig32(v), good[32:64]...) }
				withS := func(v *big.Int) []byte { return append(append([]byte(nil), good[:32]...), tapBig32(v)...) }
				one := big.NewInt(1)
				edges := map[string][]byte{
					"r = 0":           withR(new(big.Int)),
					"r = p-1":         withR(new(big.Int).Sub(fieldP, one)),
					"r = p":           withR(fieldP),
					"r = 2^256-1":     withR(maxU),
					"s = 0":           withS(new(big.Int)),
					"s = n-1":         withS(new(big.Int).Sub(curveN, one)),
					"s = n":           withS(curveN),
					"s = n+1":         withS(new(big.Int).Add(curveN, one)),
					"s = 2^256-1":     withS(maxU),
					"64 zero bytes":   make([]byte, 64),
					"63 bytes":        good[:63],
					"66 bytes":        append(append([]byte(nil), good...), 0x01, 0x01),
					"empty":           {},
					"one byte":        {0x01},
					"r = s = 2^256-1": append(tapBig32(maxU), tapBig32(maxU)...),
				}
				if sPlusN := new(big.Int).Add(new(big.Int).SetBytes(good[32:64]), curveN); sPlusN.BitLen() <= 256 {
					edges["s + n"] = withS(sPlusN) // fits for about one signature in 2^128
				}
				for label, sig := range edges {
					check(label, sig)
					if len(sig) == 64 {
						check(label+", 0x01 added", append(append([]byte(nil), sig...), 0x01))
					}
				}

				// 4. Random byte-level mutations of a good signature, either
				// length.
				for j := 0; j < mutations; j++ {
					s := append([]byte(nil), good...)
					if j%2 == 1 {
						s = append([]byte(nil), goodAll...)
					}
					for m := 0; m <= rng.Intn(3); m++ {
						switch rng.Intn(6) {
						case 0: // flip a bit
							p := rng.Intn(len(s))
							s[p] ^= 1 << uint(rng.Intn(8))
						case 1: // set a byte
							s[rng.Intn(len(s))] = byte(rng.Intn(256))
						case 2: // insert a byte
							p := rng.Intn(len(s) + 1)
							s = append(s[:p], append([]byte{byte(rng.Intn(256))}, s[p:]...)...)
						case 3: // delete a byte
							if len(s) > 1 {
								p := rng.Intn(len(s))
								s = append(s[:p], s[p+1:]...)
							}
						case 4: // truncate
							s = s[:1+rng.Intn(len(s))]
						case 5: // append
							s = append(s, byte(rng.Intn(256)))
						}
					}
					check("mutation", s)
				}
			}
			t.Logf("1-of-%d: %d cases, both accept %d, both refuse %d, engine only (other hash types) %d",
				n, total, bothAccept, bothRefuse, engineOnly)
			if bothAccept < 2*nonces {
				t.Fatalf("only %d accepted cases; the accept path is not exercised", bothAccept)
			}
			if engineOnly < len(otherTypes)*nonces {
				t.Fatalf("only %d cases the engine alone accepts; the other hash types are not exercised", engineOnly)
			}
		})
	}
}

// tapBig32 is v as 32 big-endian bytes (v below 2^256).
func tapBig32(v *big.Int) []byte {
	out := make([]byte, 32)
	v.FillBytes(out)
	return out
}
