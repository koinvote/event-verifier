package multisig

import (
	"errors"
	"math/big"
	"math/rand"
	"os"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/txscript"
)

// Differential test: for a
// 1-of-1 template the engine's verdict on a spend is exactly its verdict on
// the one signature. Compare it with the upload check over many genuine,
// edge-value and mutated signatures.
//
//	upload accepts  => engine must accept            (the blocking direction)
//	engine accepts and sighash byte is 0x01 => upload must accept (no needless refusals)
//
// Full size: 400 nonces and 6,000 mutations per script
// type, 46,841 cases, 10-45 s. By default it runs a tenth of that; set
// MULTISIG_LONG_TESTS=1 for the full size.
func TestDifferentialUploadVsEngine(t *testing.T) {
	nonces, mutations := 40, 600
	if os.Getenv("MULTISIG_LONG_TESTS") != "" {
		nonces, mutations = 400, 6000
	}
	rng := rand.New(rand.NewSource(20261206))
	n := btcec.S256().N
	for _, st := range allTypes {
		t.Run(string(st), func(t *testing.T) {
			f := newFixture(t, "diff", 1, 1, st, false, mainnet)
			msg := plaintext("single", "A", "ev-diff", "1", "n")
			r := f.request(t, msg, 0)
			pkScript, _ := txscript.PayToAddrScript(r.address)
			digest := r.SigHash()

			engineAccepts := func(sig []byte) (bool, error) {
				tx := toSignFor(r)
				if err := setSpend(tx.TxIn[0], st, f.script, [][]byte{sig}); err != nil {
					return false, err
				}
				err := runEngine(pkScript, tx)
				return err == nil, err
			}

			var total, bothAccept, bothRefuse, engineOnly int
			check := func(label string, sig []byte) {
				total++
				_, upErr := r.CheckPartialSignature(f.pub(0), sig)
				up := upErr == nil
				eng, engErr := engineAccepts(sig)
				switch {
				case up && eng:
					bothAccept++
				case !up && !eng:
					bothRefuse++
				case up && !eng:
					t.Fatalf("BLOCKING MISMATCH %s: upload accepts, engine refuses (%v): %x", label, engErr, sig)
				case !up && eng:
					engineOnly++
					if len(sig) > 0 && sig[len(sig)-1] == 0x01 {
						t.Fatalf("mismatch %s: engine accepts a SIGHASH_ALL signature the upload refuses (%v): %x", label, upErr, sig)
					}
				}
				// VerifyFull must agree with the upload check for a 1-of-1.
				tx := toSignFor(r)
				if err := setSpend(tx.TxIn[0], st, f.script, [][]byte{sig}); err == nil {
					_, vErr := VerifyFull(f.address, msg, fullOf(t, tx), mainnet)
					if (vErr == nil) != up {
						t.Fatalf("%s: VerifyFull err=%v but upload err=%v: %x", label, vErr, upErr, sig)
					}
				}
			}

			// 1. Many genuine signatures. ecdsa.Sign is deterministic
			// (RFC 6979), so (r, s) are computed here from random nonces.
			priv := f.privs[0]
			d := new(big.Int).SetBytes(priv.Serialize())
			z := new(big.Int).SetBytes(digest)
			mkSig := func(k *big.Int) (rr, ss *big.Int) {
				var ks btcec.ModNScalar
				ks.SetByteSlice(k.Bytes())
				var R btcec.JacobianPoint
				btcec.ScalarBaseMultNonConst(&ks, &R)
				R.ToAffine()
				rx := new(big.Int).SetBytes(R.X.Bytes()[:])
				rx.Mod(rx, n)
				kinv := new(big.Int).ModInverse(k, n)
				s := new(big.Int).Mul(rx, d)
				s.Add(s, z)
				s.Mul(s, kinv)
				s.Mod(s, n)
				return rx, s
			}
			for i := 0; i < nonces; i++ {
				k := new(big.Int).Rand(rng, n)
				if k.Sign() == 0 {
					continue
				}
				rr, ss := mkSig(k)
				if rr.Sign() == 0 || ss.Sign() == 0 {
					continue
				}
				low := new(big.Int).Set(ss)
				high := new(big.Int).Sub(n, ss)
				if low.Cmp(halfOrder) > 0 {
					low, high = high, low
				}
				for _, ht := range []byte{0x01, 0x00, 0x02, 0x03, 0x81, 0x82, 0x83, 0x41, 0xff} {
					check("genuine low-S", append(derEncode(derInt(rr), derInt(low)), ht))
					check("genuine high-S", append(derEncode(derInt(rr), derInt(high)), ht))
				}
				// Non-minimal and odd encodings of the same numbers.
				check("R padded", append(derEncode(append([]byte{0}, derInt(rr)...), derInt(low)), 0x01))
				check("S padded", append(derEncode(derInt(rr), append([]byte{0}, derInt(low)...)), 0x01))
				check("R unpadded (may be negative)", append(derEncode(rr.Bytes(), derInt(low)), 0x01))
				check("S unpadded (may be negative)", append(derEncode(derInt(rr), low.Bytes()), 0x01))
				check("R + N", append(derEncode(derInt(new(big.Int).Add(rr, n)), derInt(low)), 0x01))
				check("S + N", append(derEncode(derInt(rr), derInt(new(big.Int).Add(low, n))), 0x01))
			}

			// The special nonce k = 1/2 gives the shortest known R (21 bytes).
			half := new(big.Int).ModInverse(big.NewInt(2), n)
			rr, ss := mkSig(half)
			if ss.Cmp(halfOrder) > 0 {
				ss.Sub(n, ss)
			}
			short := append(derEncode(derInt(rr), derInt(ss)), 0x01)
			if len(derInt(rr)) != 21 {
				t.Fatalf("short R is %d bytes", len(derInt(rr)))
			}
			check("short R", short)
			if _, err := r.CheckPartialSignature(f.pub(0), short); err != nil {
				t.Fatalf("short-R genuine signature refused: %v", err)
			}

			// 2. Edge values.
			one := []byte{1}
			good := signDigest(priv, digest)
			gr, gs := derParts(t, good[:len(good)-1])
			edges := map[string][]byte{
				"R=0":         append(derEncode([]byte{0}, derInt(gs)), 1),
				"S=0":         append(derEncode(derInt(gr), []byte{0}), 1),
				"R=N":         append(derEncode(derInt(n), derInt(gs)), 1),
				"S=N":         append(derEncode(derInt(gr), derInt(n)), 1),
				"R=N-1":       append(derEncode(derInt(new(big.Int).Sub(n, big.NewInt(1))), derInt(gs)), 1),
				"S=halfOrder": append(derEncode(derInt(gr), derInt(halfOrder)), 1),
				"R=1,S=1":     append(derEncode(one, one), 1),
				"R empty":     append(derEncode(nil, derInt(gs)), 1),
				"S empty":     append(derEncode(derInt(gr), nil), 1),
				"only 0x01":   {1},
				"only 0x30":   {0x30},
				"empty":       {},
				"R 2^256":     append(derEncode(derInt(new(big.Int).Lsh(big.NewInt(1), 256)), derInt(gs)), 1),
			}
			for label, sig := range edges {
				if len(sig) == 0 && st == P2SH {
					continue // cannot be written into a scriptSig by setSpend
				}
				check(label, sig)
			}

			// 3. Random byte-level mutations of a good signature.
			for i := 0; i < mutations; i++ {
				s := append([]byte{}, good...)
				for j := 0; j <= rng.Intn(3); j++ {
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
				if len(s) == 0 {
					continue
				}
				check("mutation", s)
			}
			t.Logf("%s: %d cases, both accept %d, both refuse %d, engine-only (other sighash types) %d",
				st, total, bothAccept, bothRefuse, engineOnly)
			if bothAccept < nonces {
				t.Fatalf("only %d accepted cases; the test is not exercising the accept path", bothAccept)
			}
		})
	}
}

// The same question for an m-of-n: every signature that passes the upload
// check individually must give an assembled spend the engine accepts, for
// every choice of signers.
func TestEverySubsetAssembles(t *testing.T) {
	for _, st := range allTypes {
		f := newFixture(t, "subset", 3, 5, st, false, mainnet)
		r := f.request(t, "subset", 2)
		all := f.signAll(r, 0, 1, 2, 3, 4)
		for mask := 0; mask < 1<<5; mask++ {
			sigs := map[int][]byte{}
			for i := 0; i < 5; i++ {
				if mask&(1<<i) != 0 {
					sigs[i] = all[i]
				}
			}
			a, err := r.AssembleAnyCombination(sigs)
			full, used := a.Full, a.KeyIndices
			if len(sigs) < 3 {
				if !errors.Is(err, ErrNotEnoughSignatures) {
					t.Fatalf("%s mask %b: %v", st, mask, err)
				}
				continue
			}
			if err != nil || a.Tries != 1 {
				t.Fatalf("%s mask %b: %v after %d tries", st, mask, err, a.Tries)
			}
			res, err := VerifyFull(f.address, "subset", full, mainnet)
			if err != nil || !equalInts(res.KeyIndices, used) {
				t.Fatalf("%s mask %b: %v %v vs %v", st, mask, err, res.KeyIndices, used)
			}
		}
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
