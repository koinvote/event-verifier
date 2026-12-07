package multisig_test

// Black-box tests of partial signatures, keys, the Trezor 6a00
// variant (D10) and assembling.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/btcsuite/btcd/txscript"

	"koinvote/internal/pkg/multisig"
)

// bbFindFix searches seeds for a 2-of-3 fixture where some key's standard
// signature satisfies pred. Deterministic.
func bbFindFix(t testing.TB, typ multisig.ScriptType, version int32, seed string, pred func(sig []byte) bool) (*bbFix, int) {
	t.Helper()
	for i := 0; i < 20000; i++ {
		f := bbNew(t, typ, 2, 3, true, fmt.Sprintf("%s-%d", seed, i), version)
		d := f.digest(t)
		for j := range f.privs {
			if pred(bbSign(f.privs[j], d, 0x01)) {
				return f, j
			}
		}
	}
	t.Fatalf("bbFindFix(%s): no fixture found", seed)
	return nil, 0
}

type bbEnc struct {
	name string
	sig  []byte
	want []error // nil = must be accepted
}

func TestBlackboxPartialSignatureEncoding(t *testing.T) {
	notStrict := []error{multisig.ErrSignatureNotStrict}
	// Empty or hopelessly short input: "not strict" is the documented
	// category; ErrMalformedSignature would also be a reasonable refusal.
	notStrictOrMalformed := []error{multisig.ErrSignatureNotStrict, multisig.ErrMalformedSignature}
	// Strictly DER-encoded but out-of-range integers: the spec lists "R or S
	// zero" with the malformed cases without naming the error.
	outOfRange := []error{multisig.ErrSignatureNotStrict, multisig.ErrSignatureInvalid}
	invalid := []error{multisig.ErrSignatureInvalid}

	for _, typ := range bbTypes {
		for _, version := range []int32{0, 2} {
			t.Run(fmt.Sprintf("%s/v%d", typ, version), func(t *testing.T) {
				// A key whose signature has a padded (33-byte) R, so that
				// "negative R" can be produced by stripping the padding
				// while keeping the value.
				f, ki := bbFindFix(t, typ, version, "enc-"+string(typ), func(sig []byte) bool {
					return sig[3] == 33
				})
				req := f.request(t)
				good := f.sig(t, ki)
				der := good[:len(good)-1]
				r, s := bbParseDER(t, der)
				if len(r) != 33 || r[0] != 0 {
					t.Fatalf("fixture: R not padded")
				}
				hiPad, hiUnpad := bbHighS(t, good)
				cp := func(b []byte) []byte { return append([]byte{}, b...) }
				with := func(b []byte, i int, v byte) []byte { c := cp(b); c[i] = v; return c }
				sh := func(d []byte, ht byte) []byte { return append(cp(d), ht) }
				nBytes := bbMinInt(bbN)
				nPlus1 := bbMinInt(new(big.Int).Add(bbN, big.NewInt(1)))
				flipS := cp(s)
				flipS[len(flipS)-1] ^= 0x01
				flipR := cp(r)
				flipR[len(flipR)-1] ^= 0x01

				cases := []bbEnc{
					{"valid 72-byte signature (33-byte R)", good, nil},
					{"high S", hiPad, notStrict},
					{"high S without padding (negative S)", hiUnpad, notStrict},
					{"negative R (padding stripped)", sh(bbDER(r[1:], s), 1), notStrict},
					{"R with extra 0x00", sh(bbDER(append([]byte{0}, r...), s), 1), notStrict},
					{"S with extra 0x00", sh(bbDER(r, append([]byte{0}, s...)), 1), notStrict},
					{"outer tag 0x31", sh(with(der, 0, 0x31), 1), notStrict},
					{"outer length +1", sh(with(der, 1, der[1]+1), 1), notStrict},
					{"outer length -1", sh(with(der, 1, der[1]-1), 1), notStrict},
					{"R tag 0x03", sh(with(der, 2, 0x03), 1), notStrict},
					{"S tag 0x03", sh(with(der, 4+len(r), 0x03), 1), notStrict},
					{"R length 0", sh(bbDER(nil, s), 1), notStrict},
					{"S length 0", sh(bbDER(r, nil), 1), notStrict},
					{"R length overruns", sh(with(der, 3, byte(len(r)+5)), 1), notStrict},
					{"S length overruns", sh(with(der, 5+len(r), byte(len(s)+1)), 1), notStrict},
					{"garbage byte inside DER", func() []byte { d := append(cp(der), 0x00); d[1]++; return sh(d, 1) }(), notStrict},
					{"extra byte after sighash", append(cp(good), 0x01), notStrict},
					{"missing sighash byte", cp(der), notStrict},
					{"73 bytes (high S, padded R)", hiPad, notStrict},
					{"74 bytes", append(cp(hiPad), 0x01), notStrict},
					{"sighash 0x00", sh(der, 0x00), notStrict},
					{"sighash 0x02 (NONE)", sh(der, 0x02), notStrict},
					{"sighash 0x03 (SINGLE)", sh(der, 0x03), notStrict},
					{"sighash 0x04", sh(der, 0x04), notStrict},
					{"sighash 0x41", sh(der, 0x41), notStrict},
					{"sighash 0x81 (ALL|ANYONECANPAY)", sh(der, 0x81), notStrict},
					{"sighash 0x82", sh(der, 0x82), notStrict},
					{"sighash 0x83", sh(der, 0x83), notStrict},
					{"sighash 0xff", sh(der, 0xff), notStrict},
					{"properly signed ALL|ANYONECANPAY", f.signedOver(t, f.toSign(), txscript.SigHashAll|txscript.SigHashAnyOneCanPay, 0x81, []int{ki})[0], notStrict},
					{"properly signed NONE", f.signedOver(t, f.toSign(), txscript.SigHashNone, 0x02, []int{ki})[0], notStrict},
					{"properly signed SINGLE", f.signedOver(t, f.toSign(), txscript.SigHashSingle, 0x03, []int{ki})[0], notStrict},
					{"empty", []byte{}, notStrictOrMalformed},
					{"nil", nil, notStrictOrMalformed},
					{"only the sighash byte", []byte{0x01}, notStrictOrMalformed},
					{"empty DER sequence", []byte{0x30, 0x00, 0x01}, notStrictOrMalformed},
					{"R = 0", sh(bbDER([]byte{0x00}, s), 1), outOfRange},
					{"S = 0", sh(bbDER(r, []byte{0x00}), 1), outOfRange},
					{"R = N", sh(bbDER(nBytes, s), 1), outOfRange},
					{"S = N", sh(bbDER(r, nBytes), 1), outOfRange},
					{"R = N+1", sh(bbDER(nPlus1, s), 1), outOfRange},
					{"R = 1", sh(bbDER([]byte{0x01}, s), 1), invalid},
					{"bit flipped in S", sh(bbDER(r, flipS), 1), invalid},
					{"bit flipped in R", sh(bbDER(flipR, s), 1), invalid},
				}
				if len(good) != 72 {
					t.Fatalf("fixture: expected a 72-byte signature, got %d", len(good))
				}
				if len(hiPad) != 73 {
					t.Fatalf("fixture: expected a 73-byte high-S signature, got %d", len(hiPad))
				}

				others := []int{}
				for i := range f.keys {
					if i != ki {
						others = append(others, i)
					}
				}
				for _, c := range cases {
					idx, err := req.CheckPartialSignature(f.keys[ki], c.sig)
					if c.want == nil {
						if err != nil || idx != ki {
							t.Errorf("%s: CheckPartialSignature = %d, %v; want accepted", c.name, idx, err)
						}
						continue
					}
					bbWant(t, c.name+" ("+hex.EncodeToString(c.sig)+")", err, c.want...)
					if errors.Is(err, multisig.ErrTrezorVariant) {
						t.Errorf("%s: misreported as the Trezor variant", c.name)
					}

					// A bad signature must never block a request
					// that has m good ones.
					store := map[int][]byte{ki: c.sig}
					for _, o := range others {
						store[o] = f.sig(t, o)
					}
					asmd, err := req.AssembleAnyCombination(store)
					full, used := asmd.Full, asmd.KeyIndices
					if err != nil {
						t.Errorf("%s: AssembleAnyCombination with %d good signatures failed: %v", c.name, len(others), err)
					} else {
						if !reflect.DeepEqual(used, others) {
							t.Errorf("%s: AssembleAnyCombination used %v, want %v", c.name, used, others)
						}
						if _, err := multisig.VerifyFull(f.addr, f.msg, full, f.net); err != nil {
							t.Errorf("%s: VerifyFull(AssembleAnyCombination): %v", c.name, err)
						}
					}
					// Plain Assemble with the bad one among the m it picks
					// must refuse rather than emit an unverifiable string.
					pick := map[int][]byte{ki: c.sig, others[0]: f.sig(t, others[0])}
					if out, err := req.Assemble(pick); err == nil {
						t.Errorf("%s: Assemble accepted a bad signature and returned %.40s...", c.name, out)
					}
				}
			})
		}
	}

	t.Run("short signatures are accepted", func(t *testing.T) {
		for _, typ := range bbTypes {
			f, ki := bbFindFix(t, typ, 0, "short-"+string(typ), func(sig []byte) bool { return len(sig) <= 70 })
			sig := f.sig(t, ki)
			req := f.request(t)
			if idx, err := req.CheckPartialSignature(f.keys[ki], sig); err != nil || idx != ki {
				t.Errorf("%s: %d-byte signature refused: %v", typ, len(sig), err)
			}
			// What the upload check accepts, the engine must accept.
			other := (ki + 1) % 3
			lo, hi := ki, other
			if lo > hi {
				lo, hi = hi, lo
			}
			full, err := req.Assemble(map[int][]byte{ki: sig, other: f.sig(t, other)})
			if err != nil || full != f.full(t, lo, hi) {
				t.Errorf("%s: Assemble with a %d-byte signature: %v", typ, len(sig), err)
			} else if _, err := multisig.VerifyFull(f.addr, f.msg, full, f.net); err != nil {
				t.Errorf("%s: VerifyFull with a %d-byte signature: %v", typ, len(sig), err)
			}
		}
	})
}

// ---------------------------------------------------------------- keys

func TestBlackboxKeyNotInScript(t *testing.T) {
	for _, typ := range bbTypes {
		f := bbNew(t, typ, 2, 3, false, "keys-"+string(typ), 0)
		req := f.request(t)
		tpl, err := multisig.ParseTemplate(f.script)
		if err != nil {
			t.Fatal(err)
		}
		outsider := bbPriv("keys/outsider")
		d := f.digest(t)
		sig0 := f.sig(t, 0)
		flipped := append([]byte{}, f.keys[0]...)
		flipped[0] ^= 0x01 // 02 <-> 03: the negated point

		notIn := map[string][]byte{
			"outsider key":                      bbPub(outsider),
			"uncompressed form of template key": bbUncompressed(f.privs[0]),
			"hybrid form of template key":       bbHybrid(f.privs[0]),
			"negated template key (02<->03)":    flipped,
			"x-only template key":               f.keys[0][1:],
			"empty":                             {},
			"template key with trailing byte":   append(append([]byte{}, f.keys[0]...), 0x00),
		}
		for name, pk := range notIn {
			sig := sig0
			if name == "outsider key" {
				sig = bbSign(outsider, d, 0x01)
			}
			_, err := req.CheckPartialSignature(pk, sig)
			bbWant(t, fmt.Sprintf("%s %s", typ, name), err, multisig.ErrKeyNotInScript)
			if _, ok := tpl.KeyIndex(pk); ok {
				t.Errorf("%s: Template.KeyIndex(%s) found it", typ, name)
			}
		}

		// Key in the script, signature by someone else.
		_, err = req.CheckPartialSignature(f.keys[1], sig0)
		bbWant(t, string(typ)+" key 1 with key 0's signature", err, multisig.ErrSignatureInvalid)
		_, err = req.CheckPartialSignature(f.keys[0], bbSign(outsider, d, 0x01))
		bbWant(t, string(typ)+" key 0 with an outsider's signature", err, multisig.ErrSignatureInvalid)
	}
}

// ---------------------------------------------------------------- Trezor 6a00

type bbTrezorCase struct {
	Source          string `json:"source"`
	Model           string `json:"model"`
	ScriptType      string `json:"script_type"`
	Address         string `json:"address"`
	WitnessScript   string `json:"witness_script"`
	Message         string `json:"message"`
	ToSpendTxid     string `json:"to_spend_txid"`
	TxVersion       int    `json:"tx_version"`
	SighashStandard string `json:"sighash_standard"`
	SighashTrezor   string `json:"sighash_trezor"`
	Pubkey          string `json:"pubkey"`
	Signature       string `json:"signature"`
	FulTrezor       string `json:"ful_trezor_variant"`
}

func bbTrezorCases(t testing.TB) []bbTrezorCase {
	var d struct {
		Cases []bbTrezorCase `json:"cases"`
	}
	bbLoadJSON(t, "trezor-emulator-6a00.json", &d)
	if len(d.Cases) == 0 {
		t.Fatal("no Trezor cases")
	}
	return d.Cases
}

// bbWantTrezor: the error must be the Trezor variant and, per the spec,
// distinct from a plain invalid signature.
func bbWantTrezor(t testing.TB, ctx string, err error) {
	t.Helper()
	bbWant(t, ctx, err, multisig.ErrTrezorVariant)
	if errors.Is(err, multisig.ErrSignatureInvalid) {
		t.Errorf("%s: Trezor variant error also matches ErrSignatureInvalid (spec: distinct from plain invalid)", ctx)
	}
}

func TestBlackboxTrezorVariant(t *testing.T) {
	t.Run("emulator signatures", func(t *testing.T) {
		for i, c := range bbTrezorCases(t) {
			ctx := fmt.Sprintf("case %d %s %s", i, c.Model, c.ScriptType)
			typ := multisig.ScriptType(c.ScriptType)
			script := bbHex(t, c.WitnessScript)
			req, err := multisig.NewRequest(multisig.RequestParams{Address: c.Address, ScriptType: typ, Script: script, Message: c.Message, TxVersion: int32(c.TxVersion), Net: bbMain})
			if err != nil {
				t.Fatalf("%s: NewRequest: %v", ctx, err)
			}
			if got := hex.EncodeToString(req.SigHash()); got != c.SighashStandard {
				t.Errorf("%s: SigHash %s, testdata standard digest %s", ctx, got, c.SighashStandard)
			}
			pub, sig := bbHex(t, c.Pubkey), bbHex(t, c.Signature)
			_, err = req.CheckPartialSignature(pub, sig)
			bbWantTrezor(t, ctx, err)

			// The same signature for another message or version is plain invalid.
			for name, p := range map[string]multisig.RequestParams{
				"other message": {Address: c.Address, ScriptType: typ, Script: script, Message: c.Message + "!", TxVersion: int32(c.TxVersion), Net: bbMain},
				"other version": {Address: c.Address, ScriptType: typ, Script: script, Message: c.Message, TxVersion: int32(2 - c.TxVersion), Net: bbMain},
			} {
				r2, err := multisig.NewRequest(p)
				if err != nil {
					t.Fatal(err)
				}
				_, err = r2.CheckPartialSignature(pub, sig)
				bbWant(t, ctx+" "+name, err, multisig.ErrSignatureInvalid)
				if errors.Is(err, multisig.ErrTrezorVariant) {
					t.Errorf("%s %s: another request's 6a00 signature reported as Trezor variant of this one", ctx, name)
				}
			}

			if c.FulTrezor != "" {
				_, err := multisig.VerifyFull(c.Address, c.Message, c.FulTrezor, bbMain)
				bbWant(t, ctx+" ful_trezor_variant", err, multisig.ErrTrezorVariant, multisig.ErrMalformedSignature)
			}
		}
	})

	t.Run("constructed", func(t *testing.T) {
		for _, typ := range bbTypes {
			for _, version := range []int32{0, 2} {
				f := bbNew(t, typ, 2, 3, true, "trezor-"+string(typ), version)
				ctx := f.label()
				req := f.request(t)
				tz := f.signedOver(t, f.trezorToSign(), txscript.SigHashAll, 0x01, []int{0, 1, 2})
				for i := range tz {
					_, err := req.CheckPartialSignature(f.keys[i], tz[i])
					bbWantTrezor(t, fmt.Sprintf("%s key %d 6a00", ctx, i), err)
				}
				// Other non-standard outputs are not the Trezor variant.
				for _, out := range [][]byte{{0x6a, 0x01, 0x00}, {0x6a, 0x6a}, {}, {0x51}} {
					tx := bbToSign(f.toSpend(), f.version, out)
					s := f.signedOver(t, tx, txscript.SigHashAll, 0x01, []int{0})[0]
					_, err := req.CheckPartialSignature(f.keys[0], s)
					bbWant(t, fmt.Sprintf("%s output %x", ctx, out), err, multisig.ErrSignatureInvalid)
				}
				// A 6a00 signature for another message is plain invalid here.
				o := f.withMsg(t, f.msg+"x")
				s := o.signedOver(t, o.trezorToSign(), txscript.SigHashAll, 0x01, []int{0})[0]
				_, err := req.CheckPartialSignature(f.keys[0], s)
				bbWant(t, ctx+" other message's 6a00", err, multisig.ErrSignatureInvalid)

				// A fully signed 6a00 to_sign is refused by VerifyFull.
				tx := f.trezorToSign()
				bbApply(f.typ, tx, f.script, bbStack(tz[:2]))
				if err := bbEngine(f.spk, tx); err != nil {
					t.Fatalf("fixture: engine refuses our 6a00 spend: %v", err)
				}
				res, err := multisig.VerifyFull(f.addr, f.msg, bbEncode(t, tx), f.net)
				bbWant(t, ctx+" full 6a00", err, multisig.ErrTrezorVariant, multisig.ErrMalformedSignature)
				if errors.Is(err, multisig.ErrTrezorVariant) && (res.M != 2 || res.N != 3) {
					t.Errorf("%s: DOC(result filled on ErrTrezorVariant): %+v", ctx, res)
				}

				// Mixed: one standard, one 6a00 in a standard to_sign.
				mixed := f.toSign()
				bbApply(f.typ, mixed, f.script, bbStack([][]byte{f.sig(t, 0), tz[1]}))
				_, err = multisig.VerifyFull(f.addr, f.msg, bbEncode(t, mixed), f.net)
				bbWant(t, ctx+" mixed full", err)
				if out, err := req.Assemble(map[int][]byte{0: f.sig(t, 0), 1: tz[1]}); err == nil {
					t.Errorf("%s: Assemble accepted a 6a00 signature: %.40s", ctx, out)
				}

				// AssembleAnyCombination skips it.
				asmd, err := req.AssembleAnyCombination(map[int][]byte{0: tz[0], 1: f.sig(t, 1), 2: f.sig(t, 2)})
				full, used := asmd.Full, asmd.KeyIndices
				if err != nil || !reflect.DeepEqual(used, []int{1, 2}) {
					t.Errorf("%s: AssembleAnyCombination around a 6a00 signature = %v, %v", ctx, used, err)
				} else if _, err := multisig.VerifyFull(f.addr, f.msg, full, f.net); err != nil {
					t.Errorf("%s: VerifyFull: %v", ctx, err)
				}
			}
		}
	})
}

// ---------------------------------------------------------------- assembling

func TestBlackboxAssemble(t *testing.T) {
	for _, typ := range bbTypes {
		t.Run(string(typ), func(t *testing.T) {
			f := bbNew(t, typ, 3, 5, false, "asm-"+string(typ), 2)
			req := f.request(t)
			all := f.sigs(t)

			// Fewer than m.
			for name, sigs := range map[string]map[int][]byte{
				"nil":   nil,
				"empty": {},
				"m-1":   {0: all[0], 3: all[3]},
			} {
				_, err := req.Assemble(sigs)
				bbWant(t, "Assemble "+name, err, multisig.ErrNotEnoughSignatures)
				_, err = req.AssembleAnyCombination(sigs)
				bbWant(t, "AssembleAnyCombination "+name, err, multisig.ErrNotEnoughSignatures)
			}
			// m-1 good plus junk.
			_, err := req.AssembleAnyCombination(map[int][]byte{0: all[0], 1: all[1], 2: {0x30, 0x01}, 3: f.withMsg(t, "other").sig(t, 3)})
			bbWant(t, "AssembleAnyCombination m-1 good + junk", err, multisig.ErrNotEnoughSignatures)

			// Out-of-range indices.
			for _, bad := range []int{-1, 5, 99} {
				_, err := req.Assemble(map[int][]byte{bad: all[0], 1: all[1], 2: all[2]})
				bbWant(t, fmt.Sprintf("Assemble with index %d", bad), err)
				asmd, err := req.AssembleAnyCombination(map[int][]byte{bad: all[0], 1: all[1], 2: all[2], 4: all[4]})
				full, used := asmd.Full, asmd.KeyIndices
				if err != nil || !reflect.DeepEqual(used, []int{1, 2, 4}) {
					t.Errorf("AssembleAnyCombination with index %d plus 3 good = %v, %v", bad, used, err)
				} else if _, err := multisig.VerifyFull(f.addr, f.msg, full, f.net); err != nil {
					t.Errorf("VerifyFull: %v", err)
				}
			}

			// A good signature stored under the wrong index.
			asmd, err := req.AssembleAnyCombination(map[int][]byte{0: all[1], 2: all[2], 3: all[3], 4: all[4]})
			full, used := asmd.Full, asmd.KeyIndices
			if err != nil || !reflect.DeepEqual(used, []int{2, 3, 4}) {
				t.Errorf("signature under wrong index: used %v, %v", used, err)
			} else if _, err := multisig.VerifyFull(f.addr, f.msg, full, f.net); err != nil {
				t.Errorf("VerifyFull: %v", err)
			}
			// Plain Assemble: OP_CHECKMULTISIG matches signatures to keys in
			// order, so key 1's signature placed first still matches key 1.
			// Either a refusal or a valid full signature by keys 1,2,3 is fine;
			// anything it returns must verify.
			if out, err := req.Assemble(map[int][]byte{0: all[1], 2: all[2], 3: all[3]}); err == nil {
				res, verr := multisig.VerifyFull(f.addr, f.msg, out, f.net)
				if verr != nil || !reflect.DeepEqual(res.KeyIndices, []int{1, 2, 3}) {
					t.Errorf("Assemble with a mislabelled signature returned an unverifiable or mislabelled result: %+v, %v", res, verr)
				}
			}

			// Bad signatures at the lowest indices.
			bad := map[string][]byte{
				"other message": f.withMsg(t, "other").sig(t, 0),
				"other version": f.withVersion(0).sig(t, 0),
				"garbage":       {0xde, 0xad, 0xbe, 0xef},
				"empty":         {},
			}
			hi, _ := bbHighS(t, all[0])
			bad["high S"] = hi
			for name, b := range bad {
				store := map[int][]byte{0: b, 1: all[1], 2: all[2], 3: all[3]}
				before := fmt.Sprint(store)
				asmd, err := req.AssembleAnyCombination(store)
				full, used := asmd.Full, asmd.KeyIndices
				if err != nil || !reflect.DeepEqual(used, []int{1, 2, 3}) {
					t.Errorf("bad %s at index 0: used %v, %v", name, used, err)
					continue
				}
				res, err := multisig.VerifyFull(f.addr, f.msg, full, f.net)
				if err != nil || !reflect.DeepEqual(res.KeyIndices, used) {
					t.Errorf("bad %s: VerifyFull = %+v, %v", name, res, err)
				}
				if fmt.Sprint(store) != before {
					t.Errorf("AssembleAnyCombination modified its input map")
				}
			}

			// Determinism and no mutation.
			pick := map[int][]byte{4: all[4], 1: all[1], 2: all[2]}
			before := fmt.Sprint(pick)
			a1, err1 := req.Assemble(pick)
			a2, err2 := req.Assemble(pick)
			if err1 != nil || err2 != nil || a1 != a2 {
				t.Errorf("Assemble not deterministic: %v %v", err1, err2)
			}
			if fmt.Sprint(pick) != before {
				t.Errorf("Assemble modified its input map")
			}
			if a1 != f.full(t, 1, 2, 4) {
				t.Errorf("Assemble({4,1,2}) is not the independent full(1,2,4)")
			}
		})
	}

	t.Run("7-of-15 with eight bad signatures at the front", func(t *testing.T) {
		f := bbNew(t, multisig.P2WSH, 7, 15, true, "asm-15", 0)
		req := f.request(t)
		all := f.sigs(t)
		store := map[int][]byte{}
		other := f.withMsg(t, "other")
		for i := 0; i < 8; i++ {
			store[i] = other.sig(t, i)
		}
		want := []int{}
		for i := 8; i < 15; i++ {
			store[i] = all[i]
			want = append(want, i)
		}
		start := time.Now()
		asmd, err := req.AssembleAnyCombination(store)
		full, used := asmd.Full, asmd.KeyIndices
		el := time.Since(start)
		if err != nil || !reflect.DeepEqual(used, want) {
			t.Fatalf("used %v, %v", used, err)
		}
		if _, err := multisig.VerifyFull(f.addr, f.msg, full, f.net); err != nil {
			t.Errorf("VerifyFull: %v", err)
		}
		t.Logf("AssembleAnyCombination 7-of-15 with 8 bad: %v", el)
		if el > 30*time.Second {
			t.Errorf("took %v", el)
		}
	})

	t.Run("lowest m first when all are good", func(t *testing.T) {
		f := bbNew(t, multisig.P2SH, 2, 3, true, "asm-lowest", 0)
		asmd, err := f.request(t).AssembleAnyCombination(f.sigs(t))
		used := asmd.KeyIndices
		if err != nil || !reflect.DeepEqual(used, []int{0, 1}) {
			t.Errorf("DOC(first combination in order): used %v, %v", used, err)
		}
	})
}

// ---------------------------------------------------------------- doc contract

// TestBlackboxDocContractImmutability checks the documented promise that a
// Request is immutable: caller-owned slices must not alias its state. Not in
// the spec proper; a failure here is a doc/implementation mismatch.
func TestBlackboxDocContractImmutability(t *testing.T) {
	for _, typ := range bbTypes {
		f := bbNew(t, typ, 2, 3, true, "immut-"+string(typ), 0)
		p := f.params()
		req, err := multisig.NewRequest(p)
		if err != nil {
			t.Fatal(err)
		}
		want := append([]byte{}, req.SigHash()...)
		for i := range p.Script {
			p.Script[i] = 0
		}
		if !bytes.Equal(req.SigHash(), want) {
			t.Errorf("%s: mutating the Script passed to NewRequest changed SigHash", typ)
		}
		if _, err := req.CheckPartialSignature(f.keys[0], f.sig(t, 0)); err != nil {
			t.Errorf("%s: after mutating the caller's Script: %v", typ, err)
		}
		h := req.SigHash()
		h[0] ^= 0xff
		if !bytes.Equal(req.SigHash(), want) {
			t.Errorf("%s: mutating the slice returned by SigHash changed the request", typ)
		}
		k := req.Keys()
		k[0][5] ^= 0xff
		k[1] = nil
		if !reflect.DeepEqual(req.Keys(), f.keys) {
			t.Errorf("%s: mutating the slice returned by Keys changed the request", typ)
		}
		if _, err := req.CheckPartialSignature(f.keys[0], f.sig(t, 0)); err != nil {
			t.Errorf("%s: after mutating Keys(): %v", typ, err)
		}
		if full, err := req.Assemble(map[int][]byte{0: f.sig(t, 0), 1: f.sig(t, 1)}); err != nil || full != f.full(t, 0, 1) {
			t.Errorf("%s: Assemble after mutations: %v", typ, err)
		}
	}
}

// TestBlackboxConcurrentUse: "safe for concurrent use" (doc). Meaningful with -race.
func TestBlackboxConcurrentUse(t *testing.T) {
	f := bbNew(t, multisig.P2WSH, 2, 3, true, "concurrent", 0)
	req := f.request(t)
	all := f.sigs(t)
	want := f.full(t, 0, 1)
	done := make(chan string, 16)
	for g := 0; g < 16; g++ {
		go func(g int) {
			i := g % 3
			if _, err := req.CheckPartialSignature(f.keys[i], all[i]); err != nil {
				done <- err.Error()
				return
			}
			out, err := req.Assemble(map[int][]byte{0: all[0], 1: all[1]})
			if err != nil || out != want {
				done <- fmt.Sprint("assemble ", err)
				return
			}
			done <- ""
		}(g)
	}
	var errs []string
	for g := 0; g < 16; g++ {
		if s := <-done; s != "" {
			errs = append(errs, s)
		}
	}
	sort.Strings(errs)
	if len(errs) > 0 {
		t.Errorf("concurrent use failed: %v", errs)
	}
}
