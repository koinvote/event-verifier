package multisig

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/txscript"
)

// Fuzz targets for VerifyFull and the upload check. Without
// -fuzz, go test runs only their seed corpus.

type rvSeed struct {
	f    *fixture
	msg  string
	raw  []byte
	full string
}

func rvSeeds(t testing.TB) []rvSeed {
	var out []rvSeed
	for _, st := range allTypes {
		for _, version := range []int32{0, 2} {
			f := newFixture(t, "rvfuzz", 2, 3, st, false, mainnet)
			msg := plaintext("single", "A", "ev-fuzz", "1", "n")
			r := f.request(t, msg, version)
			full, err := r.Assemble(f.signAll(r, 0, 2))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := base64.StdEncoding.DecodeString(full[len(FullPrefix):])
			out = append(out, rvSeed{f, msg, raw, full})
		}
	}
	return out
}

// Mutating the bytes of a valid full signature must never give another string
// that verifies (third-party malleability), and must never panic.
func FuzzVerifyFull(f *testing.F) {
	seeds := rvSeeds(f)
	for i, s := range seeds {
		f.Add(uint8(i), s.raw)
	}
	f.Add(uint8(0), []byte{0, 0, 0, 0, 0xfe, 0xff, 0xff, 0x0f, 0x00})
	f.Fuzz(func(t *testing.T, which uint8, raw []byte) {
		s := seeds[int(which)%len(seeds)]
		full := FullPrefix + base64.StdEncoding.EncodeToString(raw)
		res, err := VerifyFull(s.f.address, s.msg, full, mainnet)
		if err == nil {
			ok := false
			for _, o := range seeds {
				if o.f.address == s.f.address && bytes.Equal(o.raw, raw) {
					ok = true
				}
			}
			if !ok {
				t.Fatalf("a mutated full signature verifies: %x (%+v)", raw, res)
			}
		}
		// Also as a raw string (not necessarily base64).
		_, _ = VerifyFull(s.f.address, s.msg, string(raw), mainnet)
	})
}

func FuzzParseTemplate(f *testing.F) {
	fx := newFixture(f, "rvfuzz-t", 2, 3, P2WSH, false, mainnet)
	f.Add(fx.script)
	f.Add([]byte{0x51, 0x51, 0xae})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, script []byte) {
		tmpl, err := ParseTemplate(script)
		if err != nil {
			if tmpl != nil {
				t.Fatal("template returned with an error")
			}
			return
		}
		if tmpl.M < 1 || tmpl.M > tmpl.N() || tmpl.N() > MaxKeys || len(script) > MaxTemplateSize || len(script) != 3+34*tmpl.N() {
			t.Fatalf("accepted %x as %d-of-%d", script, tmpl.M, tmpl.N())
		}
		again, err := BuildScript(tmpl.M, tmpl.Keys)
		if err != nil || !bytes.Equal(again, script) {
			t.Fatalf("round trip: %v", err)
		}
		// btcd must agree it is a multisig with the same numbers.
		if txscript.GetScriptClass(script) != txscript.MultiSigTy {
			t.Fatalf("btcd does not class %x as multisig", script)
		}
		n, m, err := txscript.CalcMultiSigStats(script)
		if err != nil || n != tmpl.N() || m != tmpl.M {
			t.Fatalf("btcd stats %d-of-%d, %v", m, n, err)
		}
	})
}

// The strict-signature parser against the engine's own encoding checks, on a
// 1-of-1 P2WSH spend. The engine reports an encoding problem with a specific
// error code; anything else (NULLFAIL, or success) means the encoding passed.
func FuzzStrictSignatureVsEngine(f *testing.F) {
	fx := newFixture(f, "rvfuzz-s", 1, 1, P2WSH, false, mainnet)
	r := fx.request(f, "fuzz", 0)
	pkScript, _ := txscript.PayToAddrScript(r.address)
	good := signDigest(fx.privs[0], r.SigHash())
	f.Add(good)
	f.Add(append(derEncode([]byte{1}, []byte{1}), 1))
	f.Add(append(derEncode([]byte{0}, []byte{1}), 1))
	f.Add(append(derEncode(append([]byte{0}, bytes.Repeat([]byte{0xff}, 32)...), []byte{1}), 1))
	f.Fuzz(func(t *testing.T, sig []byte) {
		if len(sig) == 0 || len(sig) > 520 {
			return
		}
		_, upErr := parseStrictSignature(sig)

		tx := toSignFor(r)
		if err := setSpend(tx.TxIn[0], P2WSH, fx.script, [][]byte{sig}); err != nil {
			t.Fatal(err)
		}
		engErr := runEngine(pkScript, tx)
		encodingRefused := false
		var se txscript.Error
		if errors.As(engErr, &se) {
			switch se.ErrorCode {
			case txscript.ErrSigTooShort, txscript.ErrSigTooLong, txscript.ErrSigInvalidSeqID,
				txscript.ErrSigInvalidDataLen, txscript.ErrSigMissingSTypeID, txscript.ErrSigMissingSLen,
				txscript.ErrSigInvalidSLen, txscript.ErrSigInvalidRIntID, txscript.ErrSigZeroRLen,
				txscript.ErrSigNegativeR, txscript.ErrSigTooMuchRPadding, txscript.ErrSigInvalidSIntID,
				txscript.ErrSigZeroSLen, txscript.ErrSigNegativeS, txscript.ErrSigTooMuchSPadding,
				txscript.ErrSigHighS, txscript.ErrInvalidSigHashType:
				encodingRefused = true
			case txscript.ErrNullFail:
			default:
				t.Fatalf("unexpected engine error %v for %x", engErr, sig)
			}
		} else if engErr != nil {
			t.Fatalf("unexpected engine error type %v", engErr)
		}

		if encodingRefused {
			if upErr == nil {
				t.Fatalf("upload accepts an encoding the engine refuses (%v): %x", engErr, sig)
			}
			return
		}
		// The engine's encoding checks passed. The upload check may differ
		// only by SIGHASH_ALL and by R/S range (which the engine treats as an
		// invalid signature, hence NULLFAIL).
		_, parseErr := ecdsa.ParseDERSignature(sig[:len(sig)-1])
		wantOK := sig[len(sig)-1] == 0x01 && parseErr == nil
		if wantOK != (upErr == nil) {
			t.Fatalf("engine encoding ok, upload err=%v, parseErr=%v: %x", upErr, parseErr, sig)
		}
		if upErr == nil && engErr != nil {
			// Passed the parser but does not verify: must be reported as such.
			if _, err := r.CheckPartialSignature(fx.pub(0), sig); !errors.Is(err, ErrSignatureInvalid) && !errors.Is(err, ErrTrezorVariant) {
				t.Fatalf("got %v", err)
			}
		}
		if engErr == nil {
			if _, err := r.CheckPartialSignature(fx.pub(0), sig); err != nil && sig[len(sig)-1] == 0x01 {
				t.Fatalf("engine accepts, upload refuses: %v", err)
			}
		}
	})
}

// Any address or message other than the signed ones fails, and nothing panics.
func FuzzVerifyFullAddressAndMessage(f *testing.F) {
	fx := newFixture(f, "rvaddr", 2, 3, P2WSH, false, mainnet)
	r := fx.request(f, "m", 0)
	full, _ := r.Assemble(fx.signAll(r, 0, 1))
	f.Add(fx.address, "m")
	f.Add("3PyRkACBvL2RXXXXXXXXXXXXXXXXXXXXXX", "")
	f.Add("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", "x")
	f.Fuzz(func(t *testing.T, addr, msg string) {
		_, err := VerifyFull(addr, msg, full, mainnet)
		if err == nil && (addr != fx.address || msg != "m") {
			t.Fatalf("verified for %q / %q", addr, msg)
		}
		_, _ = NewRequest(RequestParams{Address: addr, ScriptType: P2WSH, Script: fx.script, Message: msg, Net: mainnet})
	})
}
