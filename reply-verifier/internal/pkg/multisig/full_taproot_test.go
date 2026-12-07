package multisig

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// VerifyFull's P2TR branch checks the signatures twice: each against the key
// of its slot (spec §3.4 step 6), then the script engine (step 7). Each test
// here holds one of the two to its own job, with a stand-in for the other
// half, so that removing either is seen on its own.

// The script engine's refusal in the P2TR branch. A stand-in engine refuses
// a spend that every earlier check accepted (the real engine accepts it):
// the error must be ErrSignatureInvalid naming only the engine's error code,
// and never claim the rest verified.
func TestVerifyFullTaprootEngineRefusal(t *testing.T) {
	f := newTapFix(t, "engine-refusal", 2, 3)
	r := f.request(t, "msg", 0)
	full, err := r.Assemble(map[int][]byte{0: f.sign(t, r, 0, false), 2: f.sign(t, r, 2, true)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyFull(f.address, "msg", full, mainnet, runEngine); err != nil {
		t.Fatalf("with the real engine: %v", err)
	}
	called := false
	refusing := func(pkScript []byte, tx *wire.MsgTx) error {
		called = true
		if err := runEngine(pkScript, tx); err != nil {
			t.Fatalf("the real engine refused a valid spend: %v", err)
		}
		return txscript.Error{ErrorCode: txscript.ErrNullFail, Description: "refused " + hex.EncodeToString(f.leaf)}
	}
	res, err := verifyFull(f.address, "msg", full, mainnet, refusing)
	if !called || !errors.Is(err, ErrSignatureInvalid) || errors.Is(err, ErrTimeLockNotAllowed) || errors.Is(err, ErrTrezorVariant) {
		t.Fatalf("got %v (engine called: %v)", err, called)
	}
	if !strings.Contains(err.Error(), "ErrNullFail") || strings.Contains(err.Error(), hex.EncodeToString(f.leaf)) {
		t.Fatalf("error text %q", err)
	}
	// The slot check had passed: both signers were found before the engine
	// refused.
	if res.ScriptType != P2TR || res.M != 2 || res.N != 3 || fmt.Sprint(res.KeyIndices) != "[0 2]" {
		t.Fatalf("result %+v", res)
	}
}

// The slot check in the P2TR branch. With a stand-in engine that accepts
// anything, each spend here, which the real engine refuses, must still be
// refused as ErrSignatureInvalid, by the slot check and before the engine
// runs.
func TestVerifyFullTaprootChecksEachSlotWithoutTheEngine(t *testing.T) {
	f := newTapFix(t, "slot-check", 2, 3)
	r := f.request(t, "msg", 0)
	elsewhere := f.request(t, "another plaintext", 0)
	sig := func(k int, all bool) []byte { return f.sign(t, r, k, all) }
	cases := []struct {
		name  string
		sigs  map[int][]byte
		valid int // signatures that verify in their slots
	}{
		{"key 0's signature in key 1's slot", map[int][]byte{1: sig(0, false), 2: sig(2, false)}, 1},
		{"key 2's 65-byte signature in key 0's slot", map[int][]byte{0: sig(2, true), 1: sig(1, true)}, 1},
		{"the signatures of keys 0 and 1 swapped", map[int][]byte{0: sig(1, false), 1: sig(0, false)}, 0},
		{"a signature over another plaintext", map[int][]byte{0: sig(0, false), 2: f.sign(t, elsewhere, 2, false)}, 1},
		{"a SIGHASH_ALL signature without its 0x01", map[int][]byte{0: sig(0, true)[:64], 1: sig(1, false)}, 1},
	}
	for _, c := range cases {
		tx := f.spend(r, c.sigs)
		if err := runEngine(r.pkScript, tx); err == nil {
			t.Fatalf("%s: the real engine accepts the spend; the case checks nothing", c.name)
		}
		called := false
		accepting := func([]byte, *wire.MsgTx) error {
			called = true
			return nil
		}
		res, err := verifyFull(f.address, "msg", fullOf(t, tx), mainnet, accepting)
		if !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("%s: got %v, want ErrSignatureInvalid", c.name, err)
		}
		if called {
			t.Errorf("%s: the engine ran; the slot check must refuse first", c.name)
		}
		if res.ValidSignatures != c.valid {
			t.Errorf("%s: %d signatures verify in their slots, want %d", c.name, res.ValidSignatures, c.valid)
		}
	}
}
