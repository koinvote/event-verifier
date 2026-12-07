package multisig

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/txscript"
)

// Signatures from the Trezor emulator (Safe 5 / T3T1 and Safe 3 / T3B1,
// firmware 2.13.0, 2026-12-05). Trezor cannot sign an output without data, so
// it signed the to_sign whose output is OP_RETURN OP_0 (6a00). The file keeps,
// per signature, the inputs and the digests the test harness computed with
// bitcoinjs-lib for both forms of to_sign, extracted from the harness reports.
type trezorCase struct {
	Source          string `json:"source"`
	ScriptType      string `json:"script_type"`
	Address         string `json:"address"`
	WitnessScript   string `json:"witness_script"`
	Message         string `json:"message"`
	ToSpendTxid     string `json:"to_spend_txid"`
	TxVersion       int32  `json:"tx_version"`
	SigHashStandard string `json:"sighash_standard"`
	SigHashTrezor   string `json:"sighash_trezor"`
	PubKey          string `json:"pubkey"`
	Signature       string `json:"signature"`
	FullTrezor      string `json:"ful_trezor_variant"`
}

func loadTrezorCases(t *testing.T) []trezorCase {
	t.Helper()
	b, err := os.ReadFile("testdata/trezor-emulator-6a00.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []trezorCase `json:"cases"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.Cases
}

// Real Trezor signatures are refused with ErrTrezorVariant, for all three
// script types. The digests also cross-check this package's to_spend, to_sign
// and sighash code against bitcoinjs-lib for both outputs.
func TestTrezorEmulatorSignatures(t *testing.T) {
	cases := loadTrezorCases(t)
	if len(cases) != 7 {
		t.Fatalf("%d Trezor cases", len(cases))
	}
	types := map[ScriptType]int{}
	for _, c := range cases {
		t.Run(c.Source, func(t *testing.T) {
			st := ScriptType(c.ScriptType)
			types[st]++
			r, err := NewRequest(RequestParams{
				Address: c.Address, ScriptType: st, Script: mustHex(t, c.WitnessScript),
				Message: c.Message, TxVersion: c.TxVersion, Net: mainnet,
			})
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}

			addr, _ := btcutil.DecodeAddress(c.Address, mainnet)
			pkScript, _ := txscript.PayToAddrScript(addr)
			if got := buildToSpend(c.Message, pkScript).TxHash().String(); got != c.ToSpendTxid {
				t.Fatalf("to_spend %s, want %s", got, c.ToSpendTxid)
			}
			if got := hex.EncodeToString(r.SigHash()); got != c.SigHashStandard {
				t.Fatalf("standard digest %s, bitcoinjs %s", got, c.SigHashStandard)
			}
			if got := hex.EncodeToString(r.trezorDigest); got != c.SigHashTrezor {
				t.Fatalf("6a00 digest %s, bitcoinjs %s", got, c.SigHashTrezor)
			}

			if _, err := r.CheckPartialSignature(mustHex(t, c.PubKey), mustHex(t, c.Signature)); !errors.Is(err, ErrTrezorVariant) {
				t.Fatalf("got %v, want ErrTrezorVariant", err)
			}
		})
	}
	for _, st := range allTypes {
		if types[st] == 0 {
			t.Errorf("no Trezor sample for %s", st)
		}
	}
}

// A 2-of-3 P2WSH full signature assembled from two Trezor signatures. It is
// valid in every respect but its 6a00 output (ErrTrezorVariant is returned only
// after the script engine accepted it), and it is refused.
func TestTrezorEmulatorFullSignature(t *testing.T) {
	found := false
	for _, c := range loadTrezorCases(t) {
		if c.FullTrezor == "" {
			continue
		}
		found = true
		res, err := VerifyFull(c.Address, c.Message, c.FullTrezor, mainnet)
		if !errors.Is(err, ErrTrezorVariant) {
			t.Fatalf("got %v, want ErrTrezorVariant", err)
		}
		if res.M != 2 || res.N != 3 || res.ValidSignatures != 2 || res.ScriptType != P2WSH {
			t.Fatalf("result %+v", res)
		}
	}
	if !found {
		t.Fatal("no Trezor full signature in testdata")
	}
}

// The same, with signatures made here: for every script type, a signature
// over the 6a00 to_sign is told apart from an invalid one.
func TestTrezorVariantDetected(t *testing.T) {
	for _, st := range allTypes {
		for _, version := range []int32{0, 2} {
			f := newFixture(t, "trezor", 2, 3, st, true, mainnet)
			r := f.request(t, plaintext("single", "A", "ev-trezor", "1", "n"), version)
			sig := signDigest(f.privs[1], r.trezorDigest)
			if _, err := r.CheckPartialSignature(f.pub(1), sig); !errors.Is(err, ErrTrezorVariant) {
				t.Errorf("%s v%d: got %v, want ErrTrezorVariant", st, version, err)
			}

			// A full signature over the 6a00 to_sign.
			tx := buildToSign(r.toSign.TxIn[0].PreviousOutPoint.Hash, version, outputTrezor)
			resign(t, f, tx, 0, 1)
			res, err := VerifyFull(f.address, plaintext("single", "A", "ev-trezor", "1", "n"), fullOf(t, tx), mainnet)
			if !errors.Is(err, ErrTrezorVariant) || res.ValidSignatures != 2 {
				t.Errorf("%s v%d full: %+v, %v", st, version, res, err)
			}
		}
	}
}
