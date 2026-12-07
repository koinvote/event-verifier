package multisig

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/txscript"
)

// Fuzz targets for bc1p: VerifyFull seeded with the golden P2TR full
// signatures, and the upload check against the engine. Without -fuzz, go
// test runs only their seed corpus.

// tapGoldenSeed is one golden P2TR request and the raw to_sign of its two
// full signatures (64-byte and 65-byte partial signatures).
type tapGoldenSeed struct {
	address, message string
	raws             [][]byte
}

func tapGoldenSeeds(t testing.TB) []tapGoldenSeed {
	t.Helper()
	data, err := os.ReadFile(fgtPath)
	if err != nil {
		t.Fatal(err)
	}
	var g fgtFile
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	var out []tapGoldenSeed
	for _, r := range g.Requests {
		s := tapGoldenSeed{address: r.Address, message: r.Plaintext}
		for _, full := range []string{r.Full, r.FullAll} {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(full, FullPrefix))
			if err != nil || !strings.HasPrefix(full, FullPrefix) {
				t.Fatalf("%s: golden full signature: %v", r.ID, err)
			}
			// The corpus starts from accepted strings.
			if _, err := VerifyFull(r.Address, r.Plaintext, full, mainnet); err != nil {
				t.Fatalf("%s: the golden full signature does not verify: %v", r.ID, err)
			}
			s.raws = append(s.raws, raw)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		t.Fatal("no golden P2TR requests")
	}
	return out
}

// Mutating the bytes of a golden P2TR full signature must never give another
// string that verifies for that address and message (the fuzzer cannot
// sign), and must never panic. Golden requests that differ only in the
// to_sign version share an address and a message, and VerifyFull accepts
// both versions: each one's full signatures count for the other.
func FuzzVerifyFullTaproot(f *testing.F) {
	seeds := tapGoldenSeeds(f)
	golden := map[string][][]byte{}
	for i, s := range seeds {
		for _, raw := range s.raws {
			f.Add(uint8(i), raw)
			golden[s.address+"\x00"+s.message] = append(golden[s.address+"\x00"+s.message], raw)
		}
	}
	f.Add(uint8(0), []byte{0, 0, 0, 0, 0xfe, 0xff, 0xff, 0x0f, 0x00})
	f.Fuzz(func(t *testing.T, which uint8, raw []byte) {
		s := seeds[int(which)%len(seeds)]
		res, err := VerifyFull(s.address, s.message, FullPrefix+base64.StdEncoding.EncodeToString(raw), mainnet)
		if err == nil {
			ok := false
			for _, g := range golden[s.address+"\x00"+s.message] {
				ok = ok || bytes.Equal(g, raw)
			}
			if !ok {
				t.Fatalf("a full signature that is not a golden one verifies: %x (%+v)", raw, res)
			}
		}
		// Also as a raw string (not necessarily base64).
		_, _ = VerifyFull(s.address, s.message, string(raw), mainnet)
	})
}

// The upload check against the engine for any signature in any slot of a
// 1-of-3 leaf (tapCompare).
func FuzzTaprootUploadVsEngine(f *testing.F) {
	fx := newTapFix(f, "fuzz-upload", 1, 3)
	r := fx.request(f, plaintext("single", "A", "ev-fuzz", "1", "n"), 0)
	none, err := tapscriptSigHash(fx.leaf, r.pkScript, r.toSign, txscript.SigHashNone)
	if err != nil {
		f.Fatal(err)
	}
	n := btcec.S256().N
	for k := 0; k < 3; k++ {
		def := fx.sign(f, r, k, false)
		f.Add(uint8(k), def)
		f.Add(uint8(k), fx.sign(f, r, k, true))
		f.Add(uint8(k), append(append([]byte(nil), def...), 0x02))
		f.Add(uint8(k), tapSign(f, fx.privs[k], none, txscript.SigHashNone, nil))
		f.Add(uint8(k), append(append([]byte(nil), def[:32]...), tapBig32(n)...))
		f.Add(uint8(k), def[:63])
	}
	f.Fuzz(func(t *testing.T, which uint8, sig []byte) {
		if len(sig) > 520 {
			return
		}
		tapCompare(t, fx, r, int(which)%3, "fuzz", sig)
	})
}
