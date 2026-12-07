package multisig

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// resign rebuilds the spend of tx with fresh signatures by keys idx over tx's
// own digest, for cases that change a signed field and need the signatures to
// stay valid so that only the field is wrong.
func resign(t *testing.T, f *fixture, tx *wire.MsgTx, idx ...int) {
	t.Helper()
	a, err := AddressFromScript(f.st, f.script, f.net)
	if err != nil {
		t.Fatal(err)
	}
	pkScript, _ := txscript.PayToAddrScript(a)
	d, err := sigHash(f.st, f.script, pkScript, tx)
	if err != nil {
		t.Fatal(err)
	}
	sigs := make([][]byte, len(idx))
	for j, i := range idx {
		sigs[j] = signDigest(f.privs[i], d)
	}
	if err := setSpend(tx.TxIn[0], f.st, f.script, sigs); err != nil {
		t.Fatal(err)
	}
}

// Every way a full signature can be wrong, for each script type, starting
// from a valid 2-of-3 signature by keys 0 and 2.
func TestVerifyFullRejects(t *testing.T) {
	for _, st := range allTypes {
		t.Run(string(st), func(t *testing.T) {
			f := newFixture(t, "vf", 2, 3, st, false, mainnet)
			other := newFixture(t, "vf-other", 2, 3, st, false, mainnet)
			msg := plaintext("single", "A", "ev-vf", "1", "n")
			r := f.request(t, msg, 0)
			full, err := r.Assemble(f.signAll(r, 0, 2))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyFull(f.address, msg, full, mainnet); err != nil {
				t.Fatalf("baseline: %v", err)
			}
			base := decodeFullT(t, full)
			sigs := spendSigs(t, st, base.TxIn[0])

			type mut func(tx *wire.MsgTx)
			cases := []struct {
				name string
				m    mut
				want error
			}{
				{"version 1", func(tx *wire.MsgTx) { tx.Version = 1; resign(t, f, tx, 0, 2) }, ErrMalformedSignature},
				{"version 3", func(tx *wire.MsgTx) { tx.Version = 3; resign(t, f, tx, 0, 2) }, ErrMalformedSignature},
				{"two outputs", func(tx *wire.MsgTx) {
					tx.AddTxOut(wire.NewTxOut(0, []byte{txscript.OP_RETURN}))
					resign(t, f, tx, 0, 2)
				}, ErrMalformedSignature},
				{"output value 1", func(tx *wire.MsgTx) { tx.TxOut[0].Value = 1; resign(t, f, tx, 0, 2) }, ErrMalformedSignature},
				{"output OP_TRUE", func(tx *wire.MsgTx) { tx.TxOut[0].PkScript = []byte{txscript.OP_TRUE}; resign(t, f, tx, 0, 2) }, ErrMalformedSignature},
				{"output OP_RETURN with data", func(tx *wire.MsgTx) {
					tx.TxOut[0].PkScript = []byte{txscript.OP_RETURN, 1, 0xff}
					resign(t, f, tx, 0, 2)
				}, ErrMalformedSignature},
				{"two inputs", func(tx *wire.MsgTx) { tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil)) }, ErrMalformedSignature},
				{"spends output 1", func(tx *wire.MsgTx) { tx.TxIn[0].PreviousOutPoint.Index = 1 }, ErrSignatureInvalid},
				{"spends another to_spend", func(tx *wire.MsgTx) { tx.TxIn[0].PreviousOutPoint.Hash = chainhash.Hash{1} }, ErrSignatureInvalid},
				{"nLockTime set, re-signed", func(tx *wire.MsgTx) { tx.LockTime = 1; resign(t, f, tx, 0, 2) }, ErrTimeLockNotAllowed},
				{"nSequence set, re-signed", func(tx *wire.MsgTx) { tx.TxIn[0].Sequence = 1; resign(t, f, tx, 0, 2) }, ErrTimeLockNotAllowed},
				{"nLockTime set after signing", func(tx *wire.MsgTx) { tx.LockTime = 1 }, ErrSignatureInvalid},
				{"one signature missing", func(tx *wire.MsgTx) { setSpendT(t, f, tx, sigs[:1]) }, ErrNotEnoughSignatures},
				{"one signature too many", func(tx *wire.MsgTx) {
					setSpendT(t, f, tx, [][]byte{sigs[0], signDigest(f.privs[1], r.SigHash()), sigs[1]})
				}, ErrMalformedSignature},
				{"signatures in reverse order", func(tx *wire.MsgTx) { setSpendT(t, f, tx, [][]byte{sigs[1], sigs[0]}) }, ErrSignatureInvalid},
				{"same signature twice", func(tx *wire.MsgTx) { setSpendT(t, f, tx, [][]byte{sigs[0], sigs[0]}) }, ErrSignatureInvalid},
				{"one bit flipped in R", func(tx *wire.MsgTx) {
					s := append([]byte{}, sigs[0]...)
					s[10] ^= 0x01
					setSpendT(t, f, tx, [][]byte{s, sigs[1]})
				}, ErrSignatureInvalid},
				{"another wallet's script", func(tx *wire.MsgTx) {
					if err := setSpend(tx.TxIn[0], st, other.script, sigs); err != nil {
						t.Fatal(err)
					}
				}, ErrAddressMismatch},
			}
			if st != P2SH {
				cases = append(cases, []struct {
					name string
					m    mut
					want error
				}{
					{"non-empty CHECKMULTISIG dummy", func(tx *wire.MsgTx) { tx.TxIn[0].Witness[0] = []byte{0} }, ErrMalformedSignature},
					{"no dummy", func(tx *wire.MsgTx) { tx.TxIn[0].Witness = tx.TxIn[0].Witness[1:] }, ErrMalformedSignature},
					{"empty signature item", func(tx *wire.MsgTx) { tx.TxIn[0].Witness[1] = nil }, ErrMalformedSignature},
					{"only the script", func(tx *wire.MsgTx) { tx.TxIn[0].Witness = wire.TxWitness{f.script} }, ErrMalformedSignature},
				}...)
			}
			switch st {
			case P2WSH:
				cases = append(cases, struct {
					name string
					m    mut
					want error
				}{"scriptSig on a P2WSH input", func(tx *wire.MsgTx) { tx.TxIn[0].SignatureScript = []byte{txscript.OP_0} }, ErrMalformedSignature})
			case P2SHP2WSH:
				cases = append(cases, []struct {
					name string
					m    mut
					want error
				}{
					{"nested scriptSig missing", func(tx *wire.MsgTx) { tx.TxIn[0].SignatureScript = nil }, ErrMalformedSignature},
					{"nested scriptSig with an extra push", func(tx *wire.MsgTx) {
						tx.TxIn[0].SignatureScript = append([]byte{txscript.OP_0}, nestedScriptSig(f.script)...)
					}, ErrMalformedSignature},
					{"nested program pushed with PUSHDATA1", func(tx *wire.MsgTx) {
						tx.TxIn[0].SignatureScript = append([]byte{txscript.OP_PUSHDATA1, 34}, witnessProgram(f.script)...)
					}, ErrMalformedSignature},
				}...)
			case P2SH:
				cases = append(cases, []struct {
					name string
					m    mut
					want error
				}{
					{"non-empty dummy", func(tx *wire.MsgTx) {
						ss, _ := p2shScriptSig(sigs, f.script)
						ss[0] = txscript.OP_1
						tx.TxIn[0].SignatureScript = ss
					}, ErrMalformedSignature},
					{"signature pushed with PUSHDATA1", func(tx *wire.MsgTx) {
						ss := []byte{txscript.OP_0, txscript.OP_PUSHDATA1, byte(len(sigs[0]))}
						ss = append(ss, sigs[0]...)
						rest, _ := txscript.NewScriptBuilder().AddData(sigs[1]).AddData(f.script).Script()
						tx.TxIn[0].SignatureScript = append(ss, rest...)
					}, ErrMalformedSignature},
					{"OP_NOP in the scriptSig", func(tx *wire.MsgTx) {
						ss, _ := p2shScriptSig(sigs, f.script)
						tx.TxIn[0].SignatureScript = append([]byte{txscript.OP_NOP}, ss...)
					}, ErrMalformedSignature},
					// A witness makes it a P2SH-P2WSH spend, and as that the
					// script does not give this address.
					{"witness on a legacy spend's script", func(tx *wire.MsgTx) {
						tx.TxIn[0].Witness = wire.TxWitness{nil, sigs[0], sigs[1], f.script}
					}, ErrAddressMismatch},
				}...)
			}

			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					tx := base.Copy()
					c.m(tx)
					_, err := VerifyFull(f.address, msg, fullOf(t, tx), mainnet)
					if !errors.Is(err, c.want) {
						t.Fatalf("got %v, want %v", err, c.want)
					}
				})
			}

			// Wrong message, wrong address.
			if _, err := VerifyFull(f.address, plaintext("single", "B", "ev-vf", "1", "n"), full, mainnet); !errors.Is(err, ErrSignatureInvalid) {
				t.Errorf("other message: got %v", err)
			}
			if _, err := VerifyFull(other.address, msg, full, mainnet); !errors.Is(err, ErrSignatureInvalid) {
				t.Errorf("other address: got %v", err)
			}
		})
	}
}

// The ErrTimeLockNotAllowed and ErrTrezorVariant refusals come last, so they
// mean everything else verified; the result is filled in.
func TestVerifyFullLateRefusalsCarryResult(t *testing.T) {
	f := newFixture(t, "late", 2, 3, P2WSH, false, mainnet)
	r := f.request(t, "msg", 2)
	full, _ := r.Assemble(f.signAll(r, 0, 1))
	tx := decodeFullT(t, full)
	tx.LockTime = 2016
	tx.TxIn[0].Sequence = 2016
	resign(t, f, tx, 0, 1)
	res, err := VerifyFull(f.address, "msg", fullOf(t, tx), mainnet)
	want := FullResult{ScriptType: P2WSH, M: 2, N: 3, ValidSignatures: 2, KeyIndices: []int{0, 1}, TxVersion: 2}
	if !errors.Is(err, ErrTimeLockNotAllowed) || !reflect.DeepEqual(res, want) {
		t.Fatalf("got %+v, %v", res, err)
	}
}

func TestVerifyFullEncoding(t *testing.T) {
	f := newFixture(t, "enc", 2, 3, P2WSH, false, mainnet)
	// A message whose signature needs base64 padding, for the padding cases.
	var msg, full string
	for i := 0; i < 50 && !strings.HasSuffix(full, "="); i++ {
		msg = plaintext("single", "A", "ev-enc", "1", strings.Repeat("n", i+1))
		r := f.request(t, msg, 0)
		var err error
		if full, err = r.Assemble(f.signAll(r, 0, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.HasSuffix(full, "=") {
		t.Fatal("found no padded signature")
	}
	raw := mustDecodeB64(t, full[len(FullPrefix):])

	// The same transaction with the segwit marker but no witness data at all
	// is not its standard serialization.
	legacyTx := decodeFullT(t, full)
	legacyTx.TxIn[0].Witness = nil
	var legacy bytes.Buffer
	_ = legacyTx.SerializeNoWitness(&legacy)
	lb := legacy.Bytes()
	markerNoWitness := append([]byte{}, lb[:4]...)
	markerNoWitness = append(markerNoWitness, 0x00, 0x01)
	markerNoWitness = append(markerNoWitness, lb[4:len(lb)-4]...)
	markerNoWitness = append(markerNoWitness, 0x00) // empty witness for the one input
	markerNoWitness = append(markerNoWitness, lb[len(lb)-4:]...)

	// Non-zero padding bits: the last base64 character before the padding
	// raised by one. Lenient decoding reads the same bytes.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := len(full) - strings.Count(full, "=") - 1
	nonCanonical := full[:last] + string(alphabet[strings.IndexByte(alphabet, full[last])+1]) + full[last+1:]
	if lenient, err := base64.StdEncoding.DecodeString(nonCanonical[len(FullPrefix):]); err != nil || !bytes.Equal(lenient, raw) {
		t.Fatalf("non-canonical case is not equivalent: %v", err)
	}

	// Line breaks: Go's base64 decoder skips CR and LF anywhere, even in
	// strict mode, so each of these decodes to the same transaction.
	body := full[len(FullPrefix):]
	lineBreaks := map[string]string{
		"newline inside the base64":    FullPrefix + body[:8] + "\n" + body[8:],
		"CRLF inside the base64":       FullPrefix + body[:8] + "\r\n" + body[8:],
		"newline right after ful":      FullPrefix + "\n" + body,
		"newline at the end":           full + "\n",
		"CRLF at the end":              full + "\r\n",
		"newline inside the padding":   full[:len(full)-1] + "\n=",
		"base64 wrapped at 64 columns": FullPrefix + wrap(body, 64),
	}
	for name, sig := range lineBreaks {
		if lenient, err := base64.StdEncoding.Strict().DecodeString(sig[len(FullPrefix):]); err != nil || !bytes.Equal(lenient, raw) {
			t.Fatalf("%s: expected Go's strict decoder to read the same bytes (that is the hazard), got %v", name, err)
		}
	}

	cases := []struct {
		name string
		sig  string
	}{
		{"no prefix", full[len(FullPrefix):]},
		{"simple prefix", "smp" + full[len(FullPrefix):]},
		{"capital prefix", "FUL" + full[len(FullPrefix):]},
		{"proof-of-funds prefix", "pof" + full[len(FullPrefix):]},
		{"not base64", "ful!!!!"},
		{"base64 without padding", strings.TrimRight(full, "=")},
		{"non-canonical base64 padding bits", nonCanonical},
		{"trailing byte after the transaction", rawFull(append(append([]byte{}, raw...), 0))},
		{"truncated transaction", rawFull(raw[:len(raw)-1])},
		{"segwit marker without witness data", rawFull(markerNoWitness)},
		{"longer than 4096 characters", full + strings.Repeat("A", MaxFullSignatureLength)},
		{"space inside the base64", FullPrefix + body[:8] + " " + body[8:]},
		{"tab at the end", full + "\t"},
		{"URL-safe alphabet", FullPrefix + strings.NewReplacer("+", "-", "/", "_").Replace(body)},
		{"empty", ""},
	}
	if _, err := VerifyFull(f.address, msg, full, mainnet); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	for name, sig := range lineBreaks {
		cases = append(cases, struct {
			name string
			sig  string
		}{name, sig})
	}
	for _, c := range cases {
		if _, err := VerifyFull(f.address, msg, c.sig, mainnet); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s: got %v, want ErrMalformedSignature", c.name, err)
		}
	}
}

// wrap breaks s into lines of n characters, as PEM-style encoders do.
func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n])
		b.WriteString("\n")
		s = s[n:]
	}
	b.WriteString(s)
	return b.String()
}

// A legacy P2SH spend whose redeem script is too big to be a template is
// refused for the script, not for its scriptSig encoding: the push of a
// 547-byte script cannot be written by a minimal script builder, which used
// to be reported as "pushes are not minimally encoded".
func TestVerifyFullOversizedP2SHRedeemScript(t *testing.T) {
	keys := make([][]byte, 16)
	privs := make([]*btcec.PrivateKey, 16)
	for i := range keys {
		privs[i] = testKey("oversized", i)
		keys[i] = privs[i].PubKey().SerializeCompressed()
	}
	fifteen, err := BuildScript(15, keys[:15])
	if err != nil {
		t.Fatal(err)
	}
	sixteen := cat(op(txscript.OP_16), keyPushes(keys...), op(txscript.OP_16, txscript.OP_CHECKMULTISIG))
	cases := []struct {
		name    string
		script  []byte
		signers int
		tooMany bool
	}{
		{"16-of-16, 547 bytes", sixteen, 16, true},
		{"15-of-15 template plus 8 OP_NOP, 521 bytes", cat(fifteen, bytes.Repeat(op(txscript.OP_NOP), 8)), 15, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if len(c.script) <= txscript.MaxScriptElementSize {
				t.Fatalf("script is %d bytes", len(c.script))
			}
			addr, err := btcutil.NewAddressScriptHash(c.script, mainnet)
			if err != nil {
				t.Fatal(err)
			}
			pkScript, _ := txscript.PayToAddrScript(addr)
			msg := "oversized"
			tx := buildToSign(buildToSpend(msg, pkScript).TxHash(), 0, outputStandard)
			digest, err := txscript.CalcSignatureHash(c.script, txscript.SigHashAll, tx, 0)
			if err != nil {
				t.Fatal(err)
			}
			b := txscript.NewScriptBuilder().AddOp(txscript.OP_0)
			for i := 0; i < c.signers; i++ {
				b.AddData(signDigest(privs[i], digest))
			}
			ss, err := b.Script()
			if err != nil {
				t.Fatal(err)
			}
			// OP_PUSHDATA2 <len> <script>: the minimal push of over 255 bytes.
			ss = append(ss, txscript.OP_PUSHDATA2, byte(len(c.script)), byte(len(c.script)>>8))
			tx.TxIn[0].SignatureScript = append(ss, c.script...)

			_, err = VerifyFull(addr.EncodeAddress(), msg, fullOf(t, tx), mainnet)
			if !errors.Is(err, ErrTemplateInvalid) || errors.Is(err, ErrTooManyKeys) != c.tooMany || errors.Is(err, ErrMalformedSignature) {
				t.Fatalf("got %v, want ErrTemplateInvalid (ErrTooManyKeys=%v) and not ErrMalformedSignature", err, c.tooMany)
			}
		})
	}
}

func TestVerifyFullAddresses(t *testing.T) {
	f := newFixture(t, "addr", 2, 3, P2WSH, false, mainnet)
	r := f.request(t, "msg", 0)
	full, _ := r.Assemble(f.signAll(r, 0, 1))

	key := testKey("addr", 0)
	wpkh, _ := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(key.PubKey().SerializeCompressed()), mainnet)
	pkh, _ := btcutil.NewAddressPubKeyHash(btcutil.Hash160(key.PubKey().SerializeCompressed()), mainnet)
	upper := strings.ToUpper(f.address)

	cases := []struct {
		name    string
		address string
		want    error
	}{
		{"bech32 in capitals", upper, ErrAddressMismatch},
		{"garbage", "not-an-address", ErrAddressMismatch},
		{"P2WPKH", wpkh.EncodeAddress(), ErrUnsupportedScriptType},
		{"P2PKH", pkh.EncodeAddress(), ErrUnsupportedScriptType},
		{"raw public key", "02" + strings.Repeat("11", 32), ErrAddressMismatch},
	}
	for _, c := range cases {
		if _, err := VerifyFull(c.address, "msg", full, mainnet); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := VerifyFull(f.address, "msg", full, nil); err == nil {
		t.Error("nil network accepted")
	}
}

// AssembleAnyCombination drops a stored signature that no longer verifies and
// uses the others, and reports it; Assemble, which takes the lowest indices,
// fails on it.
func TestAssembleAnyCombinationSkipsBadSignature(t *testing.T) {
	for _, st := range allTypes {
		f := newFixture(t, "combo", 2, 3, st, false, mainnet)
		r := f.request(t, "msg", 0)
		elsewhere := f.request(t, "another plaintext", 0)
		sigs := f.signAll(r, 1, 2)
		sigs[0] = signDigest(f.privs[0], elsewhere.SigHash())

		if _, err := r.Assemble(sigs); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("%s Assemble: got %v", st, err)
		}
		a, err := r.AssembleAnyCombination(sigs)
		if err != nil || !reflect.DeepEqual(a.KeyIndices, []int{1, 2}) || a.Tries != 1 || !reflect.DeepEqual(a.Dropped, []int{0}) {
			t.Fatalf("%s: %v, %+v", st, err, a)
		}
		if _, err := VerifyFull(f.address, "msg", a.Full, mainnet); err != nil {
			t.Fatalf("%s: %v", st, err)
		}
	}
}

// The fallback itself, with the real script engine and no pre-filter: the
// first two combinations contain the bad signature and the script engine
// refuses them (NULLFAIL), the third is accepted.
func TestCombinationFallbackWithRealEngine(t *testing.T) {
	f := newFixture(t, "fallback", 2, 3, P2WSH, false, mainnet)
	r := f.request(t, "msg", 0)
	elsewhere := f.request(t, "another plaintext", 0)
	sigs := f.signAll(r, 1, 2)
	sigs[0] = signDigest(f.privs[0], elsewhere.SigHash())

	var tried [][]int
	var refusals []error
	used, tries, err := firstAccepted([]int{0, 1, 2}, 2, maxCombinationTries, func(pick []int) error {
		tried = append(tried, append([]int(nil), pick...))
		err := r.engineAccepts(pick, sigs)
		if err != nil {
			refusals = append(refusals, err)
		}
		return err
	})
	if err != nil || !reflect.DeepEqual(used, []int{1, 2}) || tries != 3 {
		t.Fatalf("%v, used %v after %d tries", err, used, tries)
	}
	if !reflect.DeepEqual(tried, [][]int{{0, 1}, {0, 2}, {1, 2}}) {
		t.Fatalf("tried %v", tried)
	}
	for _, e := range refusals {
		var se txscript.Error
		if !errors.As(e, &se) || se.ErrorCode != txscript.ErrNullFail {
			t.Fatalf("expected the script engine to refuse with NULLFAIL, got %v", e)
		}
	}

	// When every combination is refused, the error names the engine's reason
	// for the first refusal, by its code only.
	_, tries, err = firstAccepted([]int{0, 1}, 2, maxCombinationTries, func(pick []int) error {
		return r.engineAccepts(pick, sigs)
	})
	if !errors.Is(err, ErrNotEnoughSignatures) || errors.Is(err, ErrCombinationLimit) || tries != 1 ||
		!strings.Contains(err.Error(), "first refusal: ErrNullFail") {
		t.Fatalf("got %v after %d tries", err, tries)
	}
	for _, leak := range []string{f.address, hex.EncodeToString(f.script), "msg"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error text carries request data: %v", err)
		}
	}
}

func binomial(n, k int) int {
	r := 1
	for i := 1; i <= k; i++ {
		r = r * (n - k + i) / i
	}
	return r
}

func TestFirstAcceptedOrderAndBound(t *testing.T) {
	refuse := errors.New("refused")
	seq := func(n int) []int {
		c := make([]int, n)
		for i := range c {
			c[i] = i
		}
		return c
	}

	// Co-lexicographic order: all combinations of the first three candidates
	// before any that uses the fourth.
	var tried [][]int
	_, tries, err := firstAccepted(seq(4), 2, maxCombinationTries, func(pick []int) error {
		tried = append(tried, append([]int(nil), pick...))
		return refuse
	})
	want := [][]int{{0, 1}, {0, 2}, {1, 2}, {0, 3}, {1, 3}, {2, 3}}
	if !reflect.DeepEqual(tried, want) || tries != 6 || !errors.Is(err, ErrNotEnoughSignatures) || errors.Is(err, ErrCombinationLimit) {
		t.Fatalf("tried %v (%d), %v", tried, tries, err)
	}
	if !strings.Contains(err.Error(), "first refusal: refused") {
		t.Fatalf("error does not name the first refusal: %v", err)
	}

	// b bad candidates cost at most C(m+b, b) tries, exactly that when they
	// are the lowest ones.
	for _, m := range []int{2, 7, 8, 15 - 4} {
		for b := 1; b <= 4 && m+b <= 15; b++ {
			_, tries, err := firstAccepted(seq(15), m, 100000, func(pick []int) error {
				if pick[0] < b {
					return refuse
				}
				return nil
			})
			if err != nil || tries != binomial(m+b, b) {
				t.Errorf("m=%d, %d bad: %d tries, want %d (%v)", m, b, tries, binomial(m+b, b), err)
			}
		}
	}

	// Every combination exactly once, ascending, when the limit allows.
	for _, c := range []struct{ n, m int }{{10, 3}, {15, 7}, {15, 15}, {15, 1}} {
		seen := map[string]bool{}
		_, tries, err := firstAccepted(seq(c.n), c.m, 100000, func(pick []int) error {
			for i := 1; i < len(pick); i++ {
				if pick[i-1] >= pick[i] {
					t.Fatalf("combination %v not ascending", pick)
				}
			}
			k := fmt.Sprint(pick)
			if seen[k] {
				t.Fatalf("combination %v tried twice", pick)
			}
			seen[k] = true
			return refuse
		})
		if tries != binomial(c.n, c.m) || len(seen) != tries || !errors.Is(err, ErrNotEnoughSignatures) || errors.Is(err, ErrCombinationLimit) {
			t.Errorf("%d choose %d: %d tries, %v", c.n, c.m, tries, err)
		}
	}

	// The cap: 7 of 15 has 6,435 combinations; it stops at the limit.
	_, tries, err = firstAccepted(seq(15), 7, maxCombinationTries, func([]int) error { return refuse })
	if tries != maxCombinationTries || !errors.Is(err, ErrCombinationLimit) || !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("got %v after %d tries", err, tries)
	}

	if _, _, err := firstAccepted([]int{4}, 2, maxCombinationTries, nil); !errors.Is(err, ErrNotEnoughSignatures) {
		t.Fatalf("fewer candidates than m: %v", err)
	}
}

// What the fallback costs with the real script engine, in the worst cases
// that remain: one signature the engine refuses at the lowest index of an
// 8-of-15, and every combination refused until the cap.
func TestAssembleAnyCombinationWorstCaseCost(t *testing.T) {
	f := newFixture(t, "worst", 8, 15, P2WSH, false, mainnet)
	r := f.request(t, "worst case", 0)
	all := make([]int, 15)
	for i := range all {
		all[i] = i
	}
	sigs := f.signAll(r, all...)
	refuse := errors.New("refused")

	start := time.Now()
	used, tries, err := firstAccepted(all, 8, maxCombinationTries, func(pick []int) error {
		if err := r.engineAccepts(pick, sigs); err != nil {
			return err
		}
		if pick[0] == 0 {
			return refuse // stand-in for an engine refusing key 0's signature
		}
		return nil
	})
	if err != nil || tries != 9 || used[0] != 1 {
		t.Fatalf("%v, used %v after %d tries", err, used, tries)
	}
	t.Logf("8-of-15, key 0 refused: %d tries, %v", tries, time.Since(start).Round(time.Millisecond))

	start = time.Now()
	_, tries, err = firstAccepted(all, 8, maxCombinationTries, func(pick []int) error {
		if err := r.engineAccepts(pick, sigs); err != nil {
			return err
		}
		return refuse
	})
	if !errors.Is(err, ErrCombinationLimit) || tries != maxCombinationTries {
		t.Fatalf("got %v after %d tries", err, tries)
	}
	t.Logf("8-of-15, every combination refused: stopped after %d tries, %v", tries, time.Since(start).Round(time.Millisecond))
}

// The script engine's own refusal in VerifyFull. No known input passes every
// earlier check and is then refused by the real engine (they are its equal
// for a template), so a stand-in engine refuses here. The error must be
// ErrSignatureInvalid, name only the engine's error code, and never claim the
// rest verified.
func TestVerifyFullEngineRefusal(t *testing.T) {
	for _, st := range allTypes {
		f := newFixture(t, "engine-refusal", 2, 3, st, false, mainnet)
		r := f.request(t, "msg", 0)
		full, err := r.Assemble(f.signAll(r, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		called := false
		refusing := func(pkScript []byte, tx *wire.MsgTx) error {
			called = true
			if err := runEngine(pkScript, tx); err != nil {
				t.Fatalf("the real engine refused a valid spend: %v", err)
			}
			return txscript.Error{ErrorCode: txscript.ErrNonConstScriptCode, Description: "got match of " + hex.EncodeToString(f.script)}
		}
		res, err := verifyFull(f.address, "msg", full, mainnet, refusing)
		if !called || !errors.Is(err, ErrSignatureInvalid) || errors.Is(err, ErrTimeLockNotAllowed) || errors.Is(err, ErrTrezorVariant) {
			t.Fatalf("%s: %v (engine called: %v)", st, err, called)
		}
		if !strings.Contains(err.Error(), "ErrNonConstScriptCode") || strings.Contains(err.Error(), hex.EncodeToString(f.script)) {
			t.Fatalf("%s: error text %q", st, err)
		}
		if res.M != 2 || res.N != 3 {
			t.Fatalf("%s: result %+v", st, res)
		}
	}
}

// spendSigs reads the signatures out of a spend Assemble wrote.
func spendSigs(t *testing.T, st ScriptType, in *wire.TxIn) [][]byte {
	t.Helper()
	items := [][]byte(in.Witness)
	if st == P2SH {
		var err error
		if items, err = scriptSigPushes(in.SignatureScript); err != nil {
			t.Fatal(err)
		}
	}
	return items[1 : len(items)-1]
}

func setSpendT(t *testing.T, f *fixture, tx *wire.MsgTx, sigs [][]byte) {
	t.Helper()
	if err := setSpend(tx.TxIn[0], f.st, f.script, sigs); err != nil {
		t.Fatal(err)
	}
}

// Strings that made btcd's Deserialize allocate tens of MiB from declared
// counts are refused by the pre-scan before decoding,
// with next to no allocation.
func TestVerifyFullBoundsAllocation(t *testing.T) {
	f := newFixture(t, "alloc", 2, 3, P2WSH, false, mainnet)
	r := f.request(t, "m", 0)
	good, err := r.Assemble(f.signAll(r, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	u32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
	oneInput := cat(make([]byte, 36), op(0x00), u32(0))
	oneOutput := cat(make([]byte, 8), op(0x01, txscript.OP_RETURN))
	cases := map[string][]byte{
		"818,401 inputs claimed":           cat(u32(0), op(0xfe), u32(818401)),
		"3,728,270 outputs claimed":        cat(u32(0), op(0x01), oneInput, op(0xfe), u32(3728270)),
		"4,000,000 witness items claimed":  cat(u32(0), op(0x00, 0x01, 0x01), oneInput, op(0x01), oneOutput, op(0xfe), u32(4000000)),
		"23 witness items":                 cat(u32(0), op(0x00, 0x01, 0x01), oneInput, op(0x01), oneOutput, op(23), make([]byte, 23), u32(0)),
		"16 MiB scriptSig claimed":         cat(u32(0), op(0x01), make([]byte, 36), op(0xfe), u32(16<<20), u32(0)),
		"16 MiB output script claimed":     cat(u32(0), op(0x01), oneInput, op(0x01), make([]byte, 8), op(0xfe), u32(16<<20)),
		"16 MiB witness item claimed":      cat(u32(0), op(0x00, 0x01, 0x01), oneInput, op(0x01), oneOutput, op(0x01, 0xfe), u32(16<<20)),
		"two inputs":                       cat(u32(0), op(0x02), oneInput, oneInput, op(0x01), oneOutput, u32(0)),
		"segwit flag 0x02":                 cat(u32(0), op(0x00, 0x02, 0x01), oneInput, op(0x01), oneOutput, op(0x00), u32(0)),
		"lock time cut short":              cat(u32(0), op(0x01), oneInput, op(0x01), oneOutput, op(0, 0)),
		"non-canonical input count varint": cat(u32(0), op(0xfd, 0x01, 0x00), oneInput, op(0x01), oneOutput, u32(0)),
		"only a version":                   u32(0),
	}
	_, _ = VerifyFull(f.address, "m", good, mainnet) // warm up
	for name, raw := range cases {
		full := rawFull(raw)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := VerifyFull(f.address, "m", full, mainnet)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s: got %v, want ErrMalformedSignature", name, err)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 256<<10 {
			t.Errorf("%s (%d characters): allocated %d KiB", name, len(full), alloc>>10)
		}
	}
}

// Base58 decoding is quadratic in the length (1 MiB took 4.8 s); addresses
// longer than any P2WSH or P2SH address are refused before decoding.
func TestVerifyFullAddressLengthCap(t *testing.T) {
	f := newFixture(t, "addrcap", 2, 3, P2WSH, false, &chaincfg.RegressionNetParams)
	r := f.request(t, "m", 0)
	full, err := r.Assemble(f.signAll(r, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.address) != 64 || len(f.address) > maxAddressLength {
		t.Fatalf("regtest P2WSH address is %d characters", len(f.address))
	}
	if _, err := VerifyFull(f.address, "m", full, &chaincfg.RegressionNetParams); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	long := []string{
		strings.Repeat("z", maxAddressLength+1),
		strings.Repeat("z", 1<<20), // base58 digits: the slow, quadratic path
		strings.Repeat("q", 1<<20),
		"bc1" + strings.Repeat("q", 1<<20),
	}
	for _, addr := range long {
		start := time.Now()
		_, err := VerifyFull(addr, "m", full, mainnet)
		if !errors.Is(err, ErrAddressMismatch) || time.Since(start) > time.Second {
			t.Errorf("%d-character address: %v after %v", len(addr), err, time.Since(start))
		}
	}
}

// The engine flags carry BIP-322's required rules, and the ones this
// package's own checks mirror. A btcd upgrade that drops one turns this red.
func TestStandardVerifyFlagsCoverBIP322Rules(t *testing.T) {
	need := map[string]txscript.ScriptFlags{
		"NULLFAIL":                   txscript.ScriptVerifyNullFail,
		"LOW_S":                      txscript.ScriptVerifyLowS,
		"STRICTENC":                  txscript.ScriptVerifyStrictEncoding,
		"DERSIG":                     txscript.ScriptVerifyDERSignatures,
		"MINIMALDATA":                txscript.ScriptVerifyMinimalData,
		"CLEANSTACK":                 txscript.ScriptVerifyCleanStack,
		"MINIMALIF":                  txscript.ScriptVerifyMinimalIf,
		"CONST_SCRIPTCODE":           txscript.ScriptVerifyConstScriptCode,
		"NULLDUMMY":                  txscript.ScriptStrictMultiSig,
		"WITNESS_PUBKEYTYPE":         txscript.ScriptVerifyWitnessPubKeyType,
		"DISCOURAGE_UPGRADABLE_NOPS": txscript.ScriptDiscourageUpgradableNops,
		"P2SH":                       txscript.ScriptBip16,
		"WITNESS":                    txscript.ScriptVerifyWitness,
	}
	for name, flag := range need {
		if txscript.StandardVerifyFlags&flag != flag {
			t.Errorf("txscript.StandardVerifyFlags lacks %s", name)
		}
	}
}
