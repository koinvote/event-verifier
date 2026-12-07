package multisig

import (
	"bytes"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
)

// keyPushes writes OP_DATA_33 <key> for each key.
func keyPushes(keys ...[]byte) []byte {
	var b []byte
	for _, k := range keys {
		b = append(b, txscript.OP_DATA_33)
		b = append(b, k...)
	}
	return b
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func op(o ...byte) []byte { return o }

func TestParseTemplateAccepts(t *testing.T) {
	keys := make([][]byte, MaxKeys)
	for i := range keys {
		keys[i] = testKey("tmpl", i).PubKey().SerializeCompressed()
	}
	cases := []struct {
		name   string
		script []byte
		m, n   int
	}{
		{"1-of-1", cat(op(txscript.OP_1), keyPushes(keys[0]), op(txscript.OP_1, txscript.OP_CHECKMULTISIG)), 1, 1},
		{"2-of-3", cat(op(txscript.OP_2), keyPushes(keys[:3]...), op(txscript.OP_3, txscript.OP_CHECKMULTISIG)), 2, 3},
		{"3-of-3", cat(op(txscript.OP_3), keyPushes(keys[:3]...), op(txscript.OP_3, txscript.OP_CHECKMULTISIG)), 3, 3},
		{"1-of-15", cat(op(txscript.OP_1), keyPushes(keys...), op(txscript.OP_15, txscript.OP_CHECKMULTISIG)), 1, 15},
		{"15-of-15", cat(op(txscript.OP_15), keyPushes(keys...), op(txscript.OP_15, txscript.OP_CHECKMULTISIG)), 15, 15},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tmpl, err := ParseTemplate(c.script)
			if err != nil {
				t.Fatalf("ParseTemplate: %v", err)
			}
			if tmpl.M != c.m || tmpl.N() != c.n {
				t.Fatalf("got %d-of-%d, want %d-of-%d", tmpl.M, tmpl.N(), c.m, c.n)
			}
			for i, k := range tmpl.Keys {
				if !bytes.Equal(k, keys[i]) {
					t.Fatalf("key %d out of order", i)
				}
			}
		})
	}
}

func TestParseTemplateRejects(t *testing.T) {
	k := make([][]byte, 17)
	for i := range k {
		k[i] = testKey("tmpl", i).PubKey().SerializeCompressed()
	}
	uncompressed := testKey("tmpl", 0).PubKey().SerializeUncompressed()
	hybrid := append([]byte{0x06}, uncompressed[1:]...)
	notOnCurve := append([]byte{0x02}, bytes.Repeat([]byte{0xff}, 32)...) // x >= p
	fourPrefixed := append([]byte{0x04}, k[1][1:]...)
	ms := byte(txscript.OP_CHECKMULTISIG)

	cases := []struct {
		name    string
		script  []byte
		tooMany bool
	}{
		{"empty", nil, false},
		{"0-of-0", op(txscript.OP_0, txscript.OP_0, ms), false},
		{"0-of-1", cat(op(txscript.OP_0), keyPushes(k[0]), op(txscript.OP_1, ms)), false},
		{"0-of-3", cat(op(txscript.OP_0), keyPushes(k[:3]...), op(txscript.OP_3, ms)), false},
		{"3-of-2", cat(op(txscript.OP_3), keyPushes(k[:2]...), op(txscript.OP_2, ms)), false},
		{"16-of-16", cat(op(txscript.OP_16), keyPushes(k[:16]...), op(txscript.OP_16, ms)), true},
		{"1-of-16", cat(op(txscript.OP_1), keyPushes(k[:16]...), op(txscript.OP_16, ms)), true},
		{"1-of-17, n not encodable", cat(op(txscript.OP_1), keyPushes(k[:17]...), op(0x01, 17, ms)), true},
		{"1 OP_SWAP 1 CHECKMULTISIG", op(txscript.OP_1, txscript.OP_SWAP, txscript.OP_1, ms), false},
		{"5-byte junk in a key slot", cat(op(txscript.OP_1, txscript.OP_DATA_5, 1, 2, 3, 4, 5), keyPushes(k[0]), op(txscript.OP_2, ms)), false},
		{"uncompressed 65-byte key", cat(op(txscript.OP_1, txscript.OP_DATA_65), uncompressed, op(txscript.OP_1, ms)), false},
		{"33-byte push starting 04", cat(op(txscript.OP_1), keyPushes(fourPrefixed), op(txscript.OP_1, ms)), false},
		{"hybrid key", cat(op(txscript.OP_1, txscript.OP_DATA_65), hybrid, op(txscript.OP_1, ms)), false},
		{"32-byte key", cat(op(txscript.OP_1, txscript.OP_DATA_32), k[0][1:], op(txscript.OP_1, ms)), false},
		{"34-byte key", cat(op(txscript.OP_1, txscript.OP_DATA_34), k[0], op(0x00, txscript.OP_1, ms)), false},
		{"PUSHDATA1-wrapped 33-byte key", cat(op(txscript.OP_1, txscript.OP_PUSHDATA1, 33), k[0], op(txscript.OP_1, ms)), false},
		{"PUSHDATA2-wrapped 33-byte key", cat(op(txscript.OP_1, txscript.OP_PUSHDATA2, 33, 0), k[0], op(txscript.OP_1, ms)), false},
		{"m pushed as data", cat(op(txscript.OP_DATA_1, 1), keyPushes(k[0]), op(txscript.OP_1, ms)), false},
		{"n pushed as data", cat(op(txscript.OP_1), keyPushes(k[0]), op(txscript.OP_DATA_1, 1, ms)), false},
		{"key not on the curve", cat(op(txscript.OP_1), keyPushes(notOnCurve), op(txscript.OP_1, ms)), false},
		{"duplicate keys", cat(op(txscript.OP_2), keyPushes(k[0], k[1], k[0]), op(txscript.OP_3, ms)), false},
		{"n does not match the keys", cat(op(txscript.OP_2), keyPushes(k[:2]...), op(txscript.OP_3, ms)), false},
		{"trailing OP_NOP", cat(op(txscript.OP_1), keyPushes(k[:2]...), op(txscript.OP_2, ms, txscript.OP_NOP)), false},
		{"trailing push", cat(op(txscript.OP_1), keyPushes(k[:2]...), op(txscript.OP_2, ms, txscript.OP_DATA_1, 0)), false},
		{"trailing OP_DROP OP_1", cat(op(txscript.OP_1), keyPushes(k[:2]...), op(txscript.OP_2, ms, txscript.OP_DROP, txscript.OP_1)), false},
		{"leading OP_NOP", cat(op(txscript.OP_NOP, txscript.OP_1), keyPushes(k[:2]...), op(txscript.OP_2, ms)), false},
		{"CHECKMULTISIGVERIFY", cat(op(txscript.OP_1), keyPushes(k[:2]...), op(txscript.OP_2, txscript.OP_CHECKMULTISIGVERIFY)), false},
		{"CHECKSIG", cat(keyPushes(k[0]), op(txscript.OP_CHECKSIG)), false},
		{"no CHECKMULTISIG", cat(op(txscript.OP_1), keyPushes(k[:2]...), op(txscript.OP_2)), false},
		{"key cut short", cat(op(txscript.OP_1), keyPushes(k[0])[:20]), false},
		{"CODESEPARATOR before the keys", cat(op(txscript.OP_1, txscript.OP_CODESEPARATOR), keyPushes(k[0]), op(txscript.OP_1, ms)), false},
		{"over 520 bytes", cat(op(txscript.OP_15), keyPushes(k[:15]...), op(txscript.OP_15, ms), bytes.Repeat(op(txscript.OP_NOP), 8)), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseTemplate(c.script)
			if !errors.Is(err, ErrTemplateInvalid) {
				t.Fatalf("got %v, want ErrTemplateInvalid", err)
			}
			if errors.Is(err, ErrTooManyKeys) != c.tooMany {
				t.Fatalf("ErrTooManyKeys = %v, want %v (%v)", !c.tooMany, c.tooMany, err)
			}
		})
	}
}

// With GetScriptClass and CalcMultiSigStats as the gate, a legacy P2SH address
// whose redeem script is "0 0 CHECKMULTISIG" or "0 <key> 1 CHECKMULTISIG"
// verifies for any message with no signature at all. This builds those full
// signatures and shows that the script engine alone does accept them, so only
// the template gate stands in the way.
func TestKeylessZeroOfNIsRejected(t *testing.T) {
	pub := testKey("keyless", 0).PubKey().SerializeCompressed()
	oneOfTwoJunk := cat(op(txscript.OP_1, txscript.OP_DATA_5, 1, 2, 3, 4, 5), keyPushes(pub), op(txscript.OP_2, txscript.OP_CHECKMULTISIG))
	swap := op(txscript.OP_1, txscript.OP_SWAP, txscript.OP_1, txscript.OP_CHECKMULTISIG)
	keyless := map[string][]byte{
		"0-of-0": op(txscript.OP_0, txscript.OP_0, txscript.OP_CHECKMULTISIG),
		"0-of-1": cat(op(txscript.OP_0), keyPushes(pub), op(txscript.OP_1, txscript.OP_CHECKMULTISIG)),
	}

	// What made the old gate unsafe, pinned so a btcd upgrade that changes it
	// is noticed.
	for name, s := range map[string][]byte{"0-of-0": keyless["0-of-0"], "0-of-1": keyless["0-of-1"], "junk key": oneOfTwoJunk} {
		if txscript.GetScriptClass(s) != txscript.MultiSigTy {
			t.Errorf("%s: btcd no longer classifies it as multisig; re-check the comment on ParseTemplate", name)
		}
	}
	if _, _, err := txscript.CalcMultiSigStats(swap); err != nil {
		t.Errorf("1 OP_SWAP 1 CHECKMULTISIG: CalcMultiSigStats now refuses it: %v", err)
	}

	for name, redeem := range keyless {
		t.Run(name, func(t *testing.T) {
			addr, err := btcutil.NewAddressScriptHash(redeem, mainnet)
			if err != nil {
				t.Fatal(err)
			}
			scriptSig, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).AddData(redeem).Script()
			if err != nil {
				t.Fatal(err)
			}
			for _, msg := range []string{"answer A", "answer B"} {
				pkScript, _ := txscript.PayToAddrScript(addr)
				tx := buildToSign(buildToSpend(msg, pkScript).TxHash(), 0, outputStandard)
				tx.TxIn[0].SignatureScript = scriptSig

				if err := runEngine(pkScript, tx); err != nil {
					t.Fatalf("expected the bare engine to accept the keyless script (that is the hazard), got %v", err)
				}
				_, err := VerifyFull(addr.EncodeAddress(), msg, fullOf(t, tx), mainnet)
				if !errors.Is(err, ErrTemplateInvalid) {
					t.Fatalf("VerifyFull: got %v, want ErrTemplateInvalid", err)
				}
			}
			if _, err := NewRequest(RequestParams{Address: addr.EncodeAddress(), ScriptType: P2SH, Script: redeem, Message: "m", Net: mainnet}); !errors.Is(err, ErrTemplateInvalid) {
				t.Fatalf("NewRequest: got %v, want ErrTemplateInvalid", err)
			}
		})
	}
}

// smallInt reads OP_1..OP_16 and nothing else; OP_0 in particular is not a
// number of signatures. ParseTemplate also refuses m < 1 on its own, so a
// regression here alone would not let a 0-of-n script through.
func TestSmallInt(t *testing.T) {
	for op := 0; op <= 0xff; op++ {
		v, ok := smallInt(byte(op))
		wantOK := op >= txscript.OP_1 && op <= txscript.OP_16
		if ok != wantOK || ok && v != op-txscript.OP_1+1 {
			t.Errorf("smallInt(%#x) = %d, %v", op, v, ok)
		}
	}
}

func TestBuildScriptAndSortedKeys(t *testing.T) {
	keys := make([][]byte, 5)
	for i := range keys {
		keys[i] = testKey("build", i).PubKey().SerializeCompressed()
	}
	sorted := SortedKeys(keys)
	for i := 1; i < len(sorted); i++ {
		if bytes.Compare(sorted[i-1], sorted[i]) >= 0 {
			t.Fatal("SortedKeys is not in BIP-67 order")
		}
	}
	fixed, err := BuildScript(3, keys)
	if err != nil {
		t.Fatal(err)
	}
	sortedScript, err := BuildScript(3, sorted)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(fixed, sortedScript) {
		t.Fatal("test keys happen to be sorted; the multi/sortedmulti cases would not differ")
	}
	tmpl, err := ParseTemplate(fixed)
	if err != nil || tmpl.M != 3 || tmpl.N() != 5 {
		t.Fatalf("round trip: %v %+v", err, tmpl)
	}
	for i := range keys {
		if idx, ok := tmpl.KeyIndex(keys[i]); !ok || idx != i {
			t.Fatalf("KeyIndex(%d) = %d, %v", i, idx, ok)
		}
	}

	for _, c := range []struct {
		name string
		m    int
		keys [][]byte
		too  bool
	}{
		{"m = 0", 0, keys, false},
		{"m > n", 6, keys, false},
		{"no keys", 1, nil, false},
		{"duplicate", 2, [][]byte{keys[0], keys[0]}, false},
		{"16 keys", 1, append(append([][]byte{}, keys...), make([][]byte, 11)...), true},
	} {
		_, err := BuildScript(c.m, c.keys)
		if !errors.Is(err, ErrTemplateInvalid) || errors.Is(err, ErrTooManyKeys) != c.too {
			t.Errorf("%s: got %v", c.name, err)
		}
	}
}

// BuildScript writes keys back to back, so keys of the wrong length could
// realign into others: a 32-byte and a 34-byte "key" (P[:32], 0x21 || Q) with
// P ending in 0x21 write exactly the template for P and Q. Every key must be
// 33 bytes.
func TestBuildScriptRefusesMisalignedKeys(t *testing.T) {
	var p []byte
	for i := 0; i < 100000 && p == nil; i++ {
		if k := testKey("realign", i).PubKey().SerializeCompressed(); k[32] == txscript.OP_DATA_33 {
			p = k
		}
	}
	if p == nil {
		t.Fatal("no key ending in 0x21 found")
	}
	q := testKey("realign-q", 0).PubKey().SerializeCompressed()
	realigned := [][]byte{p[:32], append([]byte{txscript.OP_DATA_33}, q...)}
	// What BuildScript used to write for them parses as the template of P and Q.
	written := cat(op(txscript.OP_1, txscript.OP_DATA_33), realigned[0], op(txscript.OP_DATA_33), realigned[1], op(txscript.OP_2, txscript.OP_CHECKMULTISIG))
	if tmpl, err := ParseTemplate(written); err != nil || !bytes.Equal(tmpl.Keys[0], p) || !bytes.Equal(tmpl.Keys[1], q) {
		t.Fatalf("expected the realigned bytes to parse as P and Q (that is the hazard): %v", err)
	}
	cases := map[string][][]byte{
		"32 + 34 bytes realigning into two keys": realigned,
		"32 bytes":                               {p[:32], q},
		"34 bytes":                               {append(append([]byte{}, p...), 0), q},
		"empty key":                              {nil, q},
		"65-byte uncompressed key":               {testKey("realign", 0).PubKey().SerializeUncompressed(), q},
	}
	for name, keys := range cases {
		if _, err := BuildScript(1, keys); !errors.Is(err, ErrTemplateInvalid) {
			t.Errorf("%s: got %v, want ErrTemplateInvalid", name, err)
		}
	}
	if _, err := BuildScript(1, [][]byte{p, q}); err != nil {
		t.Fatalf("the two real keys: %v", err)
	}
}

// Size limits: 15 compressed keys make a 513-byte template, which a legacy
// P2SH address can carry (520-byte push limit). Sixteen keys (547 bytes) and
// any script over 520 bytes are refused.
func TestScriptSizeLimits(t *testing.T) {
	if MaxTemplateSize != 513 || MaxTemplateSize > txscript.MaxScriptElementSize {
		t.Fatalf("MaxTemplateSize = %d, must be 513 and at most %d", MaxTemplateSize, txscript.MaxScriptElementSize)
	}
	f := newFixture(t, "size", 15, 15, P2SH, false, mainnet)
	if len(f.script) != 513 {
		t.Fatalf("15-key script is %d bytes, want 513", len(f.script))
	}
	if _, err := BindAddress(f.address, P2SH, f.script, mainnet); err != nil {
		t.Fatalf("15-key P2SH: %v", err)
	}

	sixteen := cat(op(txscript.OP_1), keyPushes(append(f.pubs(), testKey("size", 99).PubKey().SerializeCompressed())...), op(txscript.OP_16, txscript.OP_CHECKMULTISIG))
	if len(sixteen) != 547 {
		t.Fatalf("16-key script is %d bytes", len(sixteen))
	}
	if _, err := AddressFromScript(P2SH, sixteen, mainnet); !errors.Is(err, ErrTooManyKeys) {
		t.Fatalf("16 keys: got %v, want ErrTooManyKeys", err)
	}

	over := append(append([]byte{}, f.script...), bytes.Repeat([]byte{txscript.OP_NOP}, 8)...)
	if len(over) != 521 {
		t.Fatalf("len %d", len(over))
	}
	for _, st := range allTypes {
		if _, err := AddressFromScript(st, over, mainnet); !errors.Is(err, ErrTemplateInvalid) {
			t.Fatalf("%s, 521 bytes: got %v", st, err)
		}
	}
}

func TestAddressBinding(t *testing.T) {
	f := newFixture(t, "bind", 2, 3, P2WSH, true, mainnet)
	if len(f.address) != 62 || f.address[:4] != "bc1q" {
		t.Fatalf("mainnet P2WSH address %q, want 62 characters starting bc1q", f.address)
	}
	other := newFixture(t, "bind-other", 2, 3, P2WSH, true, mainnet)

	nets := []struct {
		net    *chaincfg.Params
		wsh    string
		shHead byte
	}{
		{&chaincfg.MainNetParams, "bc1q", '3'},
		{&chaincfg.TestNet3Params, "tb1q", '2'},
		{&chaincfg.RegressionNetParams, "bcrt1q", '2'},
	}
	for _, n := range nets {
		for _, st := range allTypes {
			a, err := AddressFromScript(st, f.script, n.net)
			if err != nil {
				t.Fatalf("%s %s: %v", n.net.Name, st, err)
			}
			s := a.EncodeAddress()
			if st == P2WSH && s[:len(n.wsh)] != n.wsh || st != P2WSH && s[0] != n.shHead {
				t.Fatalf("%s %s: unexpected address %q", n.net.Name, st, s)
			}
			if _, err := BindAddress(s, st, f.script, n.net); err != nil {
				t.Fatalf("%s %s: %v", n.net.Name, st, err)
			}
		}
	}

	nested, _ := AddressFromScript(P2SHP2WSH, f.script, mainnet)
	legacy, _ := AddressFromScript(P2SH, f.script, mainnet)
	testnetWSH, _ := AddressFromScript(P2WSH, f.script, &chaincfg.TestNet3Params)
	upper := []byte(f.address)
	for i := range upper {
		if upper[i] >= 'a' && upper[i] <= 'z' {
			upper[i] -= 'a' - 'A'
		}
	}
	mismatches := []struct {
		name    string
		address string
		st      ScriptType
		script  []byte
	}{
		{"another wallet's script", f.address, P2WSH, other.script},
		{"P2SH-P2WSH address bound as P2SH", nested.EncodeAddress(), P2SH, f.script},
		{"P2SH address bound as P2SH-P2WSH", legacy.EncodeAddress(), P2SHP2WSH, f.script},
		{"P2WSH address bound as P2SH", f.address, P2SH, f.script},
		{"bech32 in capitals", string(upper), P2WSH, f.script},
		{"testnet address on mainnet", testnetWSH.EncodeAddress(), P2WSH, f.script},
		{"not an address", "hello", P2WSH, f.script},
	}
	for _, c := range mismatches {
		if _, err := BindAddress(c.address, c.st, c.script, mainnet); !errors.Is(err, ErrAddressMismatch) {
			t.Errorf("%s: got %v, want ErrAddressMismatch", c.name, err)
		}
	}
	if _, err := BindAddress(f.address, "p2tr", f.script, mainnet); !errors.Is(err, ErrUnsupportedScriptType) {
		t.Errorf("p2tr: got %v", err)
	}
	if _, err := BindAddress(f.address, P2WSH, f.script, nil); err == nil {
		t.Error("nil network accepted")
	}
}

// The witness program nested in P2SH is OP_0 PUSH32(sha256(script)), and the
// scriptSig is exactly its push.
func TestNestedScriptSig(t *testing.T) {
	f := newFixture(t, "nested", 2, 3, P2SHP2WSH, false, mainnet)
	ss := nestedScriptSig(f.script)
	if len(ss) != 35 || ss[0] != 34 || ss[1] != txscript.OP_0 || ss[2] != txscript.OP_DATA_32 {
		t.Fatalf("nested scriptSig %x", ss)
	}
	pushes, err := txscript.PushedData(ss)
	if err != nil || len(pushes) != 1 {
		t.Fatalf("pushes %v %v", pushes, err)
	}
	a, _ := btcutil.NewAddressScriptHash(pushes[0], mainnet)
	if a.EncodeAddress() != f.address {
		t.Fatal("nested program does not hash to the address")
	}
}
