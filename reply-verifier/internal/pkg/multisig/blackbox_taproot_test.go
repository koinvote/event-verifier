package multisig_test

// Black-box tests of bc1p multisig (a single-leaf taproot script path whose
// leaf is a multi_a template): templates, commitments and addresses, and the
// wallet check. Written from the taproot multisig spec (§2, §3.1-3.2, test
// list §5.1 B-1 to B-14) before the implementation existed. Each test names
// its B-number.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"

	"koinvote/internal/pkg/multisig"
)

func TestTaprootConstants(t *testing.T) {
	if multisig.P2TR != "p2tr" {
		t.Errorf("P2TR = %q, want p2tr (the value the request table stores)", multisig.P2TR)
	}
	if hex.EncodeToString(multisig.NUMSKey[:]) != trNumsHex {
		t.Errorf("NUMSKey = %x, want BIP-341's H %s", multisig.NUMSKey, trNumsHex)
	}
	if _, err := schnorr.ParsePubKey(multisig.NUMSKey[:]); err != nil {
		t.Errorf("NUMSKey is not a valid x-only key: %v", err)
	}
}

// ---------------------------------------------------------------- B-1

// B-1: every golden template gives the golden verdict, m and n; sixteen keys
// is ErrTooManyKeys and ErrTemplateInvalid together. The golden verdicts are
// also checked against the parser written in this test from spec §2.2.
func TestTaprootGoldenTemplates(t *testing.T) {
	g := trLoadGolden(t)
	if len(g.Templates) < 26 {
		t.Fatalf("golden has %d templates, spec §3.10.4 lists 26", len(g.Templates))
	}
	for _, c := range g.Templates {
		script := bbHex(t, c.ScriptHex)
		m, keys, ok := trParseLeaf(script)
		if ok != c.OK || (ok && (m != c.M || len(keys) != c.N)) {
			t.Fatalf("golden template %s disagrees with the spec's parser: ok %v m %d n %d", c.ID, ok, m, len(keys))
		}
		tmpl, err := multisig.ParseMultiATemplate(script)
		if c.OK {
			if err != nil {
				t.Errorf("B-1 %s: refused: %v", c.ID, err)
				continue
			}
			if tmpl.M != c.M || tmpl.N() != c.N || len(tmpl.Keys) != c.N {
				t.Errorf("B-1 %s: m %d n %d, want %d %d", c.ID, tmpl.M, tmpl.N(), c.M, c.N)
			}
			for i, k := range tmpl.Keys {
				if !bytes.Equal(k, keys[i]) {
					t.Errorf("B-1 %s: key %d differs", c.ID, i)
				}
				if idx, ok := tmpl.KeyIndex(keys[i]); !ok || idx != i {
					t.Errorf("B-1 %s: KeyIndex(key %d) = %d, %v", c.ID, i, idx, ok)
				}
			}
			continue
		}
		if err == nil {
			t.Errorf("B-1 %s: ACCEPTED (m %d n %d)", c.ID, tmpl.M, tmpl.N())
			continue
		}
		bbWant(t, "B-1 "+c.ID, err, multisig.ErrTemplateInvalid)
		tooMany := errors.Is(err, multisig.ErrTooManyKeys)
		if tooMany != (c.GoError == "ErrTooManyKeys") {
			t.Errorf("B-1 %s: ErrTooManyKeys %v, golden %s", c.ID, tooMany, c.GoError)
		}
		if len(script) >= 6 && strings.Contains(err.Error(), hex.EncodeToString(script)) {
			t.Errorf("B-1 %s: error text carries the script", c.ID)
		}
	}
	// The golden ids the spec names must all be there.
	want := []string{"ok-1of1", "ok-2of3", "ok-15of15", "empty", "no-keys", "first-key-checksigadd", "second-key-checksig",
		"second-key-checksigverify", "numequalverify", "trailing-byte", "no-numequal", "threshold-op0", "threshold-1negate",
		"threshold-pushed", "op16-with-15-keys", "m-greater-than-n", "sixteen-keys", "duplicate-key", "x-all-ff",
		"x-not-on-curve", "compressed-33", "pushdata1-key", "checkmultisig-template", "truncated-last-key",
		"op-success-80", "op-success-bb"}
	have := map[string]bool{}
	for _, c := range g.Templates {
		have[c.ID] = true
	}
	for _, id := range want {
		if !have[id] {
			t.Errorf("golden lacks template %s", id)
		}
	}
}

// B-1 (KeyIndex): an exact 32-byte match only; the 33-byte compressed form
// of a leaf key is not in the leaf.
func TestTaprootTemplateKeyIndexIsExact(t *testing.T) {
	f := trNewFix(t, "keyindex", 2, 3, nil, "m", 0)
	tmpl, err := multisig.ParseMultiATemplate(f.leaf)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range f.privs {
		if _, ok := tmpl.KeyIndex(p.PubKey().SerializeCompressed()); ok {
			t.Errorf("KeyIndex matches the 33-byte compressed key %d", i)
		}
		if _, ok := tmpl.KeyIndex(f.keys[i][:31]); ok {
			t.Errorf("KeyIndex matches 31 bytes of key %d", i)
		}
		if _, ok := tmpl.KeyIndex(append(append([]byte(nil), f.keys[i]...), 0)); ok {
			t.Errorf("KeyIndex matches key %d with a byte appended", i)
		}
	}
}

// ---------------------------------------------------------------- B-2

func TestTaprootBuildMultiAScript(t *testing.T) {
	f := trNewFix(t, "build", 15, 15, nil, "m", 0)
	keys := f.keys
	cases := []struct {
		name string
		m    int
		keys [][]byte
		want []error
	}{
		{"31-byte key", 1, [][]byte{keys[0][:31]}, []error{multisig.ErrTemplateInvalid}},
		{"33-byte key", 1, [][]byte{append(append([]byte(nil), keys[0]...), 0x01)}, []error{multisig.ErrTemplateInvalid}},
		{"31 and 33 bytes that realign", 2, [][]byte{keys[0][:31], append([]byte{keys[0][31]}, keys[1]...)}, []error{multisig.ErrTemplateInvalid}},
		{"33-byte compressed key", 1, [][]byte{f.privs[0].PubKey().SerializeCompressed()}, []error{multisig.ErrTemplateInvalid}},
		{"sixteen keys", 1, append(append([][]byte{}, keys...), bbHex(t, trNumsHex)), []error{multisig.ErrTooManyKeys, multisig.ErrTemplateInvalid}},
		{"m = 0", 0, keys[:2], []error{multisig.ErrTemplateInvalid}},
		{"m > n", 3, keys[:2], []error{multisig.ErrTemplateInvalid}},
		{"m < 0", -1, keys[:2], []error{multisig.ErrTemplateInvalid}},
		{"no keys", 1, nil, []error{multisig.ErrTemplateInvalid}},
		{"repeated key", 2, [][]byte{keys[0], keys[0]}, []error{multisig.ErrTemplateInvalid}},
		{"x not on the curve", 1, [][]byte{trNoLiftX(t)}, []error{multisig.ErrTemplateInvalid}},
		{"x all ff", 1, [][]byte{bytes.Repeat([]byte{0xff}, 32)}, []error{multisig.ErrTemplateInvalid}},
	}
	for _, c := range cases {
		s, err := multisig.BuildMultiAScript(c.m, c.keys)
		if err == nil {
			t.Errorf("B-2 %s: built %x", c.name, s)
			continue
		}
		for _, w := range c.want {
			bbWant(t, "B-2 "+c.name, err, w)
		}
	}
	one, err := multisig.BuildMultiAScript(1, keys[:1])
	if err != nil || len(one) != 36 || !bytes.Equal(one, trLeaf(1, keys[:1])) {
		t.Errorf("B-2 1-of-1: %d bytes, %v; want 36 bytes 20 <key> ac 51 9c", len(one), err)
	}
	all, err := multisig.BuildMultiAScript(15, keys)
	if err != nil || len(all) != 512 || !bytes.Equal(all, trLeaf(15, keys)) {
		t.Errorf("B-2 15-of-15: %d bytes, %v; want 512", len(all), err)
	}
	for m := 1; m <= 3; m++ {
		s, err := multisig.BuildMultiAScript(m, keys[:3])
		if err != nil || !bytes.Equal(s, trLeaf(m, keys[:3])) || len(s) != 34*3+2 {
			t.Errorf("B-2 %d-of-3: %x, %v", m, s, err)
		}
	}
	// The input is not modified.
	in := [][]byte{append([]byte(nil), keys[2]...), append([]byte(nil), keys[1]...)}
	if _, err := multisig.BuildMultiAScript(2, in); err != nil || !bytes.Equal(in[0], keys[2]) || !bytes.Equal(in[1], keys[1]) {
		t.Errorf("B-2: BuildMultiAScript changed its input or failed: %v", err)
	}
}

// ---------------------------------------------------------------- B-3

func TestTaprootSortedXOnlyKeys(t *testing.T) {
	f := trNewFix(t, "sort", 5, 5, nil, "m", 0)
	in := make([][]byte, len(f.keys))
	orig := make([][]byte, len(f.keys))
	for i, k := range f.keys {
		in[i] = append([]byte(nil), k...)
		orig[i] = append([]byte(nil), k...)
	}
	out := multisig.SortedXOnlyKeys(in)
	for i := range in {
		if !bytes.Equal(in[i], orig[i]) {
			t.Fatalf("B-3: SortedXOnlyKeys changed its input at %d", i)
		}
	}
	want := trSortedCopy(orig)
	if len(out) != len(want) {
		t.Fatalf("B-3: %d keys out", len(out))
	}
	for i := range want {
		if !bytes.Equal(out[i], want[i]) {
			t.Errorf("B-3: position %d is not in byte order", i)
		}
	}
	// A copy, not the same backing arrays.
	out[0][0] ^= 0xff
	for i := range in {
		if !bytes.Equal(in[i], orig[i]) {
			t.Fatalf("B-3: SortedXOnlyKeys returned the input's own slices")
		}
	}
}

// B-3: two child keys with the same x and different y parity are the same
// leaf key. The leaf and the wallet check compare x-only keys.
//
// Two extended keys that derive P and -P along the same steps would need an
// HMAC-SHA512 preimage, so the DeriveWallet case cannot be constructed and
// is left out (spec §5.1 B-3 allows this); what it reduces to, the same
// x-only key twice in one leaf, is tested here, and DeriveWallet's x-only
// comparison is tested with two writings of one key (same key as xpub and
// Zpub), which give byte-identical children.
func TestTaprootSameXOnlyKeyTwice(t *testing.T) {
	f := trNewFix(t, "parity", 2, 2, nil, "m", 0)
	neg := f.privs[0].PubKey().SerializeCompressed()
	neg[0] ^= 0x01 // 02 <-> 03: the same x, the other y
	if bytes.Equal(neg, f.privs[0].PubKey().SerializeCompressed()) {
		t.Fatal("not negated")
	}
	x := neg[1:]
	if _, err := multisig.BuildMultiAScript(2, [][]byte{f.keys[0], x}); err == nil {
		t.Error("B-3: a leaf with P and -P (same x-only key twice) was built")
	} else {
		bbWant(t, "B-3 BuildMultiAScript P, -P", err, multisig.ErrTemplateInvalid)
	}
	dup := trCat([]byte{0x20}, f.keys[0], []byte{0xac, 0x20}, x, []byte{0xba, 0x52, 0x9c})
	_, err := multisig.ParseMultiATemplate(dup)
	bbWant(t, "B-3 ParseMultiATemplate P, -P", err, multisig.ErrTemplateInvalid)

	g := trLoadGolden(t)
	w := trPayloadWallet(t, g.wallet(t, "w-tr-2of3-nums").address(t, 0, 5).Payload)
	w.Keys[2] = w.Keys[0]
	w.Keys[2].XPub = trReencode(t, w.Keys[0].XPub, trVersionZpub)
	w.Keys[2].ChildPath = append([]uint32(nil), w.Keys[0].ChildPath...)
	_, err = multisig.DeriveWallet(w, bbMain)
	bbWant(t, "B-3 DeriveWallet one key twice", err, multisig.ErrDescriptorInvalid)
}

// ---------------------------------------------------------------- B-4

// B-4: ParseMultiATemplate never panics, and whatever it accepts has exactly
// one spelling: BuildMultiAScript of its m and keys gives the input back.
// The parser written in this test must agree on every input.
func FuzzParseMultiATemplate(f *testing.F) {
	g := trLoadGolden(f)
	for _, c := range g.Templates {
		f.Add(bbHex(f, c.ScriptHex))
	}
	for _, w := range g.Wallets {
		f.Add(bbHex(f, w.Addresses[0].ScriptHex))
	}
	f.Add([]byte{0x20})
	f.Add([]byte{0x60, 0x9c})
	f.Fuzz(func(t *testing.T, script []byte) {
		tmpl, err := multisig.ParseMultiATemplate(script)
		m, keys, ok := trParseLeaf(script)
		if (err == nil) != ok {
			t.Fatalf("ParseMultiATemplate %v, the spec's parser %v, on %x", err, ok, script)
		}
		if err != nil {
			if !errors.Is(err, multisig.ErrTemplateInvalid) {
				t.Fatalf("refusal without ErrTemplateInvalid: %v", err)
			}
			return
		}
		if tmpl.M != m || tmpl.N() != len(keys) || tmpl.M < 1 || tmpl.N() > 15 {
			t.Fatalf("m %d n %d, want %d %d", tmpl.M, tmpl.N(), m, len(keys))
		}
		again, err := multisig.BuildMultiAScript(tmpl.M, tmpl.Keys)
		if err != nil || !bytes.Equal(again, script) {
			t.Fatalf("accepted %x, rebuilt %x (%v)", script, again, err)
		}
	})
}

// ---------------------------------------------------------------- B-5

// B-5: every golden address: TaprootCommit gives the golden leaf hash, output
// key and control block, and so does btcd (ComputeTaprootOutputKey and
// NewBaseTapLeaf(...).TapHash()); BindTaprootAddress accepts the address.
func TestTaprootGoldenCommitments(t *testing.T) {
	g := trLoadGolden(t)
	parities := map[byte]bool{}
	n := 0
	for _, w := range g.Wallets {
		for _, a := range w.Addresses {
			id := fmt.Sprintf("B-5 %s (%d,%d)", w.ID, a.Chain, a.Index)
			ik, leaf := bbHex(t, a.InternalKeyHex), bbHex(t, a.ScriptHex)
			bt := trBtcdCommit(t, ik, leaf, bbMain)
			if trHex(bt.leafHash) != a.LeafHashHex || trHex(bt.outputKey) != a.OutputKeyHex ||
				trHex(bt.controlBlock) != a.ControlBlockHex || bt.address != a.Address || trHex(bt.pkScript) != a.ScriptPubKeyHex {
				t.Fatalf("%s: the golden file disagrees with btcd", id)
			}
			c, err := multisig.TaprootCommit(ik, leaf)
			if err != nil {
				t.Errorf("%s: TaprootCommit: %v", id, err)
				continue
			}
			if !bytes.Equal(c.InternalKey, ik) || trHex(c.LeafHash[:]) != a.LeafHashHex || trHex(c.OutputKey) != a.OutputKeyHex ||
				trHex(c.ControlBlock) != a.ControlBlockHex {
				t.Errorf("%s: TaprootCommit %x %x %x, want %s %s %s", id, c.LeafHash, c.OutputKey, c.ControlBlock,
					a.LeafHashHex, a.OutputKeyHex, a.ControlBlockHex)
			}
			addr, err := multisig.BindTaprootAddress(a.Address, leaf, c.ControlBlock, bbMain)
			if err != nil {
				t.Errorf("%s: BindTaprootAddress: %v", id, err)
				continue
			}
			if _, ok := addr.(*btcutil.AddressTaproot); !ok || addr.EncodeAddress() != a.Address {
				t.Errorf("%s: BindTaprootAddress returned %T %s", id, addr, addr.EncodeAddress())
			}
			parities[c.ControlBlock[0]] = true
			n++
		}
	}
	if n < 37 || !parities[0xc0] || !parities[0xc1] {
		t.Errorf("B-5: %d addresses, parities %v; the golden file must exercise both", n, parities)
	}
}

// B-5: TaprootCommit refuses what is not a leaf and what is not a key.
//
// SPEC-AMBIGUITY: §2.4 requires the leaf to pass §2.2 (so ErrTemplateInvalid
// is asserted for a bad leaf) but names no error class for a bad internal
// key in the Go TaprootCommit (the frontend's taprootOutput says
// INVALID_ARGUMENT); only a refusal is asserted for those.
func TestTaprootCommitRefusals(t *testing.T) {
	f := trNewFix(t, "commit-refusals", 2, 3, nil, "m", 0)
	_, err := multisig.TaprootCommit(f.ik, append(append([]byte(nil), f.leaf...), 0x00))
	bbWant(t, "TaprootCommit leaf with a trailing byte", err, multisig.ErrTemplateInvalid)
	_, err = multisig.TaprootCommit(f.ik, bbTemplate(1, [][]byte{f.privs[0].PubKey().SerializeCompressed()}))
	bbWant(t, "TaprootCommit bc1q template", err, multisig.ErrTemplateInvalid)
	for name, ik := range map[string][]byte{
		"31 bytes":        f.ik[:31],
		"33 bytes":        append(append([]byte(nil), f.ik...), 1),
		"compressed key":  f.privs[0].PubKey().SerializeCompressed(),
		"x all ff":        bytes.Repeat([]byte{0xff}, 32),
		"x has no lift_x": trNoLiftX(t),
		"empty":           nil,
	} {
		if c, err := multisig.TaprootCommit(ik, f.leaf); err == nil {
			t.Errorf("TaprootCommit internal key %s: accepted (%x)", name, c.OutputKey)
		}
	}
}

// ---------------------------------------------------------------- B-6

func TestTaprootBindAddressRefusals(t *testing.T) {
	g := trLoadGolden(t)
	a := g.wallet(t, "w-tr-2of3-real").address(t, 0, 5)
	leaf, cb := bbHex(t, a.ScriptHex), bbHex(t, a.ControlBlockHex)
	// The same leaf keys as w-tr-2of3-real, another internal key.
	other := g.wallet(t, "w-tr-2of3-nums").address(t, 0, 5)
	otherLeaf := g.wallet(t, "w-tr-3of5-multi").address(t, 0, 5)
	tnAddr, err := btcutil.NewAddressTaproot(bbHex(t, a.OutputKeyHex), &chaincfg.TestNet3Params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := multisig.BindTaprootAddress(a.Address, leaf, cb, bbMain); err != nil {
		t.Fatalf("B-6 baseline: %v", err)
	}
	otherIK := trCat(cb[:1], bbHex(t, trNumsHex))
	cases := []struct {
		name    string
		address string
		leaf    []byte
		cb      []byte
		want    error
	}{
		{"parity bit flipped", a.Address, leaf, trFlip(cb, 0, 0x01), multisig.ErrAddressMismatch},
		{"leaf version 0xc2", a.Address, leaf, trFlip(cb, 0, 0x02), multisig.ErrAddressMismatch},
		{"leaf version 0xc4", a.Address, leaf, trFlip(cb, 0, 0x04), multisig.ErrAddressMismatch},
		{"leaf version 0x40", a.Address, leaf, trFlip(cb, 0, 0x80), multisig.ErrAddressMismatch},
		{"control block 32 bytes", a.Address, leaf, cb[:32], multisig.ErrAddressMismatch},
		{"control block 34 bytes", a.Address, leaf, append(append([]byte(nil), cb...), 0x00), multisig.ErrAddressMismatch},
		{"control block 65 bytes", a.Address, leaf, append(append([]byte(nil), cb...), bytes.Repeat([]byte{0x11}, 32)...), multisig.ErrAddressMismatch},
		{"control block empty", a.Address, leaf, nil, multisig.ErrAddressMismatch},
		{"another internal key", a.Address, leaf, otherIK, multisig.ErrAddressMismatch},
		{"another internal key, other parity", a.Address, leaf, trFlip(otherIK, 0, 0x01), multisig.ErrAddressMismatch},
		{"internal key x all ff", a.Address, leaf, trCat(cb[:1], bytes.Repeat([]byte{0xff}, 32)), multisig.ErrAddressMismatch},
		{"internal key without lift_x", a.Address, leaf, trCat(cb[:1], trNoLiftX(t)), multisig.ErrAddressMismatch},
		{"another wallet's leaf", a.Address, bbHex(t, otherLeaf.ScriptHex), cb, multisig.ErrAddressMismatch},
		{"the address of the same leaf under H", other.Address, leaf, cb, multisig.ErrAddressMismatch},
		{"leaf with a byte appended", a.Address, append(append([]byte(nil), leaf...), 0x00), cb, multisig.ErrTemplateInvalid},
		{"leaf empty", a.Address, nil, cb, multisig.ErrTemplateInvalid},
		{"address in capitals", strings.ToUpper(a.Address), leaf, cb, multisig.ErrAddressMismatch},
		{"testnet address", tnAddr.EncodeAddress(), leaf, cb, multisig.ErrAddressMismatch},
		{"another bc1p address", other.Address, leaf, cb, multisig.ErrAddressMismatch},
		{"empty address", "", leaf, cb, multisig.ErrAddressMismatch},
		{"address with a trailing space", a.Address + " ", leaf, cb, multisig.ErrAddressMismatch},
	}
	for _, c := range cases {
		_, err := multisig.BindTaprootAddress(c.address, c.leaf, c.cb, bbMain)
		bbWant(t, "B-6 "+c.name, err, c.want)
		if c.want == multisig.ErrAddressMismatch && errors.Is(err, multisig.ErrTemplateInvalid) {
			t.Errorf("B-6 %s: also ErrTemplateInvalid", c.name)
		}
		if err != nil && (strings.Contains(err.Error(), a.Address) || strings.Contains(err.Error(), a.ScriptHex) ||
			strings.Contains(err.Error(), a.ControlBlockHex)) {
			t.Errorf("B-6 %s: error text leaks the address, leaf or control block", c.name)
		}
	}
	if _, err := multisig.BindTaprootAddress(a.Address, leaf, cb, nil); err == nil {
		t.Error("B-6: nil network accepted")
	}
	// The same leaf and control block on testnet bind the testnet address only.
	if _, err := multisig.BindTaprootAddress(tnAddr.EncodeAddress(), leaf, cb, &chaincfg.TestNet3Params); err != nil {
		t.Errorf("B-6: testnet address with testnet params: %v", err)
	}
}

// ---------------------------------------------------------------- B-7

// B-7: a 512-byte leaf takes the three-byte CompactSize fd 00 02 in its
// leaf hash.
func TestTaproot15of15LeafHash(t *testing.T) {
	g := trLoadGolden(t)
	w := g.wallet(t, "w-tr-15of15")
	for _, a := range w.Addresses {
		leaf := bbHex(t, a.ScriptHex)
		if len(leaf) != 512 {
			t.Fatalf("B-7: 15-of-15 leaf is %d bytes", len(leaf))
		}
		if !bytes.Equal(trCompactSize(len(leaf)), []byte{0xfd, 0x00, 0x02}) {
			t.Fatal("B-7: CompactSize(512) is not fd 00 02")
		}
		tag := sha256.Sum256([]byte("TapLeaf"))
		h := sha256.New()
		h.Write(tag[:])
		h.Write(tag[:])
		h.Write([]byte{0xc0, 0xfd, 0x00, 0x02})
		h.Write(leaf)
		manual := h.Sum(nil)
		btcd := txscript.NewBaseTapLeaf(leaf).TapHash()
		if !bytes.Equal(manual, btcd[:]) || trHex(manual) != a.LeafHashHex {
			t.Fatalf("B-7: manual %x, btcd %x, golden %s", manual, btcd, a.LeafHashHex)
		}
		c, err := multisig.TaprootCommit(bbHex(t, a.InternalKeyHex), leaf)
		if err != nil || !bytes.Equal(c.LeafHash[:], manual) {
			t.Errorf("B-7: TaprootCommit leaf hash %x, %v; want %x", c.LeafHash, err, manual)
		}
	}
	// Seven keys (240 bytes) still take one byte, eight (274) take three.
	f := trNewFix(t, "lens", 8, 8, nil, "m", 0)
	for _, n := range []int{7, 8} {
		leaf := trLeaf(1, f.keys[:n])
		c, err := multisig.TaprootCommit(f.ik, leaf)
		want := txscript.NewBaseTapLeaf(leaf).TapHash()
		if err != nil || !bytes.Equal(c.LeafHash[:], want[:]) {
			t.Errorf("B-7: %d keys (%d bytes): leaf hash %x, %v; want %x", n, len(leaf), c.LeafHash, err, want)
		}
	}
}

// ---------------------------------------------------------------- B-8

// B-8: every golden address: BindWallet(payload) gives the golden script,
// address, keys, internal key, control block and wallet hash, and
// DeriveWallet of the same wallet agrees.
func TestTaprootGoldenWallets(t *testing.T) {
	g := trLoadGolden(t)
	for _, w := range g.Wallets {
		if w.ScriptType != "p2tr" {
			t.Fatalf("wallet %s script_type %q", w.ID, w.ScriptType)
		}
		for _, a := range w.Addresses {
			id := fmt.Sprintf("B-8 %s (%d,%d)", w.ID, a.Chain, a.Index)
			in := trPayloadWallet(t, a.Payload)
			before := trCopyWallet(in)
			bw, err := multisig.BindWallet(in, a.Address, bbMain)
			if err != nil {
				t.Errorf("%s: BindWallet: %v", id, err)
				continue
			}
			dw, err := multisig.DeriveWallet(in, bbMain)
			if err != nil {
				t.Errorf("%s: DeriveWallet: %v", id, err)
				continue
			}
			if !reflect.DeepEqual(in, before) {
				t.Errorf("%s: the wallet was modified", id)
			}
			for _, x := range []*multisig.DerivedWallet{bw, dw} {
				if trHex(x.Script) != a.ScriptHex || x.Address != a.Address || trHex(x.InternalKey) != a.InternalKeyHex ||
					trHex(x.ControlBlock) != a.ControlBlockHex || trHex(x.WalletHash[:]) != a.WalletHashHex {
					t.Errorf("%s: script %x address %s internal key %x control block %x hash %x; golden %s %s %s %s %s",
						id, x.Script, x.Address, x.InternalKey, x.ControlBlock, x.WalletHash,
						a.ScriptHex, a.Address, a.InternalKeyHex, a.ControlBlockHex, a.WalletHashHex)
					continue
				}
				if len(x.Keys) != len(a.Keys) {
					t.Errorf("%s: %d keys, golden %d", id, len(x.Keys), len(a.Keys))
					continue
				}
				for i, k := range x.Keys {
					gk := a.Keys[i]
					if len(k.PubKey) != 32 || trHex(k.PubKey) != gk.PubKey || k.Fingerprint != gk.Fingerprint || k.FullPath != gk.Path {
						t.Errorf("%s: key %d %x %s %s, golden %s %s %s", id, i, k.PubKey, k.Fingerprint, k.FullPath, gk.PubKey, gk.Fingerprint, gk.Path)
					}
				}
			}
			// The payload lists the keys in script order, so InputIndex is
			// the position for BindWallet; DeriveWallet of the descriptor
			// order is in the golden file.
			for i, k := range bw.Keys {
				if k.InputIndex != i {
					t.Errorf("%s: payload key %d has InputIndex %d", id, i, k.InputIndex)
				}
			}
		}
	}
}

// ---------------------------------------------------------------- B-9

// B-9: every malformed internal key, and an internal key with the wrong
// script type, is ErrDescriptorInvalid and nothing else; no error text
// carries a key or a path.
func TestTaprootWalletRefusals(t *testing.T) {
	g := trLoadGolden(t)
	xpubW := g.wallet(t, "w-tr-2of3-real")
	xa := xpubW.address(t, 0, 5)
	base := trPayloadWallet(t, xa.Payload)                                             // internal key {xpub, child_path}
	nums := trPayloadWallet(t, g.wallet(t, "w-tr-2of3-nums").address(t, 0, 5).Payload) // {x_only}
	acct3 := trAccount(t, 3)
	xprv := acct3.String()
	tpub := trReencode(t, base.InternalKey.XPub, trVersionTpub)
	badChecksum := base.InternalKey.XPub[:len(base.InternalKey.XPub)-1] + map[bool]string{true: "2", false: "3"}[strings.HasSuffix(base.InternalKey.XPub, "3")]

	type cs struct {
		name string
		w    multisig.Wallet
	}
	var cases []cs
	add := func(name string, from multisig.Wallet, mod func(w *multisig.Wallet)) {
		w := trCopyWallet(from)
		mod(&w)
		cases = append(cases, cs{name, w})
	}
	add("p2tr without an internal key", base, func(w *multisig.Wallet) { w.InternalKey = nil })
	add("p2wsh with an internal key", base, func(w *multisig.Wallet) { w.ScriptType = multisig.P2WSH })
	add("p2sh-p2wsh with an internal key", base, func(w *multisig.Wallet) { w.ScriptType = multisig.P2SHP2WSH })
	add("p2sh with an x-only internal key", nums, func(w *multisig.Wallet) { w.ScriptType = multisig.P2SH })
	add("both xpub and x_only", base, func(w *multisig.Wallet) { w.InternalKey.XOnly = bbHex(t, trNumsHex) })
	add("neither xpub nor x_only", base, func(w *multisig.Wallet) { w.InternalKey = &multisig.InternalKey{} })
	add("neither, with a child path", base, func(w *multisig.Wallet) { w.InternalKey.XPub = "" })
	add("x_only 31 bytes", nums, func(w *multisig.Wallet) { w.InternalKey.XOnly = w.InternalKey.XOnly[:31] })
	add("x_only 33 bytes", nums, func(w *multisig.Wallet) { w.InternalKey.XOnly = append(w.InternalKey.XOnly, 0x01) })
	add("x_only 33-byte compressed key", nums, func(w *multisig.Wallet) { w.InternalKey.XOnly = append([]byte{0x02}, w.InternalKey.XOnly...) })
	add("x_only all ff", nums, func(w *multisig.Wallet) { w.InternalKey.XOnly = bytes.Repeat([]byte{0xff}, 32) })
	add("x_only without lift_x", nums, func(w *multisig.Wallet) { w.InternalKey.XOnly = trNoLiftX(t) })
	add("x_only all zero", nums, func(w *multisig.Wallet) { w.InternalKey.XOnly = make([]byte, 32) })
	add("x_only with a child path", nums, func(w *multisig.Wallet) { w.InternalKey.ChildPath = []uint32{0, 5} })
	add("xpub is an xprv", base, func(w *multisig.Wallet) { w.InternalKey.XPub = xprv })
	add("xpub is a tpub on mainnet", base, func(w *multisig.Wallet) { w.InternalKey.XPub = tpub })
	add("xpub with a bad checksum", base, func(w *multisig.Wallet) { w.InternalKey.XPub = badChecksum })
	add("xpub not Base58", base, func(w *multisig.Wallet) { w.InternalKey.XPub = "xpub0OIl" })
	add("xpub child path empty", base, func(w *multisig.Wallet) { w.InternalKey.ChildPath = nil })
	add("xpub child path with a hardened step", base, func(w *multisig.Wallet) { w.InternalKey.ChildPath = []uint32{0, trH + 5} })
	add("xpub child path of 11 steps", base, func(w *multisig.Wallet) {
		w.InternalKey.ChildPath = []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	})
	add("xpub is a 32-byte key in hex", base, func(w *multisig.Wallet) { w.InternalKey.XPub = xa.Keys[0].PubKey })
	for _, c := range cases {
		var leak bbLeak
		for _, k := range c.w.Keys {
			leak.add("xpub", k.XPub)
		}
		if c.w.InternalKey != nil {
			leak.add("internal xpub", c.w.InternalKey.XPub)
			if len(c.w.InternalKey.XOnly) >= 8 {
				leak.add("internal x_only", hex.EncodeToString(c.w.InternalKey.XOnly))
				leak.add("internal x_only upper", strings.ToUpper(hex.EncodeToString(c.w.InternalKey.XOnly)))
			}
		}
		leak.add("xprv", xprv)
		leak.add("address", xa.Address)
		_, err := multisig.DeriveWallet(c.w, bbMain)
		bbWant(t, "B-9 DeriveWallet "+c.name, err, multisig.ErrDescriptorInvalid)
		if bbErrIs(err, multisig.ErrAddressMismatch, multisig.ErrUnsupportedScriptType, multisig.ErrTemplateInvalid) {
			t.Errorf("B-9 DeriveWallet %s: %s, want ErrDescriptorInvalid only", c.name, bbClassify(err))
		}
		leak.check(t, "B-9 DeriveWallet "+c.name, err)
		_, err = multisig.BindWallet(c.w, xa.Address, bbMain)
		bbWant(t, "B-9 BindWallet "+c.name, err, multisig.ErrDescriptorInvalid)
		leak.check(t, "B-9 BindWallet "+c.name, err)
		if err != nil && strings.Contains(err.Error(), "0/5") {
			t.Errorf("B-9 %s: error text carries the path: %q", c.name, err)
		}
	}
	// Spec §3.2 step 1: a type outside the four stays ErrUnsupportedScriptType,
	// with or without an internal key.
	for _, st := range []multisig.ScriptType{"", "P2TR", "tr", "p2tr ", "p2wpkh"} {
		w := trCopyWallet(base)
		w.ScriptType = st
		_, err := multisig.DeriveWallet(w, bbMain)
		bbWant(t, fmt.Sprintf("B-9 type %q", st), err, multisig.ErrUnsupportedScriptType)
	}
}

// ---------------------------------------------------------------- B-10

// B-10: the wallet hash does not change with the extended-key level (leaf
// keys and internal key alike), multi_a in sorted order versus
// sortedmulti_a, or xpub versus Zpub.
func TestTaprootWalletHashNormalization(t *testing.T) {
	g := trLoadGolden(t)
	a := g.wallet(t, "w-tr-2of3-real").address(t, 0, 5)
	base := trPayloadWallet(t, a.Payload)
	want, err := multisig.BindWallet(base, a.Address, bbMain)
	if err != nil {
		t.Fatal(err)
	}
	same := func(name string, w multisig.Wallet) {
		t.Helper()
		got, err := multisig.BindWallet(w, a.Address, bbMain)
		if err != nil {
			t.Errorf("B-10 %s: %v", name, err)
			return
		}
		if got.WalletHash != want.WalletHash || !bytes.Equal(got.Script, want.Script) || !bytes.Equal(got.ControlBlock, want.ControlBlock) {
			t.Errorf("B-10 %s: another wallet hash, script or control block", name)
		}
	}
	nextLevel := func(xpub string, first uint32) string {
		k, err := trKeyFromString(xpub)
		if err != nil {
			t.Fatal(err)
		}
		return trDerive(t, k, first).String()
	}

	w := trCopyWallet(base)
	for i := range w.Keys {
		w.Keys[i].XPub = nextLevel(w.Keys[i].XPub, w.Keys[i].ChildPath[0])
		w.Keys[i].ChildPath = w.Keys[i].ChildPath[1:]
	}
	same("leaf keys one level down", w)

	w = trCopyWallet(base)
	w.InternalKey.XPub = nextLevel(w.InternalKey.XPub, w.InternalKey.ChildPath[0])
	w.InternalKey.ChildPath = w.InternalKey.ChildPath[1:]
	same("internal key one level down", w)

	w2 := trCopyWallet(w)
	for i := range w2.Keys {
		w2.Keys[i].XPub = nextLevel(w2.Keys[i].XPub, w2.Keys[i].ChildPath[0])
		w2.Keys[i].ChildPath = w2.Keys[i].ChildPath[1:]
	}
	same("everything one level down", w2)

	w = trCopyWallet(base)
	w.Sorted = false // the payload lists the keys in script (sorted) order
	same("multi_a in sorted order", w)

	w = trCopyWallet(base)
	w.Keys[0], w.Keys[2] = w.Keys[2], w.Keys[0]
	same("sortedmulti_a with the keys listed in another order", w)

	w = trCopyWallet(base)
	for i := range w.Keys {
		w.Keys[i].XPub = trReencode(t, w.Keys[i].XPub, trVersionZpub)
	}
	w.InternalKey.XPub = trReencode(t, w.InternalKey.XPub, trVersionZpub)
	same("Zpub", w)

	w = trCopyWallet(base)
	for i := range w.Keys {
		w.Keys[i].Fingerprint = "00000000"
		w.Keys[i].OriginPath = ""
	}
	same("other fingerprints and no origin", w)

	// multi_a written in another order is another leaf and another address.
	w = trCopyWallet(base)
	w.Sorted = false
	w.Keys[0], w.Keys[1] = w.Keys[1], w.Keys[0]
	if _, err := multisig.BindWallet(w, a.Address, bbMain); !bbErrIs(err, multisig.ErrAddressMismatch) {
		t.Errorf("B-10: multi_a in another order bound to the address: %v", err)
	}
}

// ---------------------------------------------------------------- B-11

// B-11: the hash changes with the internal key (H x-only, the NUMS extended
// key, a real key, and the x-only spelling of an extended key's child), with
// any leaf key, with M, and between p2tr and p2wsh of the same keys.
func TestTaprootWalletHashChanges(t *testing.T) {
	g := trLoadGolden(t)
	hashOf := func(w multisig.Wallet) ([32]byte, *multisig.DerivedWallet) {
		t.Helper()
		dw, err := multisig.DeriveWallet(w, bbMain)
		if err != nil {
			t.Fatalf("B-11 DeriveWallet: %v", err)
		}
		return dw.WalletHash, dw
	}
	nums := trPayloadWallet(t, g.wallet(t, "w-tr-2of3-nums").address(t, 0, 5).Payload)
	numsXPub := trPayloadWallet(t, g.wallet(t, "w-tr-2of3-numsxpub").address(t, 0, 5).Payload)
	real := trPayloadWallet(t, g.wallet(t, "w-tr-2of3-real").address(t, 0, 5).Payload)
	hashes := map[string][32]byte{}
	add := func(name string, w multisig.Wallet) {
		h, _ := hashOf(w)
		for other, oh := range hashes {
			if oh == h {
				t.Errorf("B-11: %s and %s have the same wallet hash", name, other)
			}
		}
		hashes[name] = h
	}
	add("H x-only", nums)
	add("NUMS xpub", numsXPub)
	add("real internal key", real)

	// The NUMS xpub's child at (0,5), written as x-only: the same address,
	// another hash (the form byte 0x01 / 0x02, spec §2.8).
	_, dwX := hashOf(numsXPub)
	asX := trCopyWallet(numsXPub)
	asX.InternalKey = &multisig.InternalKey{XOnly: append([]byte(nil), dwX.InternalKey...)}
	_, dwAsX := hashOf(asX)
	if dwAsX.Address != dwX.Address || !bytes.Equal(dwAsX.ControlBlock, dwX.ControlBlock) {
		t.Fatalf("B-11: the same internal key written as x-only gives another address")
	}
	add("NUMS xpub child written as x-only", asX)

	w := trCopyWallet(nums)
	w.Keys[1].XPub = trNeuter(t, trAccount(t, 5)).String()
	add("one leaf key changed", w)

	w = trCopyWallet(nums)
	w.M = 3
	add("M changed", w)

	w = trCopyWallet(nums)
	w.M = 1
	add("M 1", w)

	w = trCopyWallet(nums)
	w.ScriptType, w.InternalKey = multisig.P2WSH, nil
	add("the same leaf keys as p2wsh", w)
}

// ---------------------------------------------------------------- B-12, B-13

// B-12: the internal key may be one of the leaf keys.
func TestTaprootInternalKeyMayBeALeafKey(t *testing.T) {
	g := trLoadGolden(t)
	w := g.wallet(t, "w-tr-2of2-ikleaf")
	for _, a := range w.Addresses {
		dw, err := multisig.BindWallet(trPayloadWallet(t, a.Payload), a.Address, bbMain)
		if err != nil {
			t.Fatalf("B-12 (%d,%d): %v", a.Chain, a.Index, err)
		}
		found := false
		for _, k := range dw.Keys {
			found = found || bytes.Equal(k.PubKey, dw.InternalKey)
		}
		if !found {
			t.Errorf("B-12 (%d,%d): the golden wallet's internal key is not one of its leaf keys", a.Chain, a.Index)
		}
	}
}

// B-13: sixteen leaf keys are ErrTooManyKeys (with ErrTemplateInvalid);
// fifteen derive (the golden 15-of-15).
func TestTaprootLeafKeyCount(t *testing.T) {
	g := trLoadGolden(t)
	a := g.wallet(t, "w-tr-15of15").address(t, 0, 0)
	w := trPayloadWallet(t, a.Payload)
	if _, err := multisig.BindWallet(w, a.Address, bbMain); err != nil {
		t.Fatalf("B-13 fifteen keys: %v", err)
	}
	sixteen := trCopyWallet(w)
	extra := sixteen.Keys[0]
	extra.XPub = trNeuter(t, trDerive(t, trSigner(t, 0), trH+99)).String()
	sixteen.Keys = append(sixteen.Keys, extra)
	_, err := multisig.DeriveWallet(sixteen, bbMain)
	bbWant(t, "B-13 sixteen keys", err, multisig.ErrTooManyKeys)
	bbWant(t, "B-13 sixteen keys", err, multisig.ErrTemplateInvalid)
	for _, m := range []int{0, 16} {
		x := trCopyWallet(w)
		x.M = m
		_, err := multisig.DeriveWallet(x, bbMain)
		bbWant(t, fmt.Sprintf("B-13 M %d of 15", m), err, multisig.ErrDescriptorInvalid)
	}
	none := trCopyWallet(w)
	none.Keys = nil
	_, err = multisig.DeriveWallet(none, bbMain)
	bbWant(t, "B-13 no leaf keys", err, multisig.ErrDescriptorInvalid)
}

// ---------------------------------------------------------------- B-14

// B-14: the wallet hash preimage of spec §2.8 written out here, from nodes
// derived with hdkeychain, for an x-only and an extended internal key.
func TestTaprootWalletHashPreimage(t *testing.T) {
	g := trLoadGolden(t)
	for _, id := range []string{"w-tr-2of3-nums", "w-tr-2of3-real", "w-tr-2of2-prefix", "w-tr-3of5-multi"} {
		gw := g.wallet(t, id)
		for _, a := range gw.Addresses {
			w := trPayloadWallet(t, a.Payload)
			dw, err := multisig.DeriveWallet(w, bbMain)
			if err != nil {
				t.Fatalf("B-14 %s: %v", id, err)
			}
			var pre bytes.Buffer
			pre.WriteString("koinvote/multisig-lookup/v1")
			pre.Write([]byte{0x00})
			pre.WriteString("tr")
			pre.Write([]byte{0x00, byte(w.M), 0x00})
			for _, k := range w.Keys { // the payload is in script order
				x, err := trKeyFromString(k.XPub)
				if err != nil {
					t.Fatal(err)
				}
				parent := trDerive(t, x, k.ChildPath[:len(k.ChildPath)-1]...)
				pub, err := parent.ECPubKey()
				if err != nil {
					t.Fatal(err)
				}
				pre.Write(parent.ChainCode())
				pre.Write(pub.SerializeCompressed())
			}
			pre.Write([]byte{0x00})
			if w.InternalKey.XPub != "" {
				x, err := trKeyFromString(w.InternalKey.XPub)
				if err != nil {
					t.Fatal(err)
				}
				cp := w.InternalKey.ChildPath
				parent := trDerive(t, x, cp[:len(cp)-1]...)
				pub, err := parent.ECPubKey()
				if err != nil {
					t.Fatal(err)
				}
				pre.Write([]byte{0x01})
				pre.Write(parent.ChainCode())
				pre.Write(pub.SerializeCompressed())
			} else {
				pre.Write([]byte{0x02})
				pre.Write(w.InternalKey.XOnly)
			}
			want := sha256.Sum256(pre.Bytes())
			if dw.WalletHash != want {
				t.Errorf("B-14 %s (%d,%d): wallet hash %x, the preimage of spec §2.8 gives %x", id, a.Chain, a.Index, dw.WalletHash, want)
			}
		}
	}
}

// ---------------------------------------------------------------- the old types

// ParseTemplate, BuildScript, AddressFromScript and BindAddress keep
// refusing "p2tr" (spec §3.1): they have no internal key.
func TestTaprootOldEntryPointsStayUnsupported(t *testing.T) {
	f := bbNew(t, multisig.P2WSH, 2, 3, true, "tr-old", 0)
	_, err := multisig.AddressFromScript(multisig.P2TR, f.script, bbMain)
	bbWant(t, "AddressFromScript p2tr", err, multisig.ErrUnsupportedScriptType)
	_, err = multisig.BindAddress(f.addr, multisig.P2TR, f.script, bbMain)
	bbWant(t, "BindAddress p2tr", err, multisig.ErrUnsupportedScriptType)
	tr := trNewFix(t, "tr-old", 2, 3, nil, "m", 0)
	_, err = multisig.ParseTemplate(tr.leaf)
	bbWant(t, "ParseTemplate of a multi_a leaf", err, multisig.ErrTemplateInvalid)
	_, err = multisig.BindAddress(tr.commit.address, multisig.P2WSH, tr.leaf, bbMain)
	bbWant(t, "BindAddress p2wsh of a multi_a leaf", err, multisig.ErrTemplateInvalid)
}
