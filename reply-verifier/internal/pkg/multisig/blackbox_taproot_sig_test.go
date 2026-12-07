package multisig_test

// Black-box tests of bc1p multisig requests and partial signatures: the four
// digests, NewRequest's refusals and the strict Schnorr format (taproot
// multisig spec §2.5, §2.6, §3.3; test list §5.1 B-15 to B-20).

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/pkg/multisig"
)

// trGoldenRequest rebuilds a golden request with NewRequest.
func trGoldenRequest(t testing.TB, r *trGRequest) *multisig.Request {
	t.Helper()
	req, err := multisig.NewRequest(multisig.RequestParams{
		Address: r.Address, ScriptType: multisig.P2TR, Script: bbHex(t, r.ScriptHex),
		ControlBlock: bbHex(t, r.ControlBlockHex), Message: r.Plaintext, TxVersion: r.TxVersion, Net: bbMain,
	})
	if err != nil {
		t.Fatalf("%s: NewRequest: %v", r.ID, err)
	}
	return req
}

// ---------------------------------------------------------------- B-15

// B-15: every golden request: to_spend and to_sign as BIP-322 builds them
// here, the four digests equal the golden ones and btcd's
// CalcTapscriptSignaturehash (SigHashDefault and SigHashAll, over 6a and
// 6a00), and Request.SigHash() is the hash_type 0x00 standard digest.
func TestTaprootGoldenRequests(t *testing.T) {
	g := trLoadGolden(t)
	if len(g.Requests) != 17 {
		t.Errorf("golden has %d requests, spec §3.10.4 lists 17", len(g.Requests))
	}
	for i := range g.Requests {
		r := &g.Requests[i]
		id := "B-15 " + r.ID
		spk := bbHex(t, r.ScriptPubKeyHex)
		leaf := bbHex(t, r.ScriptHex)
		toSpend := bbToSpend(r.Plaintext, spk)
		toSign := bbToSign(toSpend, r.TxVersion, []byte{txscript.OP_RETURN})
		trezor := bbToSign(toSpend, r.TxVersion, []byte{txscript.OP_RETURN, txscript.OP_0})
		if trHex(bbSerialize(t, toSpend)) != r.ToSpendHex || trHex(bbSerialize(t, toSign)) != r.ToSignHex {
			t.Fatalf("%s: the golden to_spend or to_sign is not BIP-322's", id)
		}
		if trHex(trTaggedHash("BIP0322-signed-message", []byte(r.Plaintext))) != r.MessageHashHex {
			t.Fatalf("%s: message hash", id)
		}
		want := map[string][]byte{
			"default":        trDigest(t, toSign, spk, leaf, txscript.SigHashDefault),
			"all":            trDigest(t, toSign, spk, leaf, txscript.SigHashAll),
			"trezor default": trDigest(t, trezor, spk, leaf, txscript.SigHashDefault),
			"trezor all":     trDigest(t, trezor, spk, leaf, txscript.SigHashAll),
		}
		golden := map[string]string{"default": r.SighashDefaultHex, "all": r.SighashAllHex,
			"trezor default": r.SighashTrezorDefaultHex, "trezor all": r.SighashTrezorAllHex}
		for k, d := range want {
			if trHex(d) != golden[k] {
				t.Fatalf("%s: golden %s digest %s, btcd %x", id, k, golden[k], d)
			}
		}
		req := trGoldenRequest(t, r)
		if !bytes.Equal(req.SigHash(), want["default"]) {
			t.Errorf("%s: SigHash() %x, want the hash_type 0x00 standard digest %x", id, req.SigHash(), want["default"])
		}
		if req.M() < 1 || req.N() != len(r.Signers) || req.TxVersion() != r.TxVersion {
			t.Errorf("%s: M %d N %d version %d", id, req.M(), req.N(), req.TxVersion())
		}
		for j, k := range req.Keys() {
			if len(k) != 32 || trHex(k) != r.Signers[j].PubKey {
				t.Errorf("%s: key %d is %x, want the 32-byte %s", id, j, k, r.Signers[j].PubKey)
			}
		}
		// The 65-byte signatures are over the "all" digest, so they pin it
		// through the package, and the Trezor signature pins the default
		// 6a00 digest.
		for _, s := range r.PartialSigsAll {
			sig := bbHex(t, s.SignatureHex)
			pub, err := schnorr.ParsePubKey(bbHex(t, s.PubKey))
			if err != nil {
				t.Fatal(err)
			}
			ps, err := schnorr.ParseSignature(sig[:64])
			if err != nil || !ps.Verify(want["all"], pub) {
				t.Fatalf("%s: golden 65-byte signature %d is not over the all digest", id, s.KeyIndex)
			}
		}
	}
}

// ---------------------------------------------------------------- B-16

func TestTaprootNewRequestRefusals(t *testing.T) {
	g := trLoadGolden(t)
	r := g.request(t, "r-tr-2of3-real-v0-single")
	leaf, cb := bbHex(t, r.ScriptHex), bbHex(t, r.ControlBlockHex)
	base := multisig.RequestParams{Address: r.Address, ScriptType: multisig.P2TR, Script: leaf, ControlBlock: cb,
		Message: r.Plaintext, TxVersion: 0, Net: bbMain}
	if _, err := multisig.NewRequest(base); err != nil {
		t.Fatalf("B-16 baseline: %v", err)
	}
	wsh := bbNew(t, multisig.P2WSH, 2, 3, true, "tr-newreq", 0)
	otherIK := trCat(cb[:1], bbHex(t, trNumsHex))
	cases := []struct {
		name string
		mod  func(p *multisig.RequestParams)
		want error // nil: any error
	}{
		{"no control block", func(p *multisig.RequestParams) { p.ControlBlock = nil }, multisig.ErrAddressMismatch},
		{"control block 32 bytes", func(p *multisig.RequestParams) { p.ControlBlock = cb[:32] }, multisig.ErrAddressMismatch},
		{"control block 34 bytes", func(p *multisig.RequestParams) { p.ControlBlock = append(append([]byte(nil), cb...), 0) }, multisig.ErrAddressMismatch},
		{"leaf version 0xc2", func(p *multisig.RequestParams) { p.ControlBlock = trFlip(cb, 0, 0x02) }, multisig.ErrAddressMismatch},
		{"parity flipped", func(p *multisig.RequestParams) { p.ControlBlock = trFlip(cb, 0, 0x01) }, multisig.ErrAddressMismatch},
		{"internal key replaced", func(p *multisig.RequestParams) { p.ControlBlock = otherIK }, multisig.ErrAddressMismatch},
		{"internal key not a key", func(p *multisig.RequestParams) { p.ControlBlock = trCat(cb[:1], bytes.Repeat([]byte{0xff}, 32)) }, multisig.ErrAddressMismatch},
		{"bc1q template as p2tr", func(p *multisig.RequestParams) { p.Script = wsh.script }, multisig.ErrTemplateInvalid},
		{"leaf with a trailing byte", func(p *multisig.RequestParams) { p.Script = append(append([]byte(nil), leaf...), 0) }, multisig.ErrTemplateInvalid},
		{"another address", func(p *multisig.RequestParams) { p.Address = g.request(t, "r-tr-2of3-nums-v0-single").Address }, multisig.ErrAddressMismatch},
		{"version 1", func(p *multisig.RequestParams) { p.TxVersion = 1 }, nil},
		{"no network", func(p *multisig.RequestParams) { p.Net = nil }, nil},
	}
	for _, c := range cases {
		p := base
		c.mod(&p)
		_, err := multisig.NewRequest(p)
		if c.want == nil {
			if err == nil {
				t.Errorf("B-16 %s: accepted", c.name)
			}
			continue
		}
		bbWant(t, "B-16 "+c.name, err, c.want)
	}
	// A P2WSH request with a control block is refused; the same without one
	// is fine.
	p := wsh.params()
	if _, err := multisig.NewRequest(p); err != nil {
		t.Fatalf("B-16 p2wsh baseline: %v", err)
	}
	p.ControlBlock = cb
	_, err := multisig.NewRequest(p)
	bbWant(t, "B-16 p2wsh with a control block", err, multisig.ErrAddressMismatch)
}

// ---------------------------------------------------------------- B-17

// B-17: every golden signature check gives its expected status through
// CheckPartialSignature (after the service's length check), the golden error
// class, and the key index when accepted.
func TestTaprootGoldenSignatureChecks(t *testing.T) {
	g := trLoadGolden(t)
	if len(g.SignatureChecks) != 38 {
		t.Errorf("golden has %d signature checks, want 2 x 19", len(g.SignatureChecks))
	}
	reqs := map[string]*multisig.Request{}
	for _, c := range g.SignatureChecks {
		r := g.request(t, c.Request)
		req := reqs[c.Request]
		if req == nil {
			req = trGoldenRequest(t, r)
			reqs[c.Request] = req
		}
		pub, sig := bbHex(t, c.PubKey), bbHex(t, c.SignatureHex)
		idx, err := req.CheckPartialSignature(pub, sig)
		if got := trExpect(sig, err); got != c.Expect {
			t.Errorf("B-17 %s %s: %s (%v), want %s", c.Request, c.Label, got, err, c.Expect)
			continue
		}
		if c.GoError != "" {
			want := map[string]error{"ErrKeyNotInScript": multisig.ErrKeyNotInScript, "ErrSignatureNotStrict": multisig.ErrSignatureNotStrict,
				"ErrSignatureInvalid": multisig.ErrSignatureInvalid, "ErrTrezorVariant": multisig.ErrTrezorVariant}[c.GoError]
			bbWant(t, fmt.Sprintf("B-17 %s %s", c.Request, c.Label), err, want)
		}
		if c.Expect == "trezor" && bbErrIs(err, multisig.ErrSignatureInvalid) {
			t.Errorf("B-17 %s %s: the Trezor variant also matches ErrSignatureInvalid", c.Request, c.Label)
		}
		if c.Expect == "ok" {
			want := -1
			for _, s := range r.Signers {
				if s.PubKey == c.PubKey {
					want = s.KeyIndex
				}
			}
			if idx != want {
				t.Errorf("B-17 %s %s: index %d, want %d", c.Request, c.Label, idx, want)
			}
		}
	}
	// Every golden partial signature is accepted at its own index.
	for i := range g.Requests {
		r := &g.Requests[i]
		req := trGoldenRequest(t, r)
		for _, set := range [][]trGSig{r.PartialSigsDefault, r.PartialSigsAll} {
			for _, s := range set {
				idx, err := req.CheckPartialSignature(bbHex(t, s.PubKey), bbHex(t, s.SignatureHex))
				if err != nil || idx != s.KeyIndex {
					t.Errorf("B-17 %s: partial signature %d (%d bytes): index %d, %v", r.ID, s.KeyIndex, len(s.SignatureHex)/2, idx, err)
				}
			}
		}
		_, err := req.CheckPartialSignature(bbHex(t, r.TrezorSig.PubKey), bbHex(t, r.TrezorSig.SignatureHex))
		bbWant(t, "B-17 "+r.ID+" trezor_sig", err, multisig.ErrTrezorVariant)
	}
}

// B-17: a signature the script engine would accept but with a hash type
// other than SIGHASH_DEFAULT (64 bytes) or SIGHASH_ALL (65 bytes, 0x01) is
// refused as not strict: 0x00 written out, NONE, SINGLE, ANYONECANPAY.
func TestTaprootOnlyDefaultAndAllHashTypes(t *testing.T) {
	f := trNewFix(t, "hashtypes", 2, 3, nil, "hash types", 0)
	req := f.request(t)
	tx := f.toSign()
	for _, ht := range []txscript.SigHashType{txscript.SigHashNone, txscript.SigHashSingle,
		txscript.SigHashAll | txscript.SigHashAnyOneCanPay, txscript.SigHashNone | txscript.SigHashAnyOneCanPay,
		txscript.SigHashSingle | txscript.SigHashAnyOneCanPay} {
		sig := f.sigOver(t, tx, ht, 0)[0]
		if len(sig) != 65 || sig[64] != byte(ht) {
			t.Fatalf("fixture: %x", sig)
		}
		// The engine accepts a spend carrying it (with another signature).
		other := f.sigs(t, 1)
		spend := f.spend(f.toSign(), map[int][]byte{0: sig, 1: other[1]})
		if err := trEngine(t, spend, f.commit.pkScript); err != nil {
			t.Fatalf("fixture: the engine refuses hash type %#x: %v", byte(ht), err)
		}
		_, err := req.CheckPartialSignature(f.keys[0], sig)
		bbWant(t, fmt.Sprintf("B-17 hash type %#x", byte(ht)), err, multisig.ErrSignatureNotStrict)
		_, err = multisig.VerifyFull(f.commit.address, f.msg, bbEncode(t, spend), bbMain)
		bbWant(t, fmt.Sprintf("B-24 slot with hash type %#x", byte(ht)), err, multisig.ErrSignatureNotStrict)
	}
	// 0x00 written out as a 65th byte: refused by the engine too.
	d := trDigest(t, tx, f.commit.pkScript, f.leaf, txscript.SigHashDefault)
	sig := append(trSign(t, f.privs[0], d, 0), 0x00)
	_, err := req.CheckPartialSignature(f.keys[0], sig)
	bbWant(t, "B-17 explicit 0x00", err, multisig.ErrSignatureNotStrict)
}

// ---------------------------------------------------------------- B-18, B-19

// B-18: s >= n is refused as not strict before any verification: btcec's
// ParseSignature would reduce it mod n and report a mere invalid signature.
// B-19: r >= p likewise.
func TestTaprootSignatureScalarRanges(t *testing.T) {
	f := trNewFix(t, "ranges", 2, 3, nil, "ranges", 0)
	req := f.request(t)
	good := f.sigs(t, 0)[0]
	n := btcec.S256().N
	maxU := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	withS := func(s *big.Int) []byte { return trCat(good[:32], trBig32(s)) }
	withR := func(r *big.Int) []byte { return trCat(trBig32(r), good[32:64]) }
	cases := []struct {
		name string
		sig  []byte
	}{
		{"B-18 s = n+1", withS(new(big.Int).Add(n, big.NewInt(1)))},
		{"B-18 s = n", withS(n)},
		{"B-18 s = n + s (reduces to the valid s)", nil},
		{"B-18 s = 2^256-1", withS(maxU)},
		{"B-19 r = p", withR(trFieldP)},
		{"B-19 r = p+1", withR(new(big.Int).Add(trFieldP, big.NewInt(1)))},
		{"B-19 r = 2^256-1", withR(maxU)},
	}
	sPlusN := new(big.Int).Add(new(big.Int).SetBytes(good[32:64]), n)
	if sPlusN.BitLen() <= 256 {
		cases[2].sig = withS(sPlusN)
	}
	for _, c := range cases {
		if c.sig == nil {
			continue // s + n does not fit in 32 bytes for this signature
		}
		for _, form := range []struct {
			name string
			sig  []byte
		}{{"64 bytes", c.sig}, {"65 bytes", append(append([]byte(nil), c.sig...), 0x01)}} {
			_, err := req.CheckPartialSignature(f.keys[0], form.sig)
			bbWant(t, c.name+" "+form.name, err, multisig.ErrSignatureNotStrict)
			if bbErrIs(err, multisig.ErrSignatureInvalid) {
				t.Errorf("%s %s: reported as ErrSignatureInvalid; the format check must come first", c.name, form.name)
			}
		}
		// In a full signature: the slot is refused as not strict.
		spend := f.spend(f.toSign(), map[int][]byte{0: c.sig, 1: f.sigs(t, 1)[1]})
		_, err := multisig.VerifyFull(f.commit.address, f.msg, bbEncode(t, spend), bbMain)
		bbWant(t, c.name+" in a full signature", err, multisig.ErrSignatureNotStrict)
	}
	// The boundary values just below are well-formed: refused only as
	// invalid (they are not signatures over this digest).
	for name, sig := range map[string][]byte{"s = n-1": withS(new(big.Int).Sub(n, big.NewInt(1))), "r = p-1": withR(new(big.Int).Sub(trFieldP, big.NewInt(1)))} {
		_, err := req.CheckPartialSignature(f.keys[0], sig)
		bbWant(t, "in range "+name, err, multisig.ErrSignatureInvalid)
	}
}

// B-18: the signature check on stored signatures (AssembleAnyCombination)
// applies the same range rule: s >= n is dropped, never assembled.
func TestTaprootStoredSignatureRanges(t *testing.T) {
	f := trNewFix(t, "stored", 2, 3, nil, "stored", 0)
	req := f.request(t)
	sigs := f.sigs(t, 0, 1, 2)
	bad := trCat(sigs[1][:32], trBig32(new(big.Int).Add(btcec.S256().N, big.NewInt(1))))
	res, err := req.AssembleAnyCombination(map[int][]byte{0: sigs[0], 1: bad, 2: sigs[2]})
	if err != nil {
		t.Fatalf("AssembleAnyCombination: %v", err)
	}
	if len(res.Dropped) != 1 || res.Dropped[0] != 1 || fmt.Sprint(res.KeyIndices) != "[0 2]" {
		t.Errorf("dropped %v, used %v; want s >= n dropped and keys 0 and 2 used", res.Dropped, res.KeyIndices)
	}
}

// ---------------------------------------------------------------- B-20

// B-20: 65-byte signatures verify against the SIGHASH_ALL digest only; the
// same 64 bytes without the 0x01, or a 64-byte signature with 0x01 added,
// are wrong_message.
func TestTaprootSighashAllIsItsOwnDigest(t *testing.T) {
	g := trLoadGolden(t)
	for i := range g.Requests {
		r := &g.Requests[i]
		req := trGoldenRequest(t, r)
		for j, s := range r.PartialSigsAll {
			sig := bbHex(t, s.SignatureHex)
			pub := bbHex(t, s.PubKey)
			if len(sig) != 65 || sig[64] != 0x01 {
				t.Fatalf("%s: golden partial_sigs_all %d is %d bytes", r.ID, j, len(sig))
			}
			if idx, err := req.CheckPartialSignature(pub, sig); err != nil || idx != s.KeyIndex {
				t.Errorf("B-20 %s key %d: 65-byte signature: %d, %v", r.ID, s.KeyIndex, idx, err)
			}
			_, err := req.CheckPartialSignature(pub, sig[:64])
			bbWant(t, fmt.Sprintf("B-20 %s key %d: the 65-byte signature without 0x01", r.ID, s.KeyIndex), err, multisig.ErrSignatureInvalid)
			def := bbHex(t, r.PartialSigsDefault[j].SignatureHex)
			_, err = req.CheckPartialSignature(pub, append(append([]byte(nil), def...), 0x01))
			bbWant(t, fmt.Sprintf("B-20 %s key %d: a 64-byte signature with 0x01 added", r.ID, s.KeyIndex), err, multisig.ErrSignatureInvalid)
		}
	}
}

// B-15/B-17: a request answers only for its own plaintext, version, address
// and leaf: a signature for any of them changed is wrong_message.
func TestTaprootSignatureBindsEverything(t *testing.T) {
	f := trNewFix(t, "binds", 2, 3, nil, "the plaintext", 0)
	req := f.request(t)
	sign := func(g *trFix, tx *wire.MsgTx) []byte {
		return trSign(t, g.privs[0], trDigest(t, tx, g.commit.pkScript, g.leaf, txscript.SigHashDefault), 0)
	}
	if _, err := req.CheckPartialSignature(f.keys[0], sign(f, f.toSign())); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	other := trNewFix(t, "binds", 2, 3, nil, "another plaintext", 0)
	v2 := trNewFix(t, "binds", 2, 3, nil, "the plaintext", 2)
	otherIK := trNewFix(t, "binds", 2, 3, trXOnlyOf(t, trNeuter(t, trAccount(t, 1))), "the plaintext", 0)
	for name, sig := range map[string][]byte{
		"another plaintext":              sign(other, other.toSign()),
		"to_sign version 2":              sign(v2, v2.toSign()),
		"another internal key (address)": sign(otherIK, otherIK.toSign()),
	} {
		_, err := req.CheckPartialSignature(f.keys[0], sig)
		bbWant(t, "B-17 "+name, err, multisig.ErrSignatureInvalid)
	}
	// Signed for another leaf (2-of-3 of the same keys written as 3-of-3):
	// the leaf hash is in the digest.
	leaf3 := trLeaf(3, f.keys)
	d := trDigest(t, f.toSign(), f.commit.pkScript, leaf3, txscript.SigHashDefault)
	_, err := req.CheckPartialSignature(f.keys[0], trSign(t, f.privs[0], d, 0))
	bbWant(t, "B-17 another leaf in the digest", err, multisig.ErrSignatureInvalid)
}
