package multisig

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
)

// The whole flow for every script type, to_sign version, key order and size:
// each co-signer's signature passes the upload check, the server assembles
// the full signature, and VerifyFull (script engine included) accepts it.
func TestRequestAssembleVerify(t *testing.T) {
	shapes := []struct {
		m, n    int
		signers []int
	}{
		{2, 3, []int{0, 2}},
		{3, 5, []int{1, 3, 4}},
		{15, 15, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}},
	}
	for _, st := range allTypes {
		for _, version := range []int32{0, 2} {
			for _, sorted := range []bool{false, true} {
				for _, sh := range shapes {
					order := "multi"
					if sorted {
						order = "sortedmulti"
					}
					name := fmt.Sprintf("%s/v%d/%s/%d-of-%d", st, version, order, sh.m, sh.n)
					t.Run(name, func(t *testing.T) {
						f := newFixture(t, fmt.Sprintf("flow-%d", sh.n), sh.m, sh.n, st, sorted, mainnet)
						msg := plaintext("single", "Yes", "ev-flow", "1733450000", "nonce-"+name)
						r := f.request(t, msg, version)
						if r.M() != sh.m || r.N() != sh.n || r.TxVersion() != version {
							t.Fatalf("request is %d-of-%d v%d", r.M(), r.N(), r.TxVersion())
						}

						sigs := map[int][]byte{}
						for _, i := range sh.signers {
							sig := signDigest(f.privs[i], r.SigHash())
							idx, err := r.CheckPartialSignature(f.pub(i), sig)
							if err != nil || idx != i {
								t.Fatalf("key %d: index %d, %v", i, idx, err)
							}
							sigs[idx] = sig
						}

						full, err := r.Assemble(sigs)
						if err != nil {
							t.Fatalf("Assemble: %v", err)
						}
						if len(full) > MaxFullSignatureLength {
							t.Fatalf("full signature is %d characters", len(full))
						}
						res, err := VerifyFull(f.address, msg, full, mainnet)
						if err != nil {
							t.Fatalf("VerifyFull: %v", err)
						}
						want := FullResult{ScriptType: st, M: sh.m, N: sh.n, ValidSignatures: sh.m, KeyIndices: sh.signers, TxVersion: version}
						if !reflect.DeepEqual(res, want) {
							t.Fatalf("result %+v, want %+v", res, want)
						}

						// The same signatures through the submit-time path.
						a, err := r.AssembleAnyCombination(sigs)
						if err != nil || a.Full != full || !reflect.DeepEqual(a.KeyIndices, sh.signers) || a.Tries != 1 || a.Dropped != nil {
							t.Fatalf("AssembleAnyCombination: %v, %+v", err, a)
						}
					})
				}
			}
		}
	}
}

// Other networks go through the same code with their own parameters.
func TestRequestOnTestnetAndRegtest(t *testing.T) {
	for _, net := range []*chaincfg.Params{&chaincfg.TestNet3Params, &chaincfg.RegressionNetParams} {
		for _, st := range allTypes {
			f := newFixture(t, "nets", 2, 3, st, true, net)
			msg := plaintext("open", "hello", "ev-net", "1", "n")
			r := f.request(t, msg, 2)
			full, err := r.Assemble(f.signAll(r, 1, 2))
			if err != nil {
				t.Fatalf("%s %s: %v", net.Name, st, err)
			}
			if _, err := VerifyFull(f.address, msg, full, net); err != nil {
				t.Fatalf("%s %s: %v", net.Name, st, err)
			}
			if _, err := VerifyFull(f.address, msg, full, mainnet); !errors.Is(err, ErrAddressMismatch) {
				t.Fatalf("%s %s on mainnet: got %v", net.Name, st, err)
			}
		}
	}
}

func TestNewRequestRejects(t *testing.T) {
	f := newFixture(t, "newreq", 2, 3, P2WSH, false, mainnet)
	other := newFixture(t, "newreq-other", 2, 3, P2WSH, false, mainnet)
	base := RequestParams{Address: f.address, ScriptType: P2WSH, Script: f.script, Message: "m", TxVersion: 0, Net: mainnet}

	cases := []struct {
		name   string
		mutate func(p *RequestParams)
		want   error
	}{
		{"version 1", func(p *RequestParams) { p.TxVersion = 1 }, nil},
		{"version 3", func(p *RequestParams) { p.TxVersion = 3 }, nil},
		{"p2tr with a bc1q template", func(p *RequestParams) { p.ScriptType = "p2tr" }, ErrTemplateInvalid},
		{"script of another wallet", func(p *RequestParams) { p.Script = other.script }, ErrAddressMismatch},
		{"not a template", func(p *RequestParams) { p.Script = []byte{0x51} }, ErrTemplateInvalid},
		{"wrong script type", func(p *RequestParams) { p.ScriptType = P2SH }, ErrAddressMismatch},
		{"no network", func(p *RequestParams) { p.Net = nil }, nil},
	}
	for _, c := range cases {
		p := base
		c.mutate(&p)
		_, err := NewRequest(p)
		if err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

// A partial signature is only good for the request it was made for. Each case
// signs something else with a key that is in the script and presents it to
// the request of option A.
func TestPartialSignatureReplayRejected(t *testing.T) {
	for _, st := range allTypes {
		t.Run(string(st), func(t *testing.T) {
			f := newFixture(t, "replay", 2, 3, st, false, mainnet)
			msgA := plaintext("single", "Option A", "ev-replay", "1733450000", "nonce-1")
			r := f.request(t, msgA, 0)

			otherType := P2WSH
			if st == P2WSH {
				otherType = P2SH
			}
			sameKeysOtherType := newFixture(t, "replay", 2, 3, otherType, false, mainnet)
			sameKeysSorted := newFixture(t, "replay", 2, 3, st, true, mainnet)
			if bytes.Equal(sameKeysSorted.script, f.script) {
				t.Fatal("test keys happen to be sorted; pick another label")
			}

			cases := []struct {
				name string
				from *Request
			}{
				{"same answer, another request (other nonce)", f.request(t, plaintext("single", "Option A", "ev-replay", "1733450001", "nonce-2"), 0)},
				{"option B of the same event", f.request(t, plaintext("single", "Option B", "ev-replay", "1733450000", "nonce-1"), 0)},
				{"same answer in another event", f.request(t, plaintext("single", "Option A", "ev-other", "1733450000", "nonce-1"), 0)},
				{"same plaintext, to_sign version 2", f.request(t, msgA, 2)},
				{"same plaintext and keys, other script type", sameKeysOtherType.request(t, msgA, 0)},
				{"same plaintext and keys, other key order", sameKeysSorted.request(t, msgA, 0)},
			}
			key := f.privs[1]
			for _, c := range cases {
				sig := signDigest(key, c.from.SigHash())
				if _, err := r.CheckPartialSignature(f.pub(1), sig); !errors.Is(err, ErrSignatureInvalid) {
					t.Errorf("%s: got %v, want ErrSignatureInvalid", c.name, err)
				}
			}

			// The genuine signature passes, so the cases above fail for the
			// reason they test.
			if _, err := r.CheckPartialSignature(f.pub(1), signDigest(key, r.SigHash())); err != nil {
				t.Fatalf("genuine signature: %v", err)
			}
		})
	}
}

func TestPartialSignatureKeyChecks(t *testing.T) {
	f := newFixture(t, "keys", 2, 3, P2WSH, false, mainnet)
	r := f.request(t, "msg", 0)
	outsider := testKey("outsider", 0)

	if _, err := r.CheckPartialSignature(outsider.PubKey().SerializeCompressed(), signDigest(outsider, r.SigHash())); !errors.Is(err, ErrKeyNotInScript) {
		t.Errorf("outside key: got %v", err)
	}
	if _, err := r.CheckPartialSignature(f.privs[0].PubKey().SerializeUncompressed(), signDigest(f.privs[0], r.SigHash())); !errors.Is(err, ErrKeyNotInScript) {
		t.Errorf("script key written uncompressed: got %v", err)
	}
	if _, err := r.CheckPartialSignature(nil, signDigest(f.privs[0], r.SigHash())); !errors.Is(err, ErrKeyNotInScript) {
		t.Errorf("no key: got %v", err)
	}
	// Key 1's signature presented as key 0's.
	if _, err := r.CheckPartialSignature(f.pub(0), signDigest(f.privs[1], r.SigHash())); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("another key's signature: got %v", err)
	}
	// An outsider's signature presented as a script key's.
	if _, err := r.CheckPartialSignature(f.pub(2), signDigest(outsider, r.SigHash())); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("outsider's signature under a script key: got %v", err)
	}
}

func TestAssembleNeedsMSignatures(t *testing.T) {
	for _, st := range allTypes {
		f := newFixture(t, "fewer", 3, 5, st, false, mainnet)
		r := f.request(t, "msg", 0)
		sigs := f.signAll(r, 0, 4)
		if _, err := r.Assemble(sigs); !errors.Is(err, ErrNotEnoughSignatures) {
			t.Errorf("%s Assemble with 2 of 3: got %v", st, err)
		}
		if _, err := r.AssembleAnyCombination(sigs); !errors.Is(err, ErrNotEnoughSignatures) {
			t.Errorf("%s AssembleAnyCombination with 2 of 3: got %v", st, err)
		}
		bad := map[int][]byte{0: sigs[0], 4: sigs[4], 7: sigs[0]}
		if _, err := r.Assemble(bad); !errors.Is(err, ErrKeyNotInScript) {
			t.Errorf("%s index out of range: got %v", st, err)
		}
	}
}

// Given more than m signatures, Assemble uses the lowest key indices, in
// script order, whatever order they were uploaded in.
func TestAssembleUsesScriptOrder(t *testing.T) {
	f := newFixture(t, "order", 2, 3, P2SH, false, mainnet)
	r := f.request(t, "msg", 0)
	full, err := r.Assemble(f.signAll(r, 2, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyFull(f.address, "msg", full, mainnet)
	if err != nil || !reflect.DeepEqual(res.KeyIndices, []int{0, 1}) {
		t.Fatalf("%v, used %v", err, res.KeyIndices)
	}
}

// (*Request).VerifyFull checks the to_sign version as well as the address and
// message; the package-level VerifyFull accepts either version.
func TestRequestVerifyFullChecksVersion(t *testing.T) {
	for _, st := range allTypes {
		f := newFixture(t, "reqverify", 2, 3, st, false, mainnet)
		r0 := f.request(t, "msg", 0)
		r2 := f.request(t, "msg", 2)
		full2, err := r2.Assemble(f.signAll(r2, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		if res, err := VerifyFull(f.address, "msg", full2, mainnet); err != nil || res.TxVersion != 2 {
			t.Fatalf("%s package-level: %+v, %v", st, res, err)
		}
		if _, err := r2.VerifyFull(full2); err != nil {
			t.Fatalf("%s own request: %v", st, err)
		}
		if _, err := r0.VerifyFull(full2); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("%s version 2 signature on a version 0 request: got %v", st, err)
		}
		if _, err := f.request(t, "other", 2).VerifyFull(full2); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("%s other message: got %v", st, err)
		}
		// Version 2 partial signatures cannot be assembled for version 0.
		if _, err := r0.AssembleAnyCombination(f.signAll(r2, 0, 1)); !errors.Is(err, ErrNotEnoughSignatures) {
			t.Errorf("%s version 2 partial signatures in a version 0 request: got %v", st, err)
		}
	}
}

// Errors never echo a caller-supplied script type, which a service could pass
// through from a request body into its logs.
func TestErrorsDoNotEchoScriptType(t *testing.T) {
	f := newFixture(t, "echo", 2, 3, P2WSH, false, mainnet)
	junk := ScriptType(strings.Repeat("<script>", 1000))
	errs := map[string]error{}
	_, errs["NewRequest"] = NewRequest(RequestParams{Address: f.address, ScriptType: junk, Script: f.script, Message: "m", Net: mainnet})
	_, errs["AddressFromScript"] = AddressFromScript(junk, f.script, mainnet)
	_, errs["BindAddress"] = BindAddress(f.address, junk, f.script, mainnet)
	_, errs["sigHash"] = sigHash(junk, f.script, nil, buildToSign(chainhash.Hash{}, 0, outputStandard))
	errs["setSpend"] = setSpend(wire.NewTxIn(&wire.OutPoint{}, nil, nil), junk, f.script, nil)
	for name, err := range errs {
		if !errors.Is(err, ErrUnsupportedScriptType) || strings.Contains(err.Error(), "<script>") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
