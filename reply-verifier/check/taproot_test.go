package check_test

// bc1p (P2TR) multisig: a single-leaf taproot script path whose leaf is a
// multi_a template, accepted by the backend's VerifyFull from backend commit
// d9b0271 on (taproot multisig spec §3.11 and §5.3, V-2 and V-3).
//
// The test data is the backend's frontend_golden_taproot_v1.json, which the
// sync copies with the rest of internal/pkg/multisig/testdata.

import (
	"fmt"
	"strings"
	"testing"

	"koinvote/check"
)

const goldenTaprootPath = "../internal/pkg/multisig/testdata/frontend_golden_taproot_v1.json"

type goldenTaprootRequest struct {
	ID         string `json:"id"`
	Wallet     string `json:"wallet"`
	Address    string `json:"address"`
	ScriptType string `json:"script_type"`
	Kind       string `json:"kind"`
	Answer     string `json:"answer"`
	AnswerHash string `json:"answer_hash"`
	Plaintext  string `json:"plaintext"`
	Full       string `json:"full"`     // m 64-byte signatures (SIGHASH_DEFAULT)
	FullAll    string `json:"full_all"` // m 65-byte signatures (SIGHASH_ALL)
	TxVersion  int    `json:"tx_version"`
}

type goldenTaprootFile struct {
	Network  string                 `json:"network"`
	Wallets  []goldenWallet         `json:"wallets"`
	Requests []goldenTaprootRequest `json:"requests"`
}

func loadGoldenTaproot(t *testing.T) goldenTaprootFile {
	t.Helper()
	var g goldenTaprootFile
	readJSON(t, goldenTaprootPath, &g)
	if g.Network != "mainnet" {
		t.Fatalf("taproot golden network %q, want mainnet", g.Network)
	}
	// Taproot multisig spec §3.10.4 counts 17; more may come with a sync.
	if len(g.Requests) < 17 {
		t.Fatalf("taproot golden has %d requests; the taproot multisig spec §3.10.4 counts 17", len(g.Requests))
	}
	return g
}

func (g goldenTaprootFile) wallet(t *testing.T, id string) goldenWallet {
	t.Helper()
	for _, w := range g.Wallets {
		if w.ID == id {
			return w
		}
	}
	t.Fatalf("taproot golden has no wallet %q", id)
	return goldenWallet{}
}

// taprootFulls returns both full signatures of a request, named.
func taprootFulls(r goldenTaprootRequest) []struct{ name, full string } {
	return []struct{ name, full string }{
		{r.ID + " full (64-byte signatures)", r.Full},
		{r.ID + " full_all (65-byte signatures)", r.FullAll},
	}
}

// V-2: every golden bc1p full signature, 64-byte and 65-byte, verifies with
// its wallet's M and N and M valid signatures, as the vendored VerifyFull
// says.
func TestCheckSignatureGoldenTaproot(t *testing.T) {
	g := loadGoldenTaproot(t)
	shapes := map[string]bool{}
	for _, r := range g.Requests {
		if r.ScriptType != "p2tr" || !strings.HasPrefix(r.Address, "bc1p") {
			t.Fatalf("%s: script type %q, address %.8s...; want p2tr and bc1p", r.ID, r.ScriptType, r.Address)
		}
		w := g.wallet(t, r.Wallet)
		shapes[fmt.Sprintf("%d-of-%d", w.Threshold, len(w.Keys))] = true
		for _, f := range taprootFulls(r) {
			if !strings.HasPrefix(f.full, "ful") {
				t.Fatalf("%s: does not start with ful", f.name)
			}
			got := assertSameAsMultisigOracle(t, f.name, r.Address, r.Plaintext, f.full)
			if got.Class != check.ClassOK || got.Err != nil {
				t.Errorf("%s: Class %d, Err %v; want ClassOK", f.name, got.Class, got.Err)
			}
			if got.M != w.Threshold || got.N != len(w.Keys) || got.ValidSigs != w.Threshold {
				t.Errorf("%s: M %d, N %d, ValidSigs %d; wallet %s is %d-of-%d", f.name, got.M, got.N, got.ValidSigs, w.ID, w.Threshold, len(w.Keys))
			}
		}
	}
	for _, want := range []string{"1-of-1", "2-of-2", "2-of-3", "3-of-5", "15-of-15"} {
		if !shapes[want] {
			t.Errorf("taproot golden has no %s wallet", want)
		}
	}
}

// A golden bc1p full signature over the plaintext of another answer is "not
// made over this plaintext" (the bc1p counterpart of spec §7 B-19).
func TestCheckSignatureGoldenTaprootWithAnotherAnswer(t *testing.T) {
	g := loadGoldenTaproot(t)
	otherHash := "1ea442a134b2a184bd5d40104401f2a37fbc09ccf3f4bc9da161c6099be3691d" // SHA-256("No")
	for _, r := range g.Requests {
		if r.AnswerHash == otherHash {
			t.Fatalf("%s already names No", r.ID)
		}
		swapped := strings.Replace(r.Plaintext, "SHA256("+r.AnswerHash+")", "SHA256("+otherHash+")", 1)
		if swapped == r.Plaintext {
			t.Fatalf("%s: plaintext does not contain its answer hash", r.ID)
		}
		for _, f := range taprootFulls(r) {
			got := assertSameAsMultisigOracle(t, f.name+" with another answer", r.Address, swapped, f.full)
			if got.Class != check.ClassMultisigInvalid {
				t.Errorf("%s with another answer: Class %d (%v), want ClassMultisigInvalid", f.name, got.Class, got.Err)
			}
		}
	}
}

// One base64 character of each golden bc1p full signature changed at a fixed
// place: the class is the vendored VerifyFull's (the bc1p counterpart of spec
// §7 B-20).
func TestCheckSignatureGoldenTaprootOneCharacterChanged(t *testing.T) {
	g := loadGoldenTaproot(t)
	for i, r := range g.Requests {
		for j, f := range taprootFulls(r) {
			body := f.full[3:]
			pos := 3 + (len(body)/7*((i+j)%5+1))%(len(body)-4)
			b := []byte(f.full)
			if b[pos] == 'A' {
				b[pos] = 'B'
			} else {
				b[pos] = 'A'
			}
			got := assertSameAsMultisigOracle(t, fmt.Sprintf("%s, character %d changed", f.name, pos), r.Address, r.Plaintext, string(b))
			if got.Class == check.ClassOK {
				t.Errorf("%s: still verifies with character %d changed", f.name, pos)
			}
		}
	}
}

// V-3: the published full vectors for P2TR addresses are no longer refused
// for the address type. "p2tr" is a key-path spend (one witness item, not a
// script path): S-MS-MALFORMED. "p2tr-time-lock" is a script path whose leaf
// is not multi_a: S-MS-TEMPLATE. Spec §7 B-23 (a differential test) covers
// both as well; this states the classes the taproot multisig spec §5.3 V-3
// names.
func TestCheckSignatureOfficialTaprootFull(t *testing.T) {
	want := map[string]check.Class{
		"p2tr":           check.ClassMultisigMalformed,
		"p2tr-time-lock": check.ClassMultisigTemplate,
	}
	seen := map[string]int{}
	for _, v := range loadBIP(t, generatedPath).Full {
		class, ok := want[v.Type]
		if !ok {
			continue
		}
		for _, sig := range v.Signatures {
			seen[v.Type]++
			got := assertSameAsMultisigOracle(t, v.Type, v.Address, v.Message, sig)
			if got.Class != class {
				t.Errorf("%s: Class %d (%v), want %d", v.Type, got.Class, got.Err, class)
			}
			if got.Err == nil {
				t.Errorf("%s: no Err for the Detail line", v.Type)
			}
		}
	}
	for typ := range want {
		if seen[typ] != 1 {
			t.Errorf("%d published full vectors of type %s, want 1", seen[typ], typ)
		}
	}
}

// A P2TR address is a multisig address now: a valid P2WSH full signature
// given for a bc1p address is no longer refused for the address type, but
// read against that address (its to_spend differs, so it is not made for
// this address). The full signature of a bc1p reply given for a P2WPKH or
// P2PKH address is still refused for the type (V-6).
func TestCheckSignatureTaprootAddressType(t *testing.T) {
	g := loadGolden(t)
	tr := loadGoldenTaproot(t)
	qr := loadQRWallets(t)
	wsh := g.request(t, "r-wsh-v0-single")
	trReq := tr.Requests[0]

	for _, id := range []string{"krux-86-0-0", "coldcard-86-0-0-as-bc1p"} {
		addr := qrByID(t, qr, id).Address
		got := assertSameAsMultisigOracle(t, "P2WSH full, address "+id, addr, wsh.Plaintext, wsh.Full)
		if got.Class == check.ClassMultisigUnsupported || got.Class == check.ClassOK {
			t.Errorf("P2WSH full for the bc1p address of %s: Class %d (%v); want neither S-MS-TYPE nor valid", id, got.Class, got.Err)
		}
	}
	// Another bc1p multisig address of the golden file.
	for _, r := range tr.Requests {
		if r.Address == trReq.Address {
			continue
		}
		got := assertSameAsMultisigOracle(t, trReq.ID+" for the address of "+r.ID, r.Address, trReq.Plaintext, trReq.Full)
		if got.Class == check.ClassMultisigUnsupported || got.Class == check.ClassOK {
			t.Errorf("%s for the address of %s: Class %d (%v); want neither S-MS-TYPE nor valid", trReq.ID, r.ID, got.Class, got.Err)
		}
		break
	}

	for _, id := range []string{"krux-84-0-0", "krux-44-0-0"} {
		addr := qrByID(t, qr, id).Address
		for _, f := range taprootFulls(trReq) {
			got := assertSameAsMultisigOracle(t, f.name+" for the address of "+id, addr, trReq.Plaintext, f.full)
			if got.Class != check.ClassMultisigUnsupported {
				t.Errorf("%s for the address of %s: Class %d (%v), want ClassMultisigUnsupported", f.name, id, got.Class, got.Err)
			}
		}
	}
}
