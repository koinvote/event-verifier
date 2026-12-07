package check_test

import (
	"fmt"
	"strings"
	"testing"

	"koinvote/check"
)

// Spec §7 B-13: the "ful" prefix alone decides the path (§3.2).
func TestCheckSignatureRoutesOnFulPrefix(t *testing.T) {
	g := loadGolden(t)
	qr := loadQRWallets(t)
	ms := g.request(t, "r-wsh-v0-single")
	ss := qrByID(t, qr, "krux-84-0-0")

	for _, sig := range []string{ms.Full, "ful", "fulAAAA", "ful" + strings.Repeat("x", 50)} {
		got := check.CheckSignature(ms.Address, ms.Plaintext, sig)
		if !got.Multisig || got.Format != "BIP-322 full" {
			t.Errorf("%.20q: Multisig = %v, Format = %q, want true and \"BIP-322 full\"", sig, got.Multisig, got.Format)
		}
		got = check.CheckSignature(ss.Address, ss.Message, sig)
		if !got.Multisig || got.Format != "BIP-322 full" {
			t.Errorf("%.20q on a P2WPKH address: Multisig = %v, Format = %q, want true and \"BIP-322 full\"", sig, got.Multisig, got.Format)
		}
	}
	for _, sig := range []string{ss.Signature, "Ful" + ms.Full[3:], "FUL" + ms.Full[3:], "smp" + ms.Full[3:], "AAAA", "x"} {
		if got := check.CheckSignature(ms.Address, ms.Plaintext, sig); got.Multisig {
			t.Errorf("%.20q: Multisig = true, want false (only the exact prefix \"ful\" routes to multisig)", sig)
		}
	}
}

// Spec §7 B-14: single-signature results equal the vendored verifier's,
// classified by §3.4, for the 12 wallet signatures and the official simple
// vectors: as signed, with one character of the plaintext changed, and
// against another sample's address.
func TestCheckSignatureSingleDifferential(t *testing.T) {
	type sample struct{ name, address, message, sig string }
	var samples []sample
	for _, s := range loadQRWallets(t) {
		samples = append(samples, sample{s.ID, s.Address, s.Message, s.Signature})
	}
	for _, v := range []bipVector{basicSimple(t, "p2wpkh", "Hello World"), basicSimple(t, "p2tr", "No prefix fallback")} {
		// SPEC-AMBIGUITY: §7 B-14 says the official basic P2WPKH and P2TR
		// simple vectors with the message "Hello World". The basic file's
		// only P2TR simple vector signs "No prefix fallback"; it is used
		// with its own message. The vectors carry the BIP-322 "smp" prefix,
		// which a Koinvote single signature does not have (§3.2), so it is
		// removed.
		for i, s := range v.Signatures {
			samples = append(samples, sample{fmt.Sprintf("basic %s %q #%d", v.Type, v.Message, i), v.Address, v.Message, strings.TrimPrefix(s, "smp")})
		}
	}
	if len(samples) < 12+3 {
		t.Fatalf("%d samples, want at least 12 wallet signatures and 3 official simple signatures", len(samples))
	}

	for i, s := range samples {
		got := assertSameAsSingleOracle(t, s.name+" as signed", s.address, s.message, s.sig)
		if got.Class != check.ClassOK || got.Err != nil {
			t.Errorf("%s as signed: Class %d, Err %v; want ClassOK and no error", s.name, got.Class, got.Err)
		}

		changed := []rune(s.message)
		if len(changed) == 0 {
			t.Fatalf("%s: empty message", s.name)
		}
		last := len(changed) - 1
		if changed[last] == 'x' {
			changed[last] = 'y'
		} else {
			changed[last] = 'x'
		}
		got = assertSameAsSingleOracle(t, s.name+" with one character of the plaintext changed", s.address, string(changed), s.sig)
		if got.Class == check.ClassOK {
			t.Errorf("%s: a changed plaintext verified", s.name)
		}

		other := samples[(i+1)%len(samples)].address
		if other == s.address {
			other = samples[(i+2)%len(samples)].address
		}
		got = assertSameAsSingleOracle(t, s.name+" against another address", other, s.message, s.sig)
		if got.Class == check.ClassOK {
			t.Errorf("%s: verified against another address", s.name)
		}
	}
}

// Spec §7 B-15, §3.4: the {FORMAT} shown for a valid single signature.
func TestCheckSignatureSingleFormat(t *testing.T) {
	qr := loadQRWallets(t)
	cases := []struct {
		name, address, message, sig, want string
	}{}
	for _, id := range []string{"krux-44-0-0", "coldcard-44-0-0", "krux-49-0-0", "krux-84-0-0", "krux-86-0-0", "coldcard-86-0-0-as-bc1p"} {
		s := qrByID(t, qr, id)
		cases = append(cases, struct{ name, address, message, sig, want string }{id, s.Address, s.Message, s.Signature, "BIP-137"})
	}
	for _, v := range []bipVector{basicSimple(t, "p2wpkh", "Hello World"), basicSimple(t, "p2tr", "No prefix fallback")} {
		for i, s := range v.Signatures {
			cases = append(cases, struct{ name, address, message, sig, want string }{
				fmt.Sprintf("basic %s #%d", v.Type, i), v.Address, v.Message, strings.TrimPrefix(s, "smp"), "BIP-322",
			})
		}
	}
	for _, c := range cases {
		got := check.CheckSignature(c.address, c.message, c.sig)
		if got.Class != check.ClassOK {
			t.Errorf("%s: Class %d (%v), want ClassOK", c.name, got.Class, got.Err)
			continue
		}
		if got.Format != c.want {
			t.Errorf("%s: Format %q, want %q", c.name, got.Format, c.want)
		}
	}
}

// Spec §7 B-16, §3.2 step 2: a signature without "ful" longer than 1,024
// characters is refused without calling the single-signature verifier;
// 1,024 is still verified. Characters are runes, not bytes.
func TestCheckSignatureSingleLengthLimit(t *testing.T) {
	s := qrByID(t, loadQRWallets(t), "krux-84-0-0")

	for _, long := range []string{strings.Repeat("A", 1025), strings.Repeat("é", 1025), strings.Repeat("A", 4096)} {
		// The proof that nothing was called: the vendored verifier gives this
		// string an error of its own, which would show up as Class and Err.
		if class, err := singleOracle(s.Address, s.Message, long); class == check.ClassSingleTooLong || err == nil {
			t.Fatalf("test string no longer produces an error of its own (class %d, err %v)", class, err)
		}
		got := check.CheckSignature(s.Address, s.Message, long)
		if got.Class != check.ClassSingleTooLong {
			t.Errorf("%d runes: Class %d, want ClassSingleTooLong", len([]rune(long)), got.Class)
		}
		if got.Err != nil {
			t.Errorf("%d runes: Err %q; S-SS-LONG calls nothing and has no detail", len([]rune(long)), got.Err)
		}
		if got.Multisig {
			t.Errorf("%d runes: Multisig = true", len([]rune(long)))
		}
	}

	// 1,024 characters (and 1,024 two-byte runes, 2,048 bytes) still reach
	// the verifier.
	for _, edge := range []string{strings.Repeat("A", 1024), strings.Repeat("é", 1024)} {
		got := assertSameAsSingleOracle(t, fmt.Sprintf("%d runes, %d bytes", len([]rune(edge)), len(edge)), s.Address, s.Message, edge)
		if got.Class == check.ClassSingleTooLong {
			t.Errorf("%d runes: refused as too long, the limit is more than 1,024", len([]rune(edge)))
		}
	}
}

// Spec §7 B-17: "smp" + an official simple signature goes to the single
// path and gets whatever the vendored verifier says (today: invalid).
func TestCheckSignatureSmpPrefixGoesToSinglePath(t *testing.T) {
	v := basicSimple(t, "p2wpkh", "Hello World")
	for i, sig := range v.Signatures {
		if !strings.HasPrefix(sig, "smp") {
			t.Fatalf("official vector %d has no smp prefix", i)
		}
		got := assertSameAsSingleOracle(t, fmt.Sprintf("smp vector #%d", i), v.Address, v.Message, sig)
		t.Logf("smp vector #%d: class %d (%v)", i, got.Class, got.Err)
	}
}

// Spec §7 B-18: every golden multisig request verifies with its wallet's M
// and N, and M valid signatures.
func TestCheckSignatureGoldenMultisig(t *testing.T) {
	g := loadGolden(t)
	for _, r := range g.Requests {
		w := g.wallet(t, r.Wallet)
		got := check.CheckSignature(r.Address, r.Plaintext, r.Full)
		if got.Class != check.ClassOK || got.Err != nil {
			t.Errorf("%s: Class %d, Err %v; want ClassOK", r.ID, got.Class, got.Err)
		}
		if !got.Multisig || got.Format != "BIP-322 full" {
			t.Errorf("%s: Multisig %v, Format %q", r.ID, got.Multisig, got.Format)
		}
		if got.M != w.Threshold || got.N != len(w.Keys) || got.ValidSigs != w.Threshold {
			t.Errorf("%s: M %d, N %d, ValidSigs %d; wallet %s is %d-of-%d", r.ID, got.M, got.N, got.ValidSigs, w.ID, w.Threshold, len(w.Keys))
		}
	}
}

// Spec §7 B-19: a golden full signature with the plaintext of another answer
// for the same address is "not made over this plaintext".
func TestCheckSignatureGoldenWithAnotherAnswer(t *testing.T) {
	g := loadGolden(t)
	for _, r := range g.Requests {
		var plaintexts []string
		// Other golden requests of the same address with another answer.
		for _, o := range g.Requests {
			if o.Address == r.Address && o.AnswerHash != r.AnswerHash {
				plaintexts = append(plaintexts, o.Plaintext)
			}
		}
		// And, for every request, its own plaintext naming another answer
		// (the requests whose address appears only once have no partner).
		otherHash := "1ea442a134b2a184bd5d40104401f2a37fbc09ccf3f4bc9da161c6099be3691d" // SHA-256("No")
		if r.AnswerHash == otherHash {
			t.Fatalf("%s already names No", r.ID)
		}
		swapped := strings.Replace(r.Plaintext, "SHA256("+r.AnswerHash+")", "SHA256("+otherHash+")", 1)
		if swapped == r.Plaintext {
			t.Fatalf("%s: plaintext does not contain its answer hash", r.ID)
		}
		plaintexts = append(plaintexts, swapped)

		for _, p := range plaintexts {
			got := check.CheckSignature(r.Address, p, r.Full)
			if got.Class != check.ClassMultisigInvalid {
				t.Errorf("%s with %q: Class %d (%v), want ClassMultisigInvalid", r.ID, p, got.Class, got.Err)
			}
			if got.Err == nil {
				t.Errorf("%s with %q: no Err for the Detail line", r.ID, p)
			}
		}
	}
}

// Spec §7 B-20: one base64 character of each golden full changed at a fixed
// place: same class as the vendored VerifyFull classified by §3.5.
func TestCheckSignatureGoldenOneCharacterChanged(t *testing.T) {
	g := loadGolden(t)
	for i, r := range g.Requests {
		body := r.Full[3:]
		// A fixed position per request, away from the padding at the end.
		pos := 3 + (len(body)/7*(i%5+1))%(len(body)-4)
		b := []byte(r.Full)
		if b[pos] == 'A' {
			b[pos] = 'B'
		} else {
			b[pos] = 'A'
		}
		got := assertSameAsMultisigOracle(t, fmt.Sprintf("%s, character %d changed", r.ID, pos), r.Address, r.Plaintext, string(b))
		if got.Class == check.ClassOK {
			t.Errorf("%s: still verifies with character %d changed", r.ID, pos)
		}
	}
}

// Spec §7 B-21: the published multisig full vectors set nLockTime and
// nSequence; they are refused as time locks with their M and N.
func TestCheckSignatureOfficialMultisigTimeLock(t *testing.T) {
	shapes := map[string][2]int{
		"p2wsh-multisig-2of2":      {2, 2},
		"p2wsh-multisig-3of3":      {3, 3},
		"p2sh-p2wsh-multisig-2of2": {2, 2},
		"p2sh-multisig-2of2":       {2, 2},
	}
	n := 0
	for _, v := range loadBIP(t, generatedPath).Full {
		shape, ok := shapes[v.Type]
		if !ok {
			continue
		}
		for _, sig := range v.Signatures {
			n++
			got := check.CheckSignature(v.Address, v.Message, sig)
			if got.Class != check.ClassMultisigTimeLock {
				t.Errorf("%s: Class %d (%v), want ClassMultisigTimeLock", v.Type, got.Class, got.Err)
			}
			if got.M != shape[0] || got.N != shape[1] || got.ValidSigs != shape[0] {
				t.Errorf("%s: M %d, N %d, ValidSigs %d; want %d-of-%d with %d valid", v.Type, got.M, got.N, got.ValidSigs, shape[0], shape[1], shape[0])
			}
			if got.Err == nil {
				t.Errorf("%s: no Err", v.Type)
			}
		}
	}
	if n != 4 {
		t.Fatalf("%d multisig full vectors, want 4", n)
	}
}

// Spec §7 B-22: the eight published multisig full error vectors (wrong
// message, wrong signer) are "not made over this plaintext for this address".
func TestCheckSignatureOfficialMultisigErrors(t *testing.T) {
	n := 0
	for _, e := range loadBIP(t, generatedPath).Error {
		if !strings.Contains(e.Description, "multisig") || !strings.HasSuffix(e.Description, "full signature") {
			continue
		}
		n++
		got := check.CheckSignature(e.Address, e.Message, e.Signature)
		if got.Class != check.ClassMultisigInvalid {
			t.Errorf("%s: Class %d (%v), want ClassMultisigInvalid", e.Description, got.Class, got.Err)
		}
		_, _, wantErr := multisigOracle(e.Address, e.Message, e.Signature)
		if errText(got.Err) != errText(wantErr) {
			t.Errorf("%s: Err %q, VerifyFull returned %q", e.Description, errText(got.Err), errText(wantErr))
		}
	}
	if n != 8 {
		t.Fatalf("%d multisig full error vectors, want 8", n)
	}
}

// Spec §7 B-23: the published full vectors that are not multisig get the
// vendored VerifyFull's classification.
func TestCheckSignatureOfficialNonMultisigFull(t *testing.T) {
	multisigTypes := map[string]bool{
		"p2wsh-multisig-2of2": true, "p2wsh-multisig-3of3": true,
		"p2sh-p2wsh-multisig-2of2": true, "p2sh-multisig-2of2": true,
	}
	n := 0
	for _, v := range loadBIP(t, generatedPath).Full {
		if multisigTypes[v.Type] {
			continue
		}
		for _, sig := range v.Signatures {
			n++
			got := assertSameAsMultisigOracle(t, v.Type, v.Address, v.Message, sig)
			if got.Class == check.ClassOK {
				t.Errorf("%s: a non-multisig full signature verified", v.Type)
			}
		}
	}
	if n != 6 {
		t.Fatalf("%d non-multisig full vectors, want 6 (p2pkh, p2wpkh, p2tr, p2tr-time-lock, p2sh-p2wpkh, p2wsh-time-lock)", n)
	}
}

// Spec §7 B-24: the Trezor emulator's 6a00 full signature.
func TestCheckSignatureTrezorVariant(t *testing.T) {
	for _, c := range loadTrezorFulls(t) {
		got := check.CheckSignature(c.Address, c.Message, c.FullTrezor)
		if got.Class != check.ClassMultisigTrezor {
			t.Errorf("%s: Class %d (%v), want ClassMultisigTrezor", c.Source, got.Class, got.Err)
		}
		if got.M != 2 || got.N != 3 || got.ValidSigs != 2 {
			t.Errorf("%s: M %d, N %d, ValidSigs %d; want 2, 3, 2", c.Source, got.M, got.N, got.ValidSigs)
		}
		if got.Err == nil {
			t.Errorf("%s: no Err", c.Source)
		}
	}
}

// Every multisig class the CLI prints a line for (spec §2.8.3), reached
// through CheckSignature with a full signature derived from the golden file,
// and equal to the vendored VerifyFull's classification.
func TestCheckSignatureCraftedMultisigClasses(t *testing.T) {
	for _, c := range craftedMultisigCases(t) {
		got := assertSameAsMultisigOracle(t, c.name, c.address, c.plaintext, c.full)
		if got.Class != c.want {
			t.Errorf("%s: Class %d, want %d", c.name, got.Class, c.want)
		}
		if got.Err == nil {
			t.Errorf("%s: no Err for the Detail line", c.name)
		}
	}
}

// Spec §3.4, last row: a single signature (no "ful") never verifies for a
// multisig address; the vendored verifier says why.
func TestCheckSignatureSingleSignatureOnMultisigAddress(t *testing.T) {
	g := loadGolden(t)
	qr := loadQRWallets(t)
	s := qrByID(t, qr, "krux-84-0-0")
	for _, id := range []string{"r-wsh-v0-single", "r-sh-v0-single", "r-shwsh-v0-single"} {
		r := g.request(t, id)
		got := assertSameAsSingleOracle(t, id, r.Address, s.Message, s.Signature)
		if got.Class == check.ClassOK {
			t.Errorf("%s: a single signature verified for a multisig address", id)
		}
	}
}

// CheckSignature must not panic (spec §5.2), whatever it is given.
func TestCheckSignatureDoesNotPanic(t *testing.T) {
	g := loadGolden(t)
	qr := loadQRWallets(t)
	r := g.request(t, "r-wsh-v0-single")
	addrs := []string{r.Address, qrByID(t, qr, "krux-44-0-0").Address, qrByID(t, qr, "krux-86-0-0").Address}
	inputs := []string{"", "ful", "fulA", "ful====", "ful" + strings.Repeat("/", 4093), "\x00", "smp", "pof", strings.Repeat("A", 1024) + "=", "\xff\xfe"}
	for _, sig := range inputs {
		for _, addr := range addrs {
			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Errorf("CheckSignature(%q, ..., %.20q) panicked: %v", addr, sig, p)
					}
				}()
				_ = check.CheckSignature(addr, r.Plaintext, sig)
			}()
		}
	}
}
