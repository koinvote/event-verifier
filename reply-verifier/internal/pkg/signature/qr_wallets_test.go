package signature

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// qrWalletSignature is one entry of testdata/qr_wallets.json: a signature a
// camera wallet (simulator) produced for a Koinvote plaintext, read back from
// the wallet's QR exactly as the reply page will receive it.
type qrWalletSignature struct {
	ID        string `json:"id"`
	Wallet    string `json:"wallet"`
	Path      string `json:"path"`
	Type      string `json:"type"`
	Address   string `json:"address"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

func loadQRWalletSignatures(t *testing.T) []qrWalletSignature {
	t.Helper()
	raw, err := os.ReadFile("testdata/qr_wallets.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Signatures []qrWalletSignature `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Signatures) == 0 {
		t.Fatal("no fixtures")
	}
	return doc.Signatures
}

// Every signature a camera wallet produced verifies as-is. If one of these
// fails after a library upgrade, QR signing breaks for that wallet and
// address type.
func TestQRWalletSignaturesVerify(t *testing.T) {
	for _, s := range loadQRWalletSignatures(t) {
		t.Run(s.ID, func(t *testing.T) {
			ok, err := VerifyBitcoinSignature(mainnet, s.Address, s.Message, s.Signature)
			if err != nil || !ok {
				t.Fatalf("%s %s: ok=%v err=%v", s.Type, s.Address, ok, err)
			}
		})
	}
}

// The same signatures are refused for other text and for another address.
// The text is changed in the middle: the verifier trims surrounding
// whitespace on purpose, so a trailing change would prove nothing.
func TestQRWalletSignaturesRejectOtherTextAndAddress(t *testing.T) {
	sigs := loadQRWalletSignatures(t)
	for i, s := range sigs {
		t.Run(s.ID, func(t *testing.T) {
			mid := len(s.Message) / 2
			other := s.Message[:mid] + "X" + s.Message[mid+1:]
			if other == s.Message {
				other = s.Message[:mid] + "Y" + s.Message[mid+1:]
			}
			if ok, _ := VerifyBitcoinSignature(mainnet, s.Address, other, s.Signature); ok {
				t.Fatal("accepted for other text")
			}
			wrong := sigs[(i+1)%len(sigs)].Address
			ok, err := VerifyBitcoinSignature(mainnet, wrong, s.Message, s.Signature)
			if ok {
				t.Fatal("accepted for another address")
			}
			if !errors.Is(err, ErrAddressMismatch) && !strings.Contains(err.Error(), "cannot use") {
				t.Fatalf("unexpected error for another address: %v", err)
			}
		})
	}
}

// withHeader re-encodes a signature with the header family that starts at
// base (27 uncompressed, 31 compressed, 35 BIP-137 P2SH-P2WPKH, 39 BIP-137
// P2WPKH), keeping its recovery id. Camera wallets differ here: Krux and
// SeedSigner always write 31-34, Coldcard writes 31/35/39 by address type.
func withHeader(t *testing.T, sig string, base byte) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != 65 {
		t.Fatalf("bad fixture signature %q", sig)
	}
	recid := (raw[0] - 27) & 3
	raw[0] = base + recid
	return base64.StdEncoding.EncodeToString(raw)
}

// Which header families the backend accepts for which address type. The
// reply page checks a scanned signature locally before letting the user
// submit, and that check must agree with this table exactly; otherwise the
// page calls a signature valid that Submit then rejects (or the reverse).
func TestQRWalletHeaderFamiliesPerAddressType(t *testing.T) {
	byType := map[string]qrWalletSignature{}
	for _, s := range loadQRWalletSignatures(t) {
		if _, seen := byType[s.Type]; !seen {
			byType[s.Type] = s
		}
	}
	accepts := map[string]map[byte]bool{
		"p2pkh":       {31: true, 35: false, 39: false},
		"p2sh-p2wpkh": {31: true, 35: true, 39: false},
		"p2wpkh":      {31: true, 35: true, 39: true},
		"p2tr":        {31: true, 35: false, 39: false},
	}
	for typ, want := range accepts {
		s, ok := byType[typ]
		if !ok {
			t.Fatalf("no fixture for %s", typ)
		}
		for base, accept := range want {
			got, _ := VerifyBitcoinSignature(mainnet, s.Address, s.Message, withHeader(t, s.Signature, base))
			if got != accept {
				t.Errorf("%s with header family %d: got accepted=%v, want %v", typ, base, got, accept)
			}
		}
	}
}
