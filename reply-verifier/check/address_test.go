package check_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"

	"koinvote/check"
)

// Spec §7 B-12, rules in §3.1.
func TestCheckAddress(t *testing.T) {
	qr := loadQRWallets(t)
	g := loadGolden(t)

	p2pkh := qrByID(t, qr, "krux-44-0-0").Address
	p2sh := qrByID(t, qr, "krux-49-0-0").Address
	p2wpkh := qrByID(t, qr, "krux-84-0-0").Address
	p2tr := qrByID(t, qr, "krux-86-0-0").Address
	p2wsh := g.request(t, "r-wsh-v0-single").Address
	p2shMultisig := g.request(t, "r-sh-v0-single").Address

	// Sanity: the samples are what their names say.
	for _, s := range []struct{ addr, prefix string }{
		{p2pkh, "1"}, {p2sh, "3"}, {p2wpkh, "bc1q"}, {p2tr, "bc1p"}, {p2wsh, "bc1q"}, {p2shMultisig, "3"},
	} {
		if !strings.HasPrefix(s.addr, s.prefix) {
			t.Fatalf("sample %s does not start with %s", s.addr, s.prefix)
		}
	}
	if len(p2wpkh) != 42 || len(p2wsh) != 62 {
		t.Fatalf("sample lengths %d and %d, want 42 (P2WPKH) and 62 (P2WSH)", len(p2wpkh), len(p2wsh))
	}

	// Testnet and regtest addresses made here from a fixed key.
	key, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{7}, 32))
	pkh := btcutil.Hash160(key.PubKey().SerializeCompressed())
	mustEncode := func(a btcutil.Address, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return a.EncodeAddress()
	}
	tb1q := mustEncode(btcutil.NewAddressWitnessPubKeyHash(pkh, &chaincfg.TestNet3Params))
	testP2PKH := mustEncode(btcutil.NewAddressPubKeyHash(pkh, &chaincfg.TestNet3Params))
	testP2SH := mustEncode(btcutil.NewAddressScriptHash([]byte{0x51}, &chaincfg.TestNet3Params))
	bcrt := mustEncode(btcutil.NewAddressWitnessPubKeyHash(pkh, &chaincfg.RegressionNetParams))
	if !strings.HasPrefix(tb1q, "tb1q") || !strings.ContainsAny(testP2PKH[:1], "mn") || !strings.HasPrefix(testP2SH, "2") || !strings.HasPrefix(bcrt, "bcrt1q") {
		t.Fatalf("testnet samples %s %s %s %s", tb1q, testP2PKH, testP2SH, bcrt)
	}

	cases := []struct {
		name string
		in   string
		want check.AddressProblem
	}{
		{"empty", "", check.AddressNotMainnet},
		{"101 bytes", strings.Repeat("q", 101), check.AddressNotMainnet},
		{"101 bytes starting with a real address", p2wsh + strings.Repeat("q", 101-len(p2wsh)), check.AddressNotMainnet},
		{"not an address", "hello", check.AddressNotMainnet},

		{"P2PKH", p2pkh, check.AddressOK},
		{"P2SH-P2WPKH", p2sh, check.AddressOK},
		{"P2SH multisig", p2shMultisig, check.AddressOK},
		{"P2WPKH", p2wpkh, check.AddressOK},
		{"P2WSH", p2wsh, check.AddressOK},
		{"P2TR", p2tr, check.AddressOK},

		{"P2WPKH in capitals", strings.ToUpper(p2wpkh), check.AddressNotCanonical},
		{"P2WSH in capitals", strings.ToUpper(p2wsh), check.AddressNotCanonical},
		{"P2TR in capitals", strings.ToUpper(p2tr), check.AddressNotCanonical},
		// Mixed case is not valid bech32 at all.
		{"P2WPKH in mixed case", "BC1Q" + p2wpkh[4:], check.AddressNotMainnet},

		{"testnet tb1q", tb1q, check.AddressNotMainnet},
		{"testnet P2PKH (m/n)", testP2PKH, check.AddressNotMainnet},
		{"testnet P2SH (2)", testP2SH, check.AddressNotMainnet},
		{"regtest bcrt1q", bcrt, check.AddressNotMainnet},

		// The function does not trim: the CLI trims before calling it.
		{"leading space", " " + p2wpkh, check.AddressNotMainnet},
		{"trailing space", p2pkh + " ", check.AddressNotMainnet},
		{"trailing newline", p2wsh + "\n", check.AddressNotMainnet},
	}
	for _, c := range cases {
		if got := check.CheckAddress(c.in); got != c.want {
			t.Errorf("%s: CheckAddress(%q) = %d, want %d", c.name, c.in, got, c.want)
		}
	}
}
