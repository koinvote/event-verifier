package signature

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/config"
)

var mainnet = &config.Config{Bitcoin: config.Bitcoin{Network: "mainnet"}}

// signBIP137 signs message the way hardware wallets and Electrum do: the
// "Bitcoin Signed Message" hash, a compact signature, and a header byte that
// names the address type (31 = compressed P2PKH, 39 = native segwit).
func signBIP137(t *testing.T, key *btcec.PrivateKey, message string, segwit bool) string {
	t.Helper()
	var buf bytes.Buffer
	_ = wire.WriteVarString(&buf, 0, "Bitcoin Signed Message:\n")
	_ = wire.WriteVarString(&buf, 0, message)
	sig := ecdsa.SignCompact(key, chainhash.DoubleHashB(buf.Bytes()), true)
	if segwit {
		sig[0] += 8 // 31..34 -> 39..42
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func p2wpkh(t *testing.T, key *btcec.PrivateKey) string {
	t.Helper()
	a, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(key.PubKey().SerializeCompressed()), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	return a.EncodeAddress()
}

func p2pkh(t *testing.T, key *btcec.PrivateKey) string {
	t.Helper()
	a, err := btcutil.NewAddressPubKeyHash(btcutil.Hash160(key.PubKey().SerializeCompressed()), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	return a.EncodeAddress()
}

func keyFrom(b byte) *btcec.PrivateKey {
	k, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{b}, 32))
	return k
}

func TestVerifyAcceptsTheSigningAddress(t *testing.T) {
	k := keyFrom(1)
	for _, segwit := range []bool{false, true} {
		addr := p2pkh(t, k)
		if segwit {
			addr = p2wpkh(t, k)
		}
		ok, err := VerifyBitcoinSignature(mainnet, addr, "hello", signBIP137(t, k, "hello", segwit))
		if err != nil || !ok {
			t.Fatalf("segwit=%v: ok=%v err=%v", segwit, ok, err)
		}
	}
}

// The case people actually hit: signed with one wallet address, typed another.
func TestVerifyReportsAnotherAddressAsMismatch(t *testing.T) {
	signer, other := keyFrom(1), keyFrom(2)
	for _, segwit := range []bool{false, true} {
		addr := p2pkh(t, other)
		if segwit {
			addr = p2wpkh(t, other)
		}
		_, err := VerifyBitcoinSignature(mainnet, addr, "hello", signBIP137(t, signer, "hello", segwit))
		if !errors.Is(err, ErrAddressMismatch) {
			t.Fatalf("segwit=%v: err = %v, want ErrAddressMismatch", segwit, err)
		}
	}
}

// Different text signed by the right key also recovers a foreign key, so it
// lands in the same bucket; the user-facing message has to cover both.
func TestVerifyReportsOtherTextAsMismatchToo(t *testing.T) {
	k := keyFrom(1)
	_, err := VerifyBitcoinSignature(mainnet, p2wpkh(t, k), "hello", signBIP137(t, k, "hello!", true))
	if !errors.Is(err, ErrAddressMismatch) {
		t.Fatalf("err = %v, want ErrAddressMismatch", err)
	}
}

func TestVerifyDoesNotCallGarbageAMismatch(t *testing.T) {
	_, err := VerifyBitcoinSignature(mainnet, p2wpkh(t, keyFrom(1)), "hello", "not a signature")
	if err == nil || errors.Is(err, ErrAddressMismatch) {
		t.Fatalf("err = %v, want a non-mismatch error", err)
	}
}

// BIP-322 "simple" signature for a native segwit address, from
// bitonicnl/verify-signed-message's own test suite (testnet).
const (
	bip322Address   = "tb1qnzwefk7wzphlc4xeawf8p4yqtcwzdgsvukwma8"
	bip322Message   = "The outage comes at a time when bitcoin has been fast approaching new highs not seen since June 26, 2019."
	bip322Signature = "AkcwRAIgLvNWZneiHQUgulpYhIFarxws7a+k/QUTlbEFgdr2bOwCIG4Za9UKDJmc7V0eoyt/rCKe1wUr3F3WqHKeoSbMaFd6ASEDElXeZo3eLtCBIF2hvhxGdJzZonHbew9M1RXYsZZX+rg="
)

var testnet = &config.Config{Bitcoin: config.Bitcoin{Network: "testnet"}}

func TestVerifyBIP322FromAnotherAddressIsMismatch(t *testing.T) {
	if ok, err := VerifyBitcoinSignature(testnet, bip322Address, bip322Message, bip322Signature); err != nil || !ok {
		t.Fatalf("control: ok=%v err=%v", ok, err)
	}
	_, err := VerifyBitcoinSignature(testnet, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", bip322Message, bip322Signature)
	if !errors.Is(err, ErrAddressMismatch) {
		t.Fatalf("err = %v, want ErrAddressMismatch", err)
	}
}

// Same key, other text: that is a bad signature, not another address.
func TestVerifyBIP322OverOtherTextIsNotMismatch(t *testing.T) {
	_, err := VerifyBitcoinSignature(testnet, bip322Address, bip322Message+"!", bip322Signature)
	if err == nil || errors.Is(err, ErrAddressMismatch) {
		t.Fatalf("err = %v, want a non-mismatch error", err)
	}
}
