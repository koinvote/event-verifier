package signature

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	verifier "github.com/bitonicnl/verify-signed-message/pkg"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"koinvote/internal/config"
)

// ErrAddressMismatch means the signature is well formed and recovers a public
// key, but that key's address is not the one given. Either the message was
// signed with another address, or different text was signed with this one
// (a signature over other text recovers an unrelated key); the verifier
// cannot tell those apart, so neither can callers.
var ErrAddressMismatch = errors.New("signature does not belong to this address")

// The verifier reports a mismatch only as text. verifier_test.go pins both, so
// a library upgrade that rewords them fails a test instead of silently turning
// every mismatch back into a generic "invalid signature".
//
//   - BIP-137 (Electrum, Trezor, Ledger, Bitcoin Core): the key recovered from
//     the signature gives another address (internal/generic/validation.go).
//   - BIP-322 for a P2WPKH address (Sparrow and others): the public key in the
//     witness hashes to another address, so OP_EQUALVERIFY fails before the
//     signature is even checked. That is "another address" only, never
//     "different text", which fails at OP_CHECKSIG instead.
var mismatchTexts = []string{
	"does not match expected address",
	"OP_EQUALVERIFY failed",
}

// VerifyBitcoinSignature verifies a Bitcoin wallet signature
// cfg: Config containing Bitcoin network settings
// address: Bitcoin address
// message: The original message that was signed
// signature: Base64 encoded signature from the wallet
func VerifyBitcoinSignature(cfg *config.Config, address string, message string, signature string) (bool, error) {
	// Determine chain parameters based on config
	var chainParams *chaincfg.Params

	switch cfg.Bitcoin.Network {
	case "mainnet":
		chainParams = &chaincfg.MainNetParams
	case "testnet":
		chainParams = &chaincfg.TestNet3Params
	case "regtest":
		chainParams = &chaincfg.RegressionNetParams
	default:
		return false, fmt.Errorf("unsupported Bitcoin network: %s", cfg.Bitcoin.Network)
	}

	if err := requireTaprootKeyPath(address, signature, chainParams); err != nil {
		return false, err
	}

	// Verify using the appropriate chain parameters
	ok, err := verifier.VerifyWithChain(verifier.SignedMessage{
		Address:   address,
		Message:   message,
		Signature: signature,
	}, chainParams)
	if err != nil {
		for _, t := range mismatchTexts {
			if strings.Contains(err.Error(), t) {
				return false, fmt.Errorf("%w: %v", ErrAddressMismatch, err)
			}
		}
	}
	return ok, err
}

// errTaprootNotKeyPath is returned for a BIP-322 signature on a P2TR address
// whose witness is anything but a single key-path Schnorr signature. Callers
// treat it like any other invalid signature.
var errTaprootNotKeyPath = errors.New("invalid signature: a taproot (bc1p) signature must be a single key-path Schnorr signature")

// bip137SignatureLength is the decoded length the library takes as a BIP-137
// signature for any address type; every other length on a P2TR address goes to
// BIP-322 (verify-signed-message pkg/verify.go).
const bip137SignatureLength = 65

// schnorrSigLen is the length of a BIP-340 signature without a sighash byte.
const schnorrSigLen = 64

// requireTaprootKeyPath refuses a BIP-322 "simple" signature on a P2TR address
// unless its witness is a key-path spend.
//
// The library hands the decoded witness straight to the script engine. A
// script-path witness (a leaf script and its control block) then verifies if
// the leaf runs to true, and a leaf such as OP_1 needs no signature at all, so
// a witness like that "verifies" for any message. This function verifies
// single-signer signatures, and a single signer signs for a P2TR address by key
// path, so anything else is refused before the library sees it.
//
// Everything else is left to the library as it was: addresses that are not
// P2TR, signatures that are not base64 (the library reports those), and 65-byte
// signatures, which the library verifies as BIP-137 instead.
func requireTaprootKeyPath(address, signature string, net *chaincfg.Params) error {
	addr, err := btcutil.DecodeAddress(address, net)
	if err != nil {
		return nil
	}
	if _, ok := addr.(*btcutil.AddressTaproot); !ok {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(raw) == bip137SignatureLength {
		return nil
	}
	if !isTaprootKeyPathWitness(raw) {
		return errTaprootNotKeyPath
	}
	return nil
}

// isTaprootKeyPathWitness reports whether raw, a serialized witness stack, is
// exactly one element holding a BIP-340 Schnorr signature: 64 bytes
// (SIGHASH_DEFAULT), or 65 bytes whose last byte is a sighash type BIP-341
// allows. Nothing may follow the element.
func isTaprootKeyPathWitness(raw []byte) bool {
	r := bytes.NewReader(raw)
	count, err := wire.ReadVarInt(r, 0)
	if err != nil || count != 1 {
		return false
	}
	size, err := wire.ReadVarInt(r, 0)
	if err != nil || (size != schnorrSigLen && size != schnorrSigLen+1) {
		return false
	}
	if uint64(r.Len()) != size {
		return false
	}
	if size == schnorrSigLen+1 {
		return isTaprootSighashType(raw[len(raw)-1])
	}
	return true
}

// isTaprootSighashType reports whether b may be written as an explicit
// sighash byte under BIP-341: ALL, NONE or SINGLE, each with or without
// ANYONECANPAY. 0x00 (SIGHASH_DEFAULT) is only ever implied by a 64-byte
// signature, never written out.
func isTaprootSighashType(b byte) bool {
	switch txscript.SigHashType(b) &^ txscript.SigHashAnyOneCanPay {
	case txscript.SigHashAll, txscript.SigHashNone, txscript.SigHashSingle:
		return true
	}
	return false
}
