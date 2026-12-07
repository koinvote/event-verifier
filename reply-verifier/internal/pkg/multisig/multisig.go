// Package multisig verifies BIP-322 "full" signatures for m-of-n multisig
// addresses: P2WSH (bc1q, 62 characters on mainnet), P2SH-P2WSH and legacy
// P2SH (both 3...) with an OP_CHECKMULTISIG template, and P2TR (bc1p) whose
// script tree is a single multi_a leaf (taproot.go). The multisig reply flow
// uses it to check each co-signer's partial signature when it is uploaded,
// and to assemble and verify the full signature when the reply is submitted.
//
// It is deliberately separate from internal/pkg/signature. The shared
// VerifyBitcoinSignature serves replies, event creation, admin login and
// withdrawals, and none of those may start accepting multisig signatures; only
// the multisig reply service calls this package.
//
// BIP-322 proves that a script can be satisfied, not that anybody signed: a
// script without a signature check verifies for any message. So every entry
// point first requires the script to be a plain m-of-n template
// (ParseTemplate, or ParseMultiATemplate for a P2TR leaf), and nothing here
// hands a script to the script engine before that. The template parsers read
// the script byte by byte instead of using txscript.GetScriptClass/
// CalcMultiSigStats, which accept m = 0 and anything in the key slots.
//
// The to_sign version (0 or 2) is part of what is signed. A service takes it
// from the stored request, never from the current configuration, and checks
// a full signature it did not assemble itself with (*Request).VerifyFull,
// which compares the version too.
package multisig

import "errors"

// ScriptType names how the multisig script is wrapped in the address. The
// values are the ones the multisig request table stores.
type ScriptType string

const (
	// P2WSH is a native segwit script hash (bc1q..., 62 characters on mainnet).
	P2WSH ScriptType = "p2wsh"
	// P2SHP2WSH is a P2WSH program nested in P2SH (3... on mainnet).
	P2SHP2WSH ScriptType = "p2sh-p2wsh"
	// P2SH is a legacy script hash with the template as redeem script (3...).
	P2SH ScriptType = "p2sh"
	// P2TR is a single-leaf taproot script path whose leaf is a multi_a
	// template (bc1p...). Its address needs an internal key as well as the
	// leaf, so AddressFromScript and BindAddress, written for the three
	// OP_CHECKMULTISIG types, refuse it with ErrUnsupportedScriptType; P2TR
	// goes through ParseMultiATemplate, TaprootCommit and BindTaprootAddress.
	P2TR ScriptType = "p2tr"
)

func (t ScriptType) valid() bool {
	switch t {
	case P2WSH, P2SHP2WSH, P2SH, P2TR:
		return true
	}
	return false
}

const (
	// MaxKeys is the most keys a template may have (D9). Fifteen compressed
	// keys make a 513-byte script, under the 520-byte limit on a legacy P2SH
	// redeem script; sixteen would not fit.
	MaxKeys = 15

	// MaxTemplateSize is the size of a 15-of-15 template: OP_m, fifteen
	// 34-byte key pushes, OP_n and OP_CHECKMULTISIG. ParseTemplate accepts
	// nothing longer, so every accepted template fits the 520-byte push limit
	// (txscript.MaxScriptElementSize) on a legacy P2SH redeem script.
	MaxTemplateSize = 3 + 34*MaxKeys

	// MaxSignatureSize is the longest partial signature accepted: a 72-byte
	// strict DER signature and the sighash byte.
	MaxSignatureSize = 73

	// MaxFullSignatureLength bounds the "ful..." string VerifyFull reads.
	// Measured lengths: 2-of-3 423-475 characters, 3-of-5 611-663, 15-of-15
	// 2,227-2,279 (P2SH-P2WSH is the longest, its scriptSig adds 35 bytes).
	MaxFullSignatureLength = 4096

	// FullPrefix starts every BIP-322 full signature.
	FullPrefix = "ful"
)

// Errors callers map to API error keys. They are compared with errors.Is; the
// returned errors wrap them with detail.
var (
	// ErrTemplateInvalid: the script is not exactly OP_m <n compressed keys>
	// OP_n OP_CHECKMULTISIG with 1 <= m <= n <= 15 and no repeated key, or,
	// for P2TR, not exactly a multi_a leaf (ParseMultiATemplate).
	ErrTemplateInvalid = errors.New("script is not a standard m-of-n multisig template")

	// ErrTooManyKeys: the script lists more than MaxKeys keys. Errors that
	// wrap it also wrap ErrTemplateInvalid.
	ErrTooManyKeys = errors.New("more than 15 keys")

	// ErrUnsupportedScriptType: the address or script type is not P2WSH,
	// P2SH-P2WSH, P2SH or P2TR (or is P2TR where only the three
	// OP_CHECKMULTISIG types apply).
	ErrUnsupportedScriptType = errors.New("unsupported address or script type")

	// ErrAddressMismatch: the script does not hash to the address on this
	// network, or the address is not written in its standard form. For P2TR
	// also: the control block is not the 33-byte one of a single 0xc0 leaf,
	// or its internal key and parity do not give the address.
	ErrAddressMismatch = errors.New("script does not hash to this address")

	// ErrDescriptorInvalid: a wallet given to DeriveWallet or BindWallet is
	// not acceptable: a key that is not a valid extended public key for this
	// network (an extended private key included), a malformed fingerprint,
	// origin path or child path, no keys, M outside 1..n, or two keys that
	// derive the same public key; for P2TR also a missing or malformed
	// internal key, and an internal key given with another script type.
	ErrDescriptorInvalid = errors.New("invalid multisig wallet description")

	// ErrSignatureNotStrict: a signature is not strict DER with a low S value
	// followed by SIGHASH_ALL (0x01), at most 73 bytes; for P2TR, not a
	// 64-byte BIP-340 signature (r below the field prime, s below the curve
	// order), alone or followed by SIGHASH_ALL (0x01). The script engine
	// would refuse it, or BIP-322 forbids it.
	ErrSignatureNotStrict = errors.New("signature is not a strict DER, low-S, SIGHASH_ALL signature")

	// ErrKeyNotInScript: the public key is not one of the script's keys.
	ErrKeyNotInScript = errors.New("public key is not one of the script's keys")

	// ErrSignatureInvalid: the signature does not verify for this message,
	// address and script, for example because it was made for another
	// plaintext.
	ErrSignatureInvalid = errors.New("signature does not verify for this message and address")

	// ErrTrezorVariant: the signature verifies only against the non-standard
	// to_sign whose output is OP_RETURN OP_0 (6a00), the only form Trezor
	// firmware signs. Such signatures are refused (D10); callers tell the user
	// that Trezor cannot sign multisig replies yet.
	ErrTrezorVariant = errors.New("signature is over the non-standard OP_RETURN OP_0 (6a00) to_sign that Trezor produces")

	// ErrNotEnoughSignatures: fewer than m signatures, or no combination of m
	// of them that the script engine accepts.
	ErrNotEnoughSignatures = errors.New("not enough valid signatures")

	// ErrCombinationLimit: AssembleAnyCombination stopped after
	// maxCombinationTries combinations. Errors that wrap it also wrap
	// ErrNotEnoughSignatures.
	ErrCombinationLimit = errors.New("too many signature combinations refused")

	// ErrTimeLockNotAllowed: the full signature sets nLockTime or nSequence.
	// Koinvote accepts no time locks. VerifyFull reports this only after
	// everything else has verified.
	ErrTimeLockNotAllowed = errors.New("time locks are not accepted")

	// ErrMalformedSignature: the full signature is not a "ful" base64 string
	// of a to_sign transaction in the shape BIP-322 and this package require.
	ErrMalformedSignature = errors.New("malformed BIP-322 full signature")
)
