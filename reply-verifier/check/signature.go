package check

import (
	"encoding/base64"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"

	"koinvote/internal/config"
	"koinvote/internal/pkg/multisig"
	"koinvote/internal/pkg/signature"
)

// Class names the signature line the CLI prints (spec §2.8.3).
type Class int

const (
	ClassOK                  Class = iota
	ClassSingleMismatch            // S-SS-MISMATCH
	ClassSingleInvalid             // S-SS-INVALID
	ClassSingleTooLong             // S-SS-LONG
	ClassMultisigTrezor            // S-MS-TREZOR
	ClassMultisigTimeLock          // S-MS-TIMELOCK
	ClassMultisigUnsupported       // S-MS-TYPE
	ClassMultisigAddress           // S-MS-ADDR
	ClassMultisigTemplate          // S-MS-TEMPLATE
	ClassMultisigNotEnough         // S-MS-FEW
	ClassMultisigNotStrict         // S-MS-STRICT
	ClassMultisigInvalid           // S-MS-INVALID
	ClassMultisigMalformed         // S-MS-MALFORMED
	ClassMultisigOther             // S-MS-OTHER
)

// Signature formats shown in SignatureResult.Format.
const (
	FormatBIP137   = "BIP-137"
	FormatBIP322   = "BIP-322"
	FormatFull     = "BIP-322 full"
	maxSingleRunes = 1024 // the backend's signature limit (binding:"max=1024")
)

// SignatureResult is the outcome of CheckSignature.
type SignatureResult struct {
	Multisig  bool   // the multisig path ("ful" prefix) was taken
	Format    string // FormatBIP137 or FormatBIP322 (single), FormatFull (multisig)
	Class     Class
	M, N      int   // multisig: FullResult.M and .N
	ValidSigs int   // multisig: FullResult.ValidSignatures
	Err       error // the error the backend's verifier returned (the Detail line)
}

// Outcome is Valid for ClassOK and NotValid for every other class: a
// signature that reaches CheckSignature is always checked.
func (r SignatureResult) Outcome() Outcome {
	if r.Class == ClassOK {
		return Valid
	}
	return NotValid
}

// mainnet is the configuration the backend's single-signature verifier reads
// on the production site.
var mainnet = &config.Config{Bitcoin: config.Bitcoin{Network: "mainnet"}}

// CheckSignature routes a reply signature the way the backend does (spec
// §3.2) and classifies the verdict. A signature starting with "ful" goes to
// multisig.VerifyFull only; any other longer than 1,024 characters is refused
// without calling anything, as the backend's request binding refuses it; the
// rest goes to signature.VerifyBitcoinSignature on mainnet.
//
// The address must have passed CheckAddress. CheckSignature does not panic:
// both verifiers bound their own work on untrusted input.
func CheckSignature(address, plaintext, sig string) SignatureResult {
	if strings.HasPrefix(sig, multisig.FullPrefix) {
		res, err := multisig.VerifyFull(address, plaintext, sig, &chaincfg.MainNetParams)
		return SignatureResult{
			Multisig:  true,
			Format:    FormatFull,
			Class:     classifyMultisig(err),
			M:         res.M,
			N:         res.N,
			ValidSigs: res.ValidSignatures,
			Err:       err,
		}
	}

	format := singleFormat(address, sig)
	if utf8.RuneCountInString(sig) > maxSingleRunes {
		return SignatureResult{Format: format, Class: ClassSingleTooLong}
	}
	ok, err := signature.VerifyBitcoinSignature(mainnet, address, plaintext, sig)
	r := SignatureResult{Format: format, Err: err}
	switch {
	case ok && err == nil:
		r.Class = ClassOK
	case errors.Is(err, signature.ErrAddressMismatch):
		r.Class = ClassSingleMismatch
	default:
		// Includes (false, nil), which prints no Detail line.
		r.Class = ClassSingleInvalid
	}
	return r
}

// singleFormat is the verify-signed-message library's own routing (v0.8.2
// pkg/verify.go): a P2PKH address, or a signature that decodes to 65 bytes,
// is verified as BIP-137; anything else as BIP-322 simple.
func singleFormat(address, sig string) string {
	if addr, err := btcutil.DecodeAddress(address, &chaincfg.MainNetParams); err == nil {
		if _, ok := addr.(*btcutil.AddressPubKeyHash); ok {
			return FormatBIP137
		}
	}
	if raw, err := base64.StdEncoding.DecodeString(sig); err == nil && len(raw) == 65 {
		return FormatBIP137
	}
	return FormatBIP322
}

// multisigOrder is spec §3.5: the first sentinel errors.Is finds decides.
// The two refusals VerifyFull leaves for last come first, so a signature
// that verified in every other respect is named for the one thing wrong
// with it.
var multisigOrder = []struct {
	err   error
	class Class
}{
	{multisig.ErrTrezorVariant, ClassMultisigTrezor},
	{multisig.ErrTimeLockNotAllowed, ClassMultisigTimeLock},
	{multisig.ErrUnsupportedScriptType, ClassMultisigUnsupported},
	{multisig.ErrAddressMismatch, ClassMultisigAddress},
	{multisig.ErrTemplateInvalid, ClassMultisigTemplate},
	{multisig.ErrNotEnoughSignatures, ClassMultisigNotEnough},
	{multisig.ErrSignatureNotStrict, ClassMultisigNotStrict},
	{multisig.ErrSignatureInvalid, ClassMultisigInvalid},
	{multisig.ErrMalformedSignature, ClassMultisigMalformed},
}

// classifyMultisig names a VerifyFull error (spec §3.5); nil is ClassOK.
func classifyMultisig(err error) Class {
	if err == nil {
		return ClassOK
	}
	for _, o := range multisigOrder {
		if errors.Is(err, o.err) {
			return o.class
		}
	}
	return ClassMultisigOther
}
