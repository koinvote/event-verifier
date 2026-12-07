package multisig

import (
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/txscript"
)

// halfOrder is half the secp256k1 group order; a low-S signature has S at
// most this.
var halfOrder = new(big.Int).Rsh(btcec.S256().N, 1)

// parseStrictSignature accepts a partial signature only if the script engine
// will accept it at submit time, and only with SIGHASH_ALL:
//
//   - at most MaxSignatureSize bytes, the last one SIGHASH_ALL (0x01);
//   - the rest strict DER with a low S value, checked exactly as the engine
//     does under txscript.StandardVerifyFlags (btcd v0.25.0,
//     (*Engine).checkSignatureEncoding with DERSIG, STRICTENC and LOW_S);
//   - and parsed by ecdsa.ParseDERSignature, the parser the engine uses, which
//     also requires R and S in [1, N-1].
//
// ecdsa.ParseDERSignature alone is not enough: it ignores bytes after the
// encoded length and does not check S against half the order, while the
// engine refuses both. A signature that passed here and failed in the engine
// would make the request impossible to submit.
//
// The engine itself accepts SIGHASH_NONE, SIGHASH_SINGLE and ANYONECANPAY;
// BIP-322 requires SIGHASH_ALL, so this is stricter on that byte only.
func parseStrictSignature(sig []byte) (*ecdsa.Signature, error) {
	if len(sig) == 0 || len(sig) > MaxSignatureSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrSignatureNotStrict, len(sig))
	}
	if hashType := txscript.SigHashType(sig[len(sig)-1]); hashType != txscript.SigHashAll {
		return nil, fmt.Errorf("%w: sighash type %#x, only SIGHASH_ALL (0x01) is accepted", ErrSignatureNotStrict, byte(hashType))
	}
	der := sig[:len(sig)-1]
	if err := checkStrictDER(der); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignatureNotStrict, err)
	}
	parsed, err := ecdsa.ParseDERSignature(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignatureNotStrict, err)
	}
	return parsed, nil
}

// checkStrictDER is the engine's signature encoding check with DERSIG,
// STRICTENC and LOW_S set, written out for one signature without its sighash
// byte:
//
//	0x30 <len> 0x02 <len R> <R> 0x02 <len S> <S>
//
// with every length exact, R and S positive and minimally encoded, and S at
// most half the group order.
func checkStrictDER(sig []byte) error {
	const (
		minLen  = 8  // R and S one byte each
		maxLen  = 72 // R and S 33 bytes each
		seqID   = 0x30
		intID   = 0x02
		rLenPos = 3
		rPos    = 4
	)
	n := len(sig)
	if n < minLen {
		return fmt.Errorf("too short: %d < %d", n, minLen)
	}
	if n > maxLen {
		return fmt.Errorf("too long: %d > %d", n, maxLen)
	}
	if sig[0] != seqID {
		return fmt.Errorf("wrong type %#x", sig[0])
	}
	if int(sig[1]) != n-2 {
		return fmt.Errorf("bad length: %d != %d", sig[1], n-2)
	}
	rLen := int(sig[rLenPos])
	sTypePos := rPos + rLen
	sLenPos := sTypePos + 1
	if sTypePos >= n {
		return fmt.Errorf("S type indicator missing")
	}
	if sLenPos >= n {
		return fmt.Errorf("S length missing")
	}
	sPos := sLenPos + 1
	sLen := int(sig[sLenPos])
	if sPos+sLen != n {
		return fmt.Errorf("invalid S length")
	}
	if sig[2] != intID {
		return fmt.Errorf("R integer marker %#x", sig[2])
	}
	if rLen == 0 {
		return fmt.Errorf("R length is zero")
	}
	if sig[rPos]&0x80 != 0 {
		return fmt.Errorf("R is negative")
	}
	if rLen > 1 && sig[rPos] == 0x00 && sig[rPos+1]&0x80 == 0 {
		return fmt.Errorf("R has too much padding")
	}
	if sig[sTypePos] != intID {
		return fmt.Errorf("S integer marker %#x", sig[sTypePos])
	}
	if sLen == 0 {
		return fmt.Errorf("S length is zero")
	}
	if sig[sPos]&0x80 != 0 {
		return fmt.Errorf("S is negative")
	}
	if sLen > 1 && sig[sPos] == 0x00 && sig[sPos+1]&0x80 == 0 {
		return fmt.Errorf("S has too much padding")
	}
	if new(big.Int).SetBytes(sig[sPos:sPos+sLen]).Cmp(halfOrder) > 0 {
		return fmt.Errorf("S is high")
	}
	return nil
}
