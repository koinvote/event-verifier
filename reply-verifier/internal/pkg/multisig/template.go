package multisig

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/txscript"
)

// compressedKeyLen is the length of a SEC1 compressed public key.
const compressedKeyLen = 33

// keyPushLen is one key in the template: OP_DATA_33 and the key.
const keyPushLen = 1 + compressedKeyLen

// Template is a parsed m-of-n multisig script.
type Template struct {
	// M is the number of signatures the script requires.
	M int
	// Keys are the compressed public keys in script order.
	Keys [][]byte

	// pubKeys are Keys parsed, set by ParseTemplate.
	pubKeys []*btcec.PublicKey
}

// N is the number of keys.
func (t *Template) N() int { return len(t.Keys) }

// KeyIndex returns the position of pubKey in the script, comparing the
// serialized bytes: the same key written uncompressed is not in the script.
func (t *Template) KeyIndex(pubKey []byte) (int, bool) {
	for i, k := range t.Keys {
		if bytes.Equal(k, pubKey) {
			return i, true
		}
	}
	return 0, false
}

// ParseTemplate accepts exactly
//
//	OP_m  (OP_DATA_33 <33-byte key starting 02 or 03>) x n  OP_n  OP_CHECKMULTISIG
//
// with 1 <= m <= n <= 15, every key a point on the curve and no key repeated,
// and nothing before or after. Any other encoding of the same numbers or keys
// (OP_PUSHDATA1 around a key, a number pushed as data, an uncompressed or
// hybrid key) is refused, so is any other opcode. The request flow checks the
// script derived from a wallet's descriptor with this same function.
//
// It deliberately does not use txscript.GetScriptClass or CalcMultiSigStats:
// those accept "0 0 OP_CHECKMULTISIG" and "0 <key> 1 OP_CHECKMULTISIG", which
// need no signature at all, and treat any push, or even OP_SWAP, as a key.
func ParseTemplate(script []byte) (*Template, error) {
	if len(script) == 0 {
		return nil, fmt.Errorf("%w: empty script", ErrTemplateInvalid)
	}
	m, ok := smallInt(script[0])
	if !ok {
		return nil, fmt.Errorf("%w: the script must start with OP_1..OP_15 (the number of signatures)", ErrTemplateInvalid)
	}
	// smallInt already refuses OP_0. A template that needs no signature is
	// the one thing this parser exists to refuse, so it is also checked here.
	if m < 1 {
		return nil, fmt.Errorf("%w: the script must require at least one signature", ErrTemplateInvalid)
	}

	// The keys: a run of OP_DATA_33 pushes. The run ends at the first byte
	// that is not OP_DATA_33, which must then be OP_n.
	pos := 1
	var keys [][]byte
	for pos < len(script) && script[pos] == txscript.OP_DATA_33 {
		if pos+keyPushLen > len(script) {
			return nil, fmt.Errorf("%w: key %d is cut short", ErrTemplateInvalid, len(keys))
		}
		key := script[pos+1 : pos+keyPushLen]
		if key[0] != 0x02 && key[0] != 0x03 {
			return nil, fmt.Errorf("%w: key %d is not a compressed public key", ErrTemplateInvalid, len(keys))
		}
		keys = append(keys, key)
		pos += keyPushLen
	}

	n := len(keys)
	if n == 0 {
		return nil, fmt.Errorf("%w: no 33-byte compressed keys follow OP_m", ErrTemplateInvalid)
	}
	if n > MaxKeys {
		return nil, fmt.Errorf("%w: %w: %d keys", ErrTemplateInvalid, ErrTooManyKeys, n)
	}
	if m > n {
		return nil, fmt.Errorf("%w: requires %d signatures from %d keys", ErrTemplateInvalid, m, n)
	}
	if len(script) != pos+2 || script[pos] != smallIntOp(n) || script[pos+1] != txscript.OP_CHECKMULTISIG {
		return nil, fmt.Errorf("%w: the keys must be followed by exactly OP_%d OP_CHECKMULTISIG", ErrTemplateInvalid, n)
	}

	seen := make(map[string]struct{}, n)
	out := make([][]byte, n)
	pubKeys := make([]*btcec.PublicKey, n)
	for i, key := range keys {
		pk, err := btcec.ParsePubKey(key)
		if err != nil {
			return nil, fmt.Errorf("%w: key %d is not a point on the curve", ErrTemplateInvalid, i)
		}
		if _, dup := seen[string(key)]; dup {
			return nil, fmt.Errorf("%w: key %d appears twice", ErrTemplateInvalid, i)
		}
		seen[string(key)] = struct{}{}
		out[i] = append([]byte(nil), key...)
		pubKeys[i] = pk
	}
	return &Template{M: m, Keys: out, pubKeys: pubKeys}, nil
}

// BuildScript writes the m-of-n template for keys in the order given, the
// script a multi(...) descriptor describes, and checks it with ParseTemplate.
// For sortedmulti(...) pass SortedKeys(keys).
func BuildScript(m int, keys [][]byte) ([]byte, error) {
	n := len(keys)
	if n > MaxKeys {
		return nil, fmt.Errorf("%w: %w: %d keys", ErrTemplateInvalid, ErrTooManyKeys, n)
	}
	if n == 0 || m < 1 || m > n {
		return nil, fmt.Errorf("%w: cannot require %d signatures from %d keys", ErrTemplateInvalid, m, n)
	}
	// Each key must be exactly 33 bytes before it is written: keys of 32 and
	// 34 bytes would otherwise realign into two other, valid keys that
	// ParseTemplate then accepts.
	for i, k := range keys {
		if len(k) != compressedKeyLen {
			return nil, fmt.Errorf("%w: key %d is %d bytes, not 33", ErrTemplateInvalid, i, len(k))
		}
	}
	script := make([]byte, 0, 3+keyPushLen*n)
	script = append(script, smallIntOp(m))
	for _, k := range keys {
		script = append(script, txscript.OP_DATA_33)
		script = append(script, k...)
	}
	script = append(script, smallIntOp(n), txscript.OP_CHECKMULTISIG)
	if _, err := ParseTemplate(script); err != nil {
		return nil, err
	}
	return script, nil
}

// SortedKeys returns a copy of keys in BIP-67 order (lexicographic by their
// compressed serialization), the order sortedmulti(...) uses.
func SortedKeys(keys [][]byte) [][]byte {
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = append([]byte(nil), k...)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

// smallInt reads OP_1..OP_16 as 1..16. OP_0 is not accepted: a template that
// requires no signatures is exactly what must be refused.
func smallInt(op byte) (int, bool) {
	if op < txscript.OP_1 || op > txscript.OP_16 {
		return 0, false
	}
	return int(op-txscript.OP_1) + 1, true
}

// smallIntOp is OP_v for 1 <= v <= 16.
func smallIntOp(v int) byte {
	return txscript.OP_1 + byte(v-1)
}
