package multisig

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// bc1p multisig: a taproot output whose script tree is a single leaf, and
// that leaf a multi_a template (BIP-387 multi_a / sortedmulti_a under
// tr(K, ...)). Each signer's partial signature is a BIP-340 Schnorr
// signature over the BIP-342 tapscript digest of the BIP-322 to_sign; the
// full signature spends to_spend through the script path:
//
//	witness = [slot(n-1), ..., slot(0), leaf, control block]
//
// where slot(i) is the signature of the i-th leaf key in script order, or an
// empty item when that key did not sign.
//
// Only that one shape is accepted: leaf version 0xc0, a 33-byte control
// block (no merkle path, so a single leaf), no annex, 64-byte signatures
// (SIGHASH_DEFAULT) or 65-byte ones ending in SIGHASH_ALL (0x01). The key
// path, other leaf versions, the annex, OP_SUCCESSx and other key types are
// refused, as BIP-322 refuses the taproot upgrade mechanisms.

const (
	// xOnlyKeyLen is the length of a BIP-340 x-only public key.
	xOnlyKeyLen = 32

	// multiAKeyLen is one key of a multi_a leaf: OP_DATA_32, the key, and
	// OP_CHECKSIG or OP_CHECKSIGADD.
	multiAKeyLen = 1 + xOnlyKeyLen + 1

	// controlBlockLen is the control block of a single-leaf tree: the leaf
	// version and output key parity byte, then the internal key.
	controlBlockLen = 1 + xOnlyKeyLen

	// tapLeafVersion is the only leaf version accepted (BIP-342 tapscript).
	tapLeafVersion = byte(txscript.BaseLeafVersion)

	// leafVersionMask clears the output key parity bit from the first byte
	// of a control block.
	leafVersionMask = byte(txscript.TaprootLeafMask)

	// schnorrSigLen is a BIP-340 signature; with SIGHASH_ALL one byte more.
	schnorrSigLen = schnorr.SignatureSize
)

// NUMSKey is BIP-341's H, the x coordinate of a point nobody knows the
// private key of.
var NUMSKey = [32]byte{0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
	0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0}

// MultiATemplate is a parsed multi_a leaf.
type MultiATemplate struct {
	// M is the number of signatures the leaf requires.
	M int
	// Keys are the 32-byte x-only keys in script order.
	Keys [][]byte

	// pubKeys are Keys lifted to points (even y), set by ParseMultiATemplate.
	pubKeys []*btcec.PublicKey
}

// N is the number of keys.
func (t *MultiATemplate) N() int { return len(t.Keys) }

// KeyIndex returns the position of xOnly in the leaf, comparing exactly 32
// bytes: the 33-byte compressed form of a leaf key is not in the leaf.
func (t *MultiATemplate) KeyIndex(xOnly []byte) (int, bool) {
	if len(xOnly) != xOnlyKeyLen {
		return 0, false
	}
	for i, k := range t.Keys {
		if bytes.Equal(k, xOnly) {
			return i, true
		}
	}
	return 0, false
}

// ParseMultiATemplate accepts exactly
//
//	OP_DATA_32 <key 0> OP_CHECKSIG  (OP_DATA_32 <key i> OP_CHECKSIGADD) x (n-1)  OP_m  OP_NUMEQUAL
//
// with 1 <= m <= n <= 15, every key a valid x-only key (below the field
// prime, with a point on the curve) and no key repeated, and nothing before
// or after. Any other encoding of the same numbers or keys (OP_PUSHDATA1
// around a key, a 33-byte key, a number pushed as data), OP_CHECKSIGVERIFY,
// OP_NUMEQUALVERIFY and any other opcode, OP_SUCCESSx included, are refused.
// The leaf derived from a wallet is checked with this same function.
//
// Errors wrap ErrTemplateInvalid; more than 15 keys also wraps
// ErrTooManyKeys. They carry no key or script.
func ParseMultiATemplate(script []byte) (*MultiATemplate, error) {
	// The keys: a run of OP_DATA_32 pushes, the first followed by
	// OP_CHECKSIG, every other by OP_CHECKSIGADD.
	pos := 0
	var keys [][]byte
	for pos < len(script) && script[pos] == txscript.OP_DATA_32 {
		if pos+multiAKeyLen > len(script) {
			return nil, fmt.Errorf("%w: key %d is cut short", ErrTemplateInvalid, len(keys))
		}
		want := byte(txscript.OP_CHECKSIGADD)
		if len(keys) == 0 {
			want = txscript.OP_CHECKSIG
		}
		if script[pos+multiAKeyLen-1] != want {
			return nil, fmt.Errorf("%w: key %d is not followed by %s", ErrTemplateInvalid, len(keys), opName(want))
		}
		keys = append(keys, script[pos+1:pos+1+xOnlyKeyLen])
		pos += multiAKeyLen
	}

	// Then exactly OP_m OP_NUMEQUAL.
	if len(script) != pos+2 {
		return nil, fmt.Errorf("%w: the keys must be followed by exactly OP_m OP_NUMEQUAL", ErrTemplateInvalid)
	}
	m, ok := smallInt(script[pos])
	if !ok || script[pos+1] != txscript.OP_NUMEQUAL {
		return nil, fmt.Errorf("%w: the keys must be followed by exactly OP_m OP_NUMEQUAL", ErrTemplateInvalid)
	}

	n := len(keys)
	if n == 0 {
		return nil, fmt.Errorf("%w: no 32-byte keys before OP_m", ErrTemplateInvalid)
	}
	if n > MaxKeys {
		return nil, fmt.Errorf("%w: %w: %d keys", ErrTemplateInvalid, ErrTooManyKeys, n)
	}
	// smallInt refuses OP_0, so m >= 1 here. A leaf that needs no signature
	// is the one thing this parser exists to refuse, so it is also checked.
	if m < 1 || m > n {
		return nil, fmt.Errorf("%w: requires %d signatures from %d keys", ErrTemplateInvalid, m, n)
	}

	seen := make(map[string]struct{}, n)
	out := make([][]byte, n)
	pubKeys := make([]*btcec.PublicKey, n)
	for i, key := range keys {
		pk, err := schnorr.ParsePubKey(key)
		if err != nil {
			// Not wrapped: the library's text is not this package's.
			return nil, fmt.Errorf("%w: key %d is not a valid x-only public key", ErrTemplateInvalid, i)
		}
		if _, dup := seen[string(key)]; dup {
			return nil, fmt.Errorf("%w: key %d appears twice", ErrTemplateInvalid, i)
		}
		seen[string(key)] = struct{}{}
		out[i] = append([]byte(nil), key...)
		pubKeys[i] = pk
	}
	return &MultiATemplate{M: m, Keys: out, pubKeys: pubKeys}, nil
}

// opName names the two opcodes a multi_a key may be followed by.
func opName(op byte) string {
	if op == txscript.OP_CHECKSIG {
		return "OP_CHECKSIG"
	}
	return "OP_CHECKSIGADD"
}

// BuildMultiAScript writes the multi_a leaf for xOnlyKeys in the order
// given, the leaf a multi_a(...) descriptor describes, and checks it with
// ParseMultiATemplate. For sortedmulti_a(...) pass SortedXOnlyKeys(keys).
func BuildMultiAScript(m int, xOnlyKeys [][]byte) ([]byte, error) {
	n := len(xOnlyKeys)
	if n > MaxKeys {
		return nil, fmt.Errorf("%w: %w: %d keys", ErrTemplateInvalid, ErrTooManyKeys, n)
	}
	if n == 0 || m < 1 || m > n {
		return nil, fmt.Errorf("%w: cannot require %d signatures from %d keys", ErrTemplateInvalid, m, n)
	}
	// Each key must be exactly 32 bytes before it is written: keys of 31 and
	// 33 bytes would otherwise realign into other keys.
	for i, k := range xOnlyKeys {
		if len(k) != xOnlyKeyLen {
			return nil, fmt.Errorf("%w: key %d is %d bytes, not 32", ErrTemplateInvalid, i, len(k))
		}
	}
	script := make([]byte, 0, multiAKeyLen*n+2)
	for i, k := range xOnlyKeys {
		script = append(script, txscript.OP_DATA_32)
		script = append(script, k...)
		if i == 0 {
			script = append(script, txscript.OP_CHECKSIG)
		} else {
			script = append(script, txscript.OP_CHECKSIGADD)
		}
	}
	script = append(script, smallIntOp(m), txscript.OP_NUMEQUAL)
	if _, err := ParseMultiATemplate(script); err != nil {
		return nil, err
	}
	return script, nil
}

// SortedXOnlyKeys returns a copy of keys in lexicographic byte order, the
// order sortedmulti_a(...) uses (BIP-387).
func SortedXOnlyKeys(keys [][]byte) [][]byte {
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = append([]byte(nil), k...)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

// TaprootCommitment is what one internal key and one leaf commit to.
type TaprootCommitment struct {
	// InternalKey is P, the 32-byte x-only internal key.
	InternalKey []byte
	// LeafHash is TaggedHash("TapLeaf", 0xc0 ‖ CompactSize(len(leaf)) ‖ leaf).
	LeafHash [32]byte
	// OutputKey is Q, the 32-byte x-only output key the address encodes.
	OutputKey []byte
	// ControlBlock is (0xc0 | parity of Q's y) ‖ P, 33 bytes.
	ControlBlock []byte
}

// errNoTaprootOutput: an internal key and leaf hash give no taproot output
// (BIP-341 taproot_tweak_pubkey fails). Callers wrap it in the class that
// fits them: ErrDescriptorInvalid for a wallet, ErrAddressMismatch for a
// control block.
var errNoTaprootOutput = errors.New("multisig: no taproot output for this internal key and leaf")

// TaprootCommit computes, for the x-only internal key P and a multi_a leaf
// (which must pass ParseMultiATemplate), BIP-341's output key
//
//	t = int(TaggedHash("TapTweak", P ‖ leaf hash)),  Q = lift_x(P) + t·G
//
// and the control block of that leaf. It fails if P is not a valid x-only
// key, if t is not below the curve order, or if Q is the point at infinity.
// A bad leaf is ErrTemplateInvalid; the other failures are not classified.
func TaprootCommit(internalKey, leafScript []byte) (*TaprootCommitment, error) {
	if _, err := ParseMultiATemplate(leafScript); err != nil {
		return nil, err
	}
	return commitLeaf(internalKey, tapLeafHash(leafScript))
}

// tapLeafHash is the BIP-341 leaf hash of a tapscript (leaf version 0xc0).
func tapLeafHash(leafScript []byte) chainhash.Hash {
	return txscript.NewBaseTapLeaf(leafScript).TapHash()
}

// commitLeaf is TaprootCommit for a leaf hash. It is written out rather than
// taken from txscript.ComputeTaprootOutputKey, which reduces t modulo the
// curve order without checking that t was below it, and does not check Q
// for the point at infinity; BIP-341 fails in both cases. (Neither is
// reachable with SHA-256 as it is: t >= n has a probability of about 2^-128
// and Q = infinity needs t to be the discrete log of -P. They are checked
// because the rule says so, not because a test can reach them.)
func commitLeaf(internalKey []byte, leafHash chainhash.Hash) (*TaprootCommitment, error) {
	if len(internalKey) != xOnlyKeyLen {
		return nil, fmt.Errorf("%w: the internal key is %d bytes, not 32", errNoTaprootOutput, len(internalKey))
	}
	p, err := schnorr.ParsePubKey(internalKey)
	if err != nil {
		// Not wrapped: the library's text is not this package's.
		return nil, fmt.Errorf("%w: the internal key is not a valid x-only public key", errNoTaprootOutput)
	}
	pBytes := schnorr.SerializePubKey(p)

	// t = int(TaggedHash("TapTweak", P ‖ leaf hash)); fail if t >= n.
	tweakHash := chainhash.TaggedHash(chainhash.TagTapTweak, pBytes, leafHash[:])
	var t btcec.ModNScalar
	if overflow := t.SetBytes((*[32]byte)(tweakHash)); overflow != 0 {
		return nil, fmt.Errorf("%w: the tweak is not below the curve order", errNoTaprootOutput)
	}

	// Q = P + t·G; fail if Q is the point at infinity.
	var pJ, tG, qJ btcec.JacobianPoint
	p.AsJacobian(&pJ)
	btcec.ScalarBaseMultNonConst(&t, &tG)
	btcec.AddNonConst(&pJ, &tG, &qJ)
	if isInfinity(&qJ) {
		return nil, fmt.Errorf("%w: the output key is the point at infinity", errNoTaprootOutput)
	}
	qJ.ToAffine()

	parity := byte(0)
	if qJ.Y.IsOdd() {
		parity = 1
	}
	var outputKey [xOnlyKeyLen]byte
	qJ.X.PutBytes(&outputKey)

	c := &TaprootCommitment{
		InternalKey:  pBytes,
		LeafHash:     leafHash,
		OutputKey:    outputKey[:],
		ControlBlock: make([]byte, 0, controlBlockLen),
	}
	c.ControlBlock = append(c.ControlBlock, tapLeafVersion|parity)
	c.ControlBlock = append(c.ControlBlock, pBytes...)
	return c, nil
}

// isInfinity reports whether a Jacobian point is the point at infinity,
// however the arithmetic left it: Z = 0, or X = Y = 0 (the form btcec's
// addition writes it in).
func isInfinity(p *btcec.JacobianPoint) bool {
	var x, y, z btcec.FieldVal
	x.Set(&p.X).Normalize()
	y.Set(&p.Y).Normalize()
	z.Set(&p.Z).Normalize()
	return z.IsZero() || (x.IsZero() && y.IsZero())
}

// BindTaprootAddress confirms that the multi_a leaf, under the internal key
// and parity of controlBlock, is the single leaf of the taproot output
// behind address on net, and returns the decoded address.
//
// The leaf must pass ParseMultiATemplate (else ErrTemplateInvalid). The
// control block must be exactly 33 bytes with leaf version 0xc0, its internal
// key valid, and its parity bit the parity of the output key; the address
// must be exactly the standard encoding of that output key on net (lowercase
// bech32m with this network's prefix). Everything else is
// ErrAddressMismatch. No error text carries the address, leaf or control
// block.
func BindTaprootAddress(address string, leafScript, controlBlock []byte, net *chaincfg.Params) (btcutil.Address, error) {
	if net == nil {
		return nil, errors.New("multisig: no network parameters given")
	}
	if _, err := ParseMultiATemplate(leafScript); err != nil {
		return nil, err
	}
	if len(controlBlock) != controlBlockLen {
		return nil, fmt.Errorf("%w: the control block is %d bytes; a single leaf has 33", ErrAddressMismatch, len(controlBlock))
	}
	if controlBlock[0]&leafVersionMask != tapLeafVersion {
		return nil, fmt.Errorf("%w: the control block's leaf version is not 0xc0", ErrAddressMismatch)
	}
	c, err := commitLeaf(controlBlock[1:], tapLeafHash(leafScript))
	if err != nil {
		return nil, fmt.Errorf("%w: the control block's internal key gives no taproot output", ErrAddressMismatch)
	}
	if controlBlock[0] != c.ControlBlock[0] {
		return nil, fmt.Errorf("%w: the control block's parity bit is not the output key's", ErrAddressMismatch)
	}
	want, err := btcutil.NewAddressTaproot(c.OutputKey, net)
	if err != nil {
		return nil, fmt.Errorf("%w: no taproot address on %s", ErrAddressMismatch, net.Name)
	}
	if address != want.EncodeAddress() {
		return nil, fmt.Errorf("%w (as %s on %s)", ErrAddressMismatch, P2TR, net.Name)
	}
	return want, nil
}

// parseStrictSchnorr accepts a partial signature for a multi_a leaf only in
// the two forms BIP-322 and this package allow, and returns it with the hash
// type it names:
//
//   - 64 bytes: SIGHASH_DEFAULT (0x00);
//   - 65 bytes ending in 0x01: SIGHASH_ALL.
//
// and, in both, r (the first 32 bytes, big-endian) below the field prime and
// s (the next 32) below the curve order, as BIP-340 requires.
//
// Both ranges are checked here before the signature is handed to btcec:
// schnorr.ParseSignature checks r but reduces s modulo the curve order
// without saying so (btcec v2.3.5, schnorr/signature.go), so a signature
// with s + n in place of s would otherwise verify. The engine accepts other
// hash types (NONE, SINGLE, ANYONECANPAY); BIP-322 requires SIGHASH_ALL or,
// for taproot, SIGHASH_DEFAULT, so this is stricter on that byte only.
func parseStrictSchnorr(sig []byte) (*schnorr.Signature, txscript.SigHashType, error) {
	var hashType txscript.SigHashType
	switch {
	case len(sig) == schnorrSigLen:
		hashType = txscript.SigHashDefault
	case len(sig) == schnorrSigLen+1 && sig[schnorrSigLen] == byte(txscript.SigHashAll):
		hashType = txscript.SigHashAll
	case len(sig) == schnorrSigLen+1:
		return nil, 0, fmt.Errorf("%w: sighash type %#x; only SIGHASH_DEFAULT (64 bytes) and SIGHASH_ALL (0x01) are accepted",
			ErrSignatureNotStrict, sig[schnorrSigLen])
	default:
		return nil, 0, fmt.Errorf("%w: a Schnorr signature is 64 or 65 bytes, not %d", ErrSignatureNotStrict, len(sig))
	}
	var r btcec.FieldVal
	if overflow := r.SetByteSlice(sig[0:32]); overflow {
		return nil, 0, fmt.Errorf("%w: r is not below the field prime", ErrSignatureNotStrict)
	}
	var s btcec.ModNScalar
	if overflow := s.SetByteSlice(sig[32:64]); overflow {
		return nil, 0, fmt.Errorf("%w: s is not below the curve order", ErrSignatureNotStrict)
	}
	parsed, err := schnorr.ParseSignature(sig[:schnorrSigLen])
	if err != nil {
		// Not reached after the two checks above; not wrapped, as elsewhere.
		return nil, 0, fmt.Errorf("%w: not a BIP-340 signature", ErrSignatureNotStrict)
	}
	return parsed, hashType, nil
}

// tapscriptSigHash is the BIP-341/342 digest a leaf key signs for input 0 of
// tx with hashType: no annex, no OP_CODESEPARATOR, key version 0. pkScript
// is the taproot scriptPubKey to_sign spends (value 0).
func tapscriptSigHash(leafScript, pkScript []byte, tx *wire.MsgTx, hashType txscript.SigHashType) ([]byte, error) {
	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, 0)
	return txscript.CalcTapscriptSignaturehash(txscript.NewTxSigHashes(tx, fetcher), hashType, tx, 0, fetcher,
		txscript.NewBaseTapLeaf(leafScript))
}

// setTaprootSpend writes the script-path satisfaction into in: one slot per
// leaf key in reverse script order (the signature of a key in pick, an empty
// item for the others), the leaf and the control block; the scriptSig is
// empty.
//
// The slots are reversed because the last witness item is on top of the
// stack, and the first key of the leaf (OP_CHECKSIG) consumes the top item:
// witness position j belongs to key n-1-j.
func setTaprootSpend(in *wire.TxIn, n int, leafScript, controlBlock []byte, pick []int, sigs map[int][]byte) {
	chosen := make(map[int]bool, len(pick))
	for _, i := range pick {
		chosen[i] = true
	}
	w := make(wire.TxWitness, 0, n+2)
	for i := n - 1; i >= 0; i-- {
		if chosen[i] {
			w = append(w, append([]byte(nil), sigs[i]...))
		} else {
			w = append(w, []byte{})
		}
	}
	w = append(w, append([]byte(nil), leafScript...), append([]byte(nil), controlBlock...))
	in.Witness = w
	in.SignatureScript = nil
}

// splitTaprootSpend reads a script-path spend of a single multi_a leaf, in
// this order (VerifyFull relies on it):
//
//  1. the scriptSig is empty;
//  2. there are at least three witness items (a key-path spend has one);
//  3. the last item is not an annex (starts with 0x50);
//  4. the last item, the control block, is exactly 33 bytes (a deeper tree
//     has a longer one);
//  5. its leaf version is 0xc0;
//  6. its internal key is a valid x-only key;
//  7. the item before it, the leaf, passes ParseMultiATemplate (its error);
//  8. the items before the leaf are exactly one slot per leaf key.
//
// Everything but step 7 is ErrMalformedSignature. The template is returned
// whenever it parsed, so that the caller can report M and N.
func splitTaprootSpend(in *wire.TxIn) (tmpl *MultiATemplate, leaf, controlBlock []byte, slots [][]byte, err error) {
	if len(in.SignatureScript) != 0 {
		return nil, nil, nil, nil, fmt.Errorf("%w: a P2TR input has an empty scriptSig", ErrMalformedSignature)
	}
	w := in.Witness
	if len(w) < 3 {
		return nil, nil, nil, nil, fmt.Errorf("%w: expected the signature slots, the leaf and the control block (a script-path spend)", ErrMalformedSignature)
	}
	last := w[len(w)-1]
	if len(last) > 0 && last[0] == txscript.TaprootAnnexTag {
		return nil, nil, nil, nil, fmt.Errorf("%w: the witness carries an annex", ErrMalformedSignature)
	}
	if len(last) != controlBlockLen {
		return nil, nil, nil, nil, fmt.Errorf("%w: the control block is %d bytes; only a single leaf (33 bytes) is accepted", ErrMalformedSignature, len(last))
	}
	if last[0]&leafVersionMask != tapLeafVersion {
		return nil, nil, nil, nil, fmt.Errorf("%w: the leaf version is not 0xc0", ErrMalformedSignature)
	}
	if _, err := schnorr.ParsePubKey(last[1:controlBlockLen]); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: the control block's internal key is not a valid x-only public key", ErrMalformedSignature)
	}
	leaf = w[len(w)-2]
	tmpl, err = ParseMultiATemplate(leaf)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(w) != tmpl.N()+2 {
		return tmpl, nil, nil, nil, fmt.Errorf("%w: %d signature slots for a leaf of %d keys", ErrMalformedSignature, len(w)-2, tmpl.N())
	}
	return tmpl, leaf, last, w[:len(w)-2], nil
}

// verifyTaprootSpend is VerifyFull from the P2TR address on: tx has the shape
// BIP-322 fixes and spends the to_spend of the message and address. The
// order of the checks is fixed (see splitTaprootSpend for step 3):
//
//  4. the leaf and control block commit to the address (BindTaprootAddress);
//  5. every non-empty slot is a strict Schnorr signature (parseStrictSchnorr),
//     and there are exactly m of them;
//  6. each verifies, under the key of its slot and the digest of its own
//     hash type, against tx;
//  7. the script engine accepts the spend;
//  8. last, the refusals that mean "valid otherwise": the 6a00 output and
//     time locks.
func verifyTaprootSpend(res FullResult, address string, tx *wire.MsgTx, pkScript []byte, trezorOutput bool,
	net *chaincfg.Params, engine func(pkScript []byte, tx *wire.MsgTx) error) (FullResult, error) {
	res.ScriptType = P2TR
	in := tx.TxIn[0]

	// 3. The script-path spend of one multi_a leaf.
	tmpl, leaf, controlBlock, slots, err := splitTaprootSpend(in)
	if tmpl != nil {
		res.M, res.N = tmpl.M, tmpl.N()
	}
	if err != nil {
		return res, err
	}
	n := tmpl.N()

	// 4. The leaf and the control block are the address's.
	if _, err := BindTaprootAddress(address, leaf, controlBlock, net); err != nil {
		return res, err
	}

	// 5. The signatures' format, then their number.
	parsed := make([]*schnorr.Signature, n)
	hashTypes := make([]txscript.SigHashType, n)
	count := 0
	for j, s := range slots {
		if len(s) == 0 {
			continue
		}
		p, ht, err := parseStrictSchnorr(s)
		if err != nil {
			return res, fmt.Errorf("signature slot %d: %w", j, err)
		}
		k := n - 1 - j
		parsed[k], hashTypes[k] = p, ht
		count++
	}
	if count < tmpl.M {
		return res, fmt.Errorf("%w: %d of %d", ErrNotEnoughSignatures, count, tmpl.M)
	}
	if count > tmpl.M {
		return res, fmt.Errorf("%w: %d signatures for a %d-of-%d leaf", ErrMalformedSignature, count, tmpl.M, n)
	}

	// 6. Each signature against its own key and the digest of its own hash
	// type, in key order, to report which keys signed and to give a typed
	// error before the engine runs.
	digests := make(map[txscript.SigHashType][]byte, 2)
	for k := 0; k < n; k++ {
		if parsed[k] == nil {
			continue
		}
		d, ok := digests[hashTypes[k]]
		if !ok {
			if d, err = tapscriptSigHash(leaf, pkScript, tx, hashTypes[k]); err != nil {
				return res, fmt.Errorf("multisig: digest: %w", err)
			}
			digests[hashTypes[k]] = d
		}
		if parsed[k].Verify(d, tmpl.pubKeys[k]) {
			res.KeyIndices = append(res.KeyIndices, k)
		}
	}
	res.ValidSignatures = len(res.KeyIndices)
	if res.ValidSignatures < tmpl.M {
		return res, fmt.Errorf("%w: %d of %d signatures verify in their slots", ErrSignatureInvalid, res.ValidSignatures, tmpl.M)
	}

	// 7. The script engine.
	if err := engine(pkScript, tx); err != nil {
		return res, fmt.Errorf("%w: refused by the script engine (%s)", ErrSignatureInvalid, failureReason(err))
	}

	// 8. Refusals that are left for last so they mean "valid otherwise".
	if trezorOutput {
		return res, ErrTrezorVariant
	}
	if tx.LockTime != 0 || in.Sequence != 0 {
		return res, fmt.Errorf("%w: nLockTime %d, nSequence %d", ErrTimeLockNotAllowed, tx.LockTime, in.Sequence)
	}
	return res, nil
}
