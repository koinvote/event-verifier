package multisig

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// RequestParams is what a multisig reply request is signed over.
type RequestParams struct {
	// Address is the multisig address replying, in its standard spelling.
	Address string
	// ScriptType says how Script is wrapped in Address.
	ScriptType ScriptType
	// Script is the m-of-n template (witness script or redeem script), or
	// for P2TR the multi_a leaf.
	Script []byte
	// ControlBlock is P2TR only: the 33-byte control block of the leaf. It
	// must be empty for the other types.
	ControlBlock []byte
	// Message is the reply plaintext the co-signers sign.
	Message string
	// TxVersion is the to_sign nVersion, 0 or 2. Services pass the version
	// stored with the request, not the current configuration: the version is
	// signed, so changing the configuration must neither strand requests
	// already being signed nor make them accept the other version.
	TxVersion int32
	// Net is the Bitcoin network of Address.
	Net *chaincfg.Params
}

// Request is one plaintext to be signed by the keys of one multisig address:
// the BIP-322 to_sign transaction and the digest every key signs. Build it
// with NewRequest; it is immutable and safe for concurrent use.
type Request struct {
	// template is the OP_CHECKMULTISIG template (P2WSH, P2SH-P2WSH, P2SH);
	// tapTemplate the multi_a leaf (P2TR). Exactly one is set.
	template    *Template
	tapTemplate *MultiATemplate
	scriptType  ScriptType
	script      []byte
	// controlBlock is the P2TR control block, kept to compare with the one
	// a full signature carries; nil for the other types.
	controlBlock []byte
	address      btcutil.Address
	message      string
	net          *chaincfg.Params
	pkScript     []byte
	toSign       *wire.MsgTx
	// digest is the SIGHASH_ALL digest; for P2TR the SIGHASH_DEFAULT (0x00)
	// digest 64-byte signatures sign.
	digest []byte
	// trezorDigest is the digest of the 6a00 to_sign, only to recognize a
	// Trezor signature and refuse it with ErrTrezorVariant.
	trezorDigest []byte
	// digestAll and trezorDigestAll are P2TR only: the SIGHASH_ALL (0x01)
	// digests 65-byte signatures sign.
	digestAll       []byte
	trezorDigestAll []byte
}

// NewRequest checks that p.Script is a multisig template that hashes to
// p.Address and prepares the BIP-322 transactions for p.Message.
//
// For P2TR, p.Script must be a multi_a leaf (ErrTemplateInvalid) and
// p.ControlBlock the control block under which that single leaf commits to
// p.Address, parity included (BindTaprootAddress; ErrAddressMismatch). The
// other types take no control block (ErrAddressMismatch).
func NewRequest(p RequestParams) (*Request, error) {
	if p.TxVersion != 0 && p.TxVersion != 2 {
		return nil, fmt.Errorf("multisig: to_sign version must be 0 or 2, got %d", p.TxVersion)
	}
	if !p.ScriptType.valid() {
		return nil, ErrUnsupportedScriptType
	}
	if p.ScriptType == P2TR {
		return newTaprootRequest(p)
	}
	tmpl, err := ParseTemplate(p.Script)
	if err != nil {
		return nil, err
	}
	if len(p.ControlBlock) != 0 {
		return nil, fmt.Errorf("%w: only a p2tr address has a control block", ErrAddressMismatch)
	}
	addr, err := BindAddress(p.Address, p.ScriptType, p.Script, p.Net)
	if err != nil {
		return nil, err
	}
	pkScript, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return nil, fmt.Errorf("multisig: output script: %w", err)
	}
	toSpendID := buildToSpend(p.Message, pkScript).TxHash()
	toSign := buildToSign(toSpendID, p.TxVersion, outputStandard)
	digest, err := sigHash(p.ScriptType, p.Script, pkScript, toSign)
	if err != nil {
		return nil, fmt.Errorf("multisig: digest: %w", err)
	}
	trezorDigest, err := sigHash(p.ScriptType, p.Script, pkScript, buildToSign(toSpendID, p.TxVersion, outputTrezor))
	if err != nil {
		return nil, fmt.Errorf("multisig: digest: %w", err)
	}

	return &Request{
		template:     tmpl,
		scriptType:   p.ScriptType,
		script:       append([]byte(nil), p.Script...),
		address:      addr,
		message:      p.Message,
		net:          p.Net,
		pkScript:     pkScript,
		toSign:       toSign,
		digest:       digest,
		trezorDigest: trezorDigest,
	}, nil
}

// newTaprootRequest is NewRequest for P2TR: the leaf, then the control
// block and the address, then the four digests (standard and 6a00 to_sign,
// each under SIGHASH_DEFAULT and SIGHASH_ALL).
func newTaprootRequest(p RequestParams) (*Request, error) {
	tmpl, err := ParseMultiATemplate(p.Script)
	if err != nil {
		return nil, err
	}
	addr, err := BindTaprootAddress(p.Address, p.Script, p.ControlBlock, p.Net)
	if err != nil {
		return nil, err
	}
	pkScript, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return nil, fmt.Errorf("multisig: output script: %w", err)
	}
	toSpendID := buildToSpend(p.Message, pkScript).TxHash()
	toSign := buildToSign(toSpendID, p.TxVersion, outputStandard)
	trezor := buildToSign(toSpendID, p.TxVersion, outputTrezor)
	var d [4][]byte
	for i, c := range []struct {
		tx *wire.MsgTx
		ht txscript.SigHashType
	}{{toSign, txscript.SigHashDefault}, {toSign, txscript.SigHashAll}, {trezor, txscript.SigHashDefault}, {trezor, txscript.SigHashAll}} {
		if d[i], err = tapscriptSigHash(p.Script, pkScript, c.tx, c.ht); err != nil {
			return nil, fmt.Errorf("multisig: digest: %w", err)
		}
	}
	return &Request{
		tapTemplate:     tmpl,
		scriptType:      P2TR,
		script:          append([]byte(nil), p.Script...),
		controlBlock:    append([]byte(nil), p.ControlBlock...),
		address:         addr,
		message:         p.Message,
		net:             p.Net,
		pkScript:        pkScript,
		toSign:          toSign,
		digest:          d[0],
		digestAll:       d[1],
		trezorDigest:    d[2],
		trezorDigestAll: d[3],
	}, nil
}

// M is the number of signatures required.
func (r *Request) M() int {
	if r.tapTemplate != nil {
		return r.tapTemplate.M
	}
	return r.template.M
}

// N is the number of keys in the script.
func (r *Request) N() int {
	if r.tapTemplate != nil {
		return r.tapTemplate.N()
	}
	return r.template.N()
}

// Keys returns the script's public keys in script order: compressed, or for
// P2TR the leaf's 32-byte x-only keys.
func (r *Request) Keys() [][]byte {
	var keys [][]byte
	if r.tapTemplate != nil {
		keys = r.tapTemplate.Keys
	} else {
		keys = r.template.Keys
	}
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = append([]byte(nil), k...)
	}
	return out
}

// TxVersion is the to_sign nVersion.
func (r *Request) TxVersion() int32 { return r.toSign.Version }

// SigHash returns the SIGHASH_ALL digest each key signs; for P2TR the
// SIGHASH_DEFAULT (hash type 0x00) digest of the standard to_sign, the one a
// 64-byte signature signs.
func (r *Request) SigHash() []byte { return append([]byte(nil), r.digest...) }

// CheckPartialSignature checks one co-signer's signature before it is stored,
// and returns the position of pubKey in the script.
//
// It accepts exactly what the script engine will accept at submit time
// (parseStrictSignature): strict DER, low S, SIGHASH_ALL, at most 73 bytes,
// by one of the script's keys, valid over this request's own digest. A
// signature made for any other plaintext, address, script type or to_sign
// version fails with ErrSignatureInvalid. One that verifies only against the
// 6a00 to_sign Trezor signs fails with ErrTrezorVariant.
//
// For P2TR, pubKey is a leaf key's 32-byte x-only key (the compressed form
// is not a signer) and sig a strict Schnorr signature (parseStrictSchnorr):
// 64 bytes over the SIGHASH_DEFAULT digest, or 65 ending in 0x01 over the
// SIGHASH_ALL digest. The checks come in the same order.
func (r *Request) CheckPartialSignature(pubKey, sig []byte) (int, error) {
	if r.tapTemplate != nil {
		return r.checkTaprootSignature(pubKey, sig)
	}
	idx, ok := r.template.KeyIndex(pubKey)
	if !ok {
		return 0, ErrKeyNotInScript
	}
	parsed, err := parseStrictSignature(sig)
	if err != nil {
		return 0, err
	}
	if parsed.Verify(r.digest, r.template.pubKeys[idx]) {
		return idx, nil
	}
	if parsed.Verify(r.trezorDigest, r.template.pubKeys[idx]) {
		return 0, ErrTrezorVariant
	}
	return 0, ErrSignatureInvalid
}

// checkTaprootSignature is CheckPartialSignature for P2TR.
func (r *Request) checkTaprootSignature(xOnly, sig []byte) (int, error) {
	idx, ok := r.tapTemplate.KeyIndex(xOnly)
	if !ok {
		return 0, ErrKeyNotInScript
	}
	parsed, hashType, err := parseStrictSchnorr(sig)
	if err != nil {
		return 0, err
	}
	standard, trezor := r.taprootDigests(hashType)
	key := r.tapTemplate.pubKeys[idx]
	if parsed.Verify(standard, key) {
		return idx, nil
	}
	if parsed.Verify(trezor, key) {
		return 0, ErrTrezorVariant
	}
	return 0, ErrSignatureInvalid
}

// taprootDigests returns the standard and the 6a00 digest of a P2TR request
// under a hash type parseStrictSchnorr accepted.
func (r *Request) taprootDigests(hashType txscript.SigHashType) (standard, trezor []byte) {
	if hashType == txscript.SigHashAll {
		return r.digestAll, r.trezorDigestAll
	}
	return r.digest, r.trezorDigest
}

// checkByIndex is CheckPartialSignature for a signature already stored under
// a key index.
func (r *Request) checkByIndex(idx int, sig []byte) error {
	if idx < 0 || idx >= r.N() {
		return ErrKeyNotInScript
	}
	if r.tapTemplate != nil {
		parsed, hashType, err := parseStrictSchnorr(sig)
		if err != nil {
			return err
		}
		if standard, _ := r.taprootDigests(hashType); !parsed.Verify(standard, r.tapTemplate.pubKeys[idx]) {
			return ErrSignatureInvalid
		}
		return nil
	}
	parsed, err := parseStrictSignature(sig)
	if err != nil {
		return err
	}
	if !parsed.Verify(r.digest, r.template.pubKeys[idx]) {
		return ErrSignatureInvalid
	}
	return nil
}

// Assemble builds the full signature from validated partial signatures, keyed
// by their position in the script. It uses the m signatures of the lowest key
// indices, puts them in script order after the OP_CHECKMULTISIG dummy (for
// P2TR: in their slots, see setTaprootSpend), and verifies the result with
// (*Request).VerifyFull, script engine included. It returns the "ful..."
// string.
func (r *Request) Assemble(sigs map[int][]byte) (string, error) {
	idx := sortedIndices(sigs)
	for _, i := range idx {
		if i < 0 || i >= r.N() {
			return "", fmt.Errorf("%w: key index %d", ErrKeyNotInScript, i)
		}
	}
	if len(idx) < r.M() {
		return "", fmt.Errorf("%w: %d of %d", ErrNotEnoughSignatures, len(idx), r.M())
	}
	tx, err := r.spend(idx[:r.M()], sigs)
	if err != nil {
		return "", err
	}
	return r.finish(tx)
}

// Assembled is what AssembleAnyCombination produced.
type Assembled struct {
	// Full is the "ful..." signature.
	Full string
	// KeyIndices are the keys whose signatures it carries, in script order.
	KeyIndices []int
	// Tries is the number of combinations given to the script engine. More
	// than one means the engine refused signatures that had all passed
	// CheckPartialSignature: the two checks disagree, a bug to report.
	Tries int
	// Dropped are the key indices whose stored signature no longer passes
	// the upload check. Signatures are stored only after passing it, so this
	// too is a bug, or a damaged row, to report.
	Dropped []int
}

// maxCombinationTries caps the combinations AssembleAnyCombination hands to
// the script engine.
const maxCombinationTries = 500

// AssembleAnyCombination is Assemble for submit time. It checks every stored
// signature again, drops those that no longer pass, and hands combinations of
// m of the rest to the script engine until it accepts one; the winner is then
// verified in full once, with (*Request).VerifyFull. If the upload check
// matches the engine, as it should, the first combination succeeds; the
// others are the fallback, so one bad signature cannot
// block a request that has m good ones.
//
// Cost (Apple M-series): one engine run takes about 1.5-5 ms for m from 7 to
// 15. Combinations are tried in order of their highest key index, so b
// signatures the engine refuses cost at most C(m+b, b) tries: 9 for one bad
// signature in an 8-of-15, about 40 ms. After maxCombinationTries tries,
// about 2-2.5 s for an 8-of-15, it gives up with ErrCombinationLimit.
// Without the order and the cap, a 7- or 8-of-15 could take 20-37 s, all of
// it under the reply lock.
//
// On failure the error names the reason the engine gave for the first
// refusal, and the result still reports Tries and Dropped.
func (r *Request) AssembleAnyCombination(sigs map[int][]byte) (Assembled, error) {
	var out Assembled
	var valid []int
	for _, i := range sortedIndices(sigs) {
		if r.checkByIndex(i, sigs[i]) == nil {
			valid = append(valid, i)
		} else {
			out.Dropped = append(out.Dropped, i)
		}
	}
	pick, tries, err := firstAccepted(valid, r.M(), maxCombinationTries, func(pick []int) error {
		return r.engineAccepts(pick, sigs)
	})
	out.Tries = tries
	if err != nil {
		return out, err
	}
	tx, err := r.spend(pick, sigs)
	if err != nil {
		return out, err
	}
	if out.Full, err = r.finish(tx); err != nil {
		return out, err
	}
	out.KeyIndices = pick
	return out, nil
}

// firstAccepted calls try with combinations of m of candidates until one is
// accepted or limit tries have been made. It returns the accepted
// combination and the number of tries; an error names the reason of the
// first refusal.
//
// The order is co-lexicographic: every combination of the first m
// candidates, then every one that adds candidate m+1, then m+2, and so on.
// With b bad candidates among the first m+b, an all-good combination comes
// within C(m+b, b) tries.
func firstAccepted(candidates []int, m, limit int, try func(pick []int) error) ([]int, int, error) {
	n := len(candidates)
	if n < m {
		return nil, 0, fmt.Errorf("%w: %d valid of %d", ErrNotEnoughSignatures, n, m)
	}
	pos := make([]int, m)
	for i := range pos {
		pos[i] = i
	}
	pick := make([]int, m)
	var first error
	for tries := 1; ; tries++ {
		for i, p := range pos {
			pick[i] = candidates[p]
		}
		err := try(pick)
		if err == nil {
			return append([]int(nil), pick...), tries, nil
		}
		if first == nil {
			first = err
		}
		// Next combination: raise the lowest position that can move up by
		// one, and put every position below it back at the bottom.
		j := 0
		for j < m-1 && pos[j]+1 == pos[j+1] {
			j++
		}
		pos[j]++
		if pos[m-1] == n {
			return nil, tries, fmt.Errorf("%w: the script engine refused all %d combinations of %d of the %d valid signatures (first refusal: %s)",
				ErrNotEnoughSignatures, tries, m, n, failureReason(first))
		}
		for i := 0; i < j; i++ {
			pos[i] = i
		}
		if tries == limit {
			return nil, tries, fmt.Errorf("%w: %w: stopped after %d combinations (first refusal: %s)",
				ErrNotEnoughSignatures, ErrCombinationLimit, tries, failureReason(first))
		}
	}
}

// failureReason describes a refusal without the data it concerns: for a
// script engine error, only its code (some engine messages print scripts or
// signatures); otherwise this package's own fixed text.
func failureReason(err error) string {
	var se txscript.Error
	if errors.As(err, &se) {
		return se.ErrorCode.String()
	}
	return err.Error()
}

// spend returns to_sign signed with the signatures of pick (key indices in
// ascending order).
func (r *Request) spend(pick []int, sigs map[int][]byte) (*wire.MsgTx, error) {
	if r.tapTemplate != nil {
		tx := r.toSign.Copy()
		setTaprootSpend(tx.TxIn[0], r.tapTemplate.N(), r.script, r.controlBlock, pick, sigs)
		return tx, nil
	}
	ordered := make([][]byte, len(pick))
	for j, i := range pick {
		ordered[j] = sigs[i]
	}
	tx := r.toSign.Copy()
	if err := setSpend(tx.TxIn[0], r.scriptType, r.script, ordered); err != nil {
		return nil, err
	}
	return tx, nil
}

// engineAccepts runs only the script engine on the spend of pick. The
// template was checked by NewRequest and the spend is written here, so the
// shape checks of VerifyFull have nothing to add until the winner is chosen.
func (r *Request) engineAccepts(pick []int, sigs map[int][]byte) error {
	tx, err := r.spend(pick, sigs)
	if err != nil {
		return err
	}
	return runEngine(r.pkScript, tx)
}

// finish encodes a signed to_sign and verifies it in full.
func (r *Request) finish(tx *wire.MsgTx) (string, error) {
	full, err := encodeFull(tx)
	if err != nil {
		return "", err
	}
	if _, err := r.VerifyFull(full); err != nil {
		return "", err
	}
	return full, nil
}

// VerifyFull verifies fullSig as a full signature for this request: its
// address, its message and its to_sign version together. Services use it,
// rather than the package-level VerifyFull, to check a full signature against
// a stored request, building the Request from the stored row (including its
// tx_version, not the current configuration).
//
// For P2TR the witness's leaf and control block must also be this request's,
// byte for byte. Under the hash assumptions no other leaf or control block
// verifies for the address; the comparison is a second line.
func (r *Request) VerifyFull(fullSig string) (FullResult, error) {
	res, err := VerifyFull(r.address.EncodeAddress(), r.message, fullSig, r.net)
	if err != nil {
		return res, err
	}
	if res.TxVersion != r.toSign.Version {
		return res, fmt.Errorf("%w: signed with to_sign version %d, the request uses %d",
			ErrSignatureInvalid, res.TxVersion, r.toSign.Version)
	}
	if r.tapTemplate != nil {
		tx, err := decodeFull(fullSig)
		if err != nil {
			return res, err
		}
		w := tx.TxIn[0].Witness
		if len(w) < 2 || !bytes.Equal(w[len(w)-2], r.script) || !bytes.Equal(w[len(w)-1], r.controlBlock) {
			return res, fmt.Errorf("%w: the leaf or control block is not the request's", ErrSignatureInvalid)
		}
	}
	return res, nil
}

// setSpend writes the multisig satisfaction into in: the CHECKMULTISIG dummy
// (an empty item), the signatures in script order, and the script.
func setSpend(in *wire.TxIn, scriptType ScriptType, script []byte, sigs [][]byte) error {
	switch scriptType {
	case P2WSH, P2SHP2WSH:
		w := make(wire.TxWitness, 0, len(sigs)+2)
		w = append(w, nil)
		for _, s := range sigs {
			w = append(w, append([]byte(nil), s...))
		}
		in.Witness = append(w, append([]byte(nil), script...))
		in.SignatureScript = nil
		if scriptType == P2SHP2WSH {
			in.SignatureScript = nestedScriptSig(script)
		}
		return nil
	case P2SH:
		ss, err := p2shScriptSig(sigs, script)
		if err != nil {
			return err
		}
		in.SignatureScript = ss
		in.Witness = nil
		return nil
	default:
		return ErrUnsupportedScriptType
	}
}

// p2shScriptSig is OP_0 <sig>... <redeem script>, every push minimally
// encoded.
func p2shScriptSig(sigs [][]byte, script []byte) ([]byte, error) {
	b := txscript.NewScriptBuilder().AddOp(txscript.OP_0)
	for _, s := range sigs {
		if len(s) == 0 {
			return nil, fmt.Errorf("%w: empty signature", ErrMalformedSignature)
		}
		b.AddData(s)
	}
	return b.AddData(script).Script()
}

// encodeFull serializes a signed to_sign as a BIP-322 full signature.
func encodeFull(tx *wire.MsgTx) (string, error) {
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		return "", fmt.Errorf("multisig: serialize to_sign: %w", err)
	}
	return FullPrefix + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

func sortedIndices(sigs map[int][]byte) []int {
	idx := make([]int, 0, len(sigs))
	for i := range sigs {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	return idx
}
