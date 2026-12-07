package multisig

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// FullResult describes a verified full signature.
type FullResult struct {
	ScriptType ScriptType
	// M and N: the script requires M signatures from N keys.
	M, N int
	// ValidSignatures counts the signatures that verify, matched to keys in
	// order as OP_CHECKMULTISIG matches them (for P2TR: each under the key of
	// its slot).
	ValidSignatures int
	// KeyIndices are the script positions of the keys that signed, in
	// ascending order.
	KeyIndices []int
	// TxVersion is the to_sign nVersion, 0 or 2.
	TxVersion int32
}

// VerifyFull verifies a BIP-322 full signature ("ful" + base64 of the signed
// to_sign) by an m-of-n multisig address over message.
//
// On top of BIP-322 it requires: a P2WSH, P2SH-P2WSH or P2SH address whose
// script passes ParseTemplate; exactly m non-empty signatures, each strict
// DER, low S and SIGHASH_ALL, after the empty CHECKMULTISIG dummy; every push
// minimally encoded; nLockTime and nSequence 0. Only then does it run the
// script engine with the standard verification flags.
//
// For a P2TR address it requires a script-path spend of a single multi_a
// leaf: an empty scriptSig and the witness [slot(n-1), ..., slot(0), leaf,
// control block] with a 33-byte control block of leaf version 0xc0, no annex,
// and exactly m non-empty slots, each a strict Schnorr signature
// (parseStrictSchnorr) by the key of its slot; the order of these checks is
// verifyTaprootSpend's.
//
// When the error is ErrTrezorVariant or ErrTimeLockNotAllowed, everything
// else verified, script engine included; the result is filled in. For other
// errors the result holds what was learned before the failure (M and N once
// the script parsed) and must not be taken as a verification.
//
// Both to_sign versions BIP-322 allows, 0 and 2, verify. A caller checking a
// full signature it did not assemble itself, against a request issued for one
// version, must also compare FullResult.TxVersion with that version;
// (*Request).VerifyFull does.
//
// It bounds its own work on untrusted input: the string is at most
// MaxFullSignatureLength characters, the address at most maxAddressLength,
// and the transaction's structure is walked without allocating before it is
// decoded. A 15-of-15 still costs a few milliseconds of signature checks, so
// an endpoint that lets outsiders call it must also be rate-limited.
func VerifyFull(address, message, fullSig string, net *chaincfg.Params) (FullResult, error) {
	return verifyFull(address, message, fullSig, net, runEngine)
}

// verifyFull is VerifyFull with the script engine as a parameter, so a test
// can stand in for an engine that refuses a spend every earlier check
// accepted. No known input gets that far and is refused by the real engine:
// the checks before it are its equal for a template. It stays as the last
// word.
func verifyFull(address, message, fullSig string, net *chaincfg.Params, engine func(pkScript []byte, tx *wire.MsgTx) error) (FullResult, error) {
	var res FullResult
	if net == nil {
		return res, fmt.Errorf("multisig: no network parameters given")
	}
	tx, err := decodeFull(fullSig)
	if err != nil {
		return res, err
	}
	addr, err := decodeAddress(address, net)
	if err != nil {
		return res, err
	}
	pkScript, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrUnsupportedScriptType, err)
	}

	// The shape BIP-322 fixes: one input spending to_spend:0, one output of
	// value 0, version 0 or 2.
	if len(tx.TxIn) != 1 || len(tx.TxOut) != 1 {
		return res, fmt.Errorf("%w: to_sign must have exactly one input and one output", ErrMalformedSignature)
	}
	in, out := tx.TxIn[0], tx.TxOut[0]
	toSpendID := buildToSpend(message, pkScript).TxHash()
	if in.PreviousOutPoint.Hash != toSpendID || in.PreviousOutPoint.Index != 0 {
		return res, fmt.Errorf("%w: to_sign does not spend the to_spend of this message and address", ErrSignatureInvalid)
	}
	if tx.Version != 0 && tx.Version != 2 {
		return res, fmt.Errorf("%w: to_sign version %d, must be 0 or 2", ErrMalformedSignature, tx.Version)
	}
	res.TxVersion = tx.Version
	if out.Value != 0 {
		return res, fmt.Errorf("%w: to_sign output value must be 0", ErrMalformedSignature)
	}
	trezorOutput := bytes.Equal(out.PkScript, outputTrezor.pkScript())
	if !trezorOutput && !bytes.Equal(out.PkScript, outputStandard.pkScript()) {
		return res, fmt.Errorf("%w: to_sign output must be OP_RETURN", ErrMalformedSignature)
	}

	if _, ok := addr.(*btcutil.AddressTaproot); ok {
		return verifyTaprootSpend(res, address, tx, pkScript, trezorOutput, net, engine)
	}

	scriptType, script, sigs, err := splitSpend(addr, in)
	if err != nil {
		return res, err
	}
	res.ScriptType = scriptType

	// Nothing reaches the script engine unless it is a plain template.
	tmpl, err := ParseTemplate(script)
	if err != nil {
		return res, err
	}
	res.M, res.N = tmpl.M, tmpl.N()
	if _, err := BindAddress(address, scriptType, script, net); err != nil {
		return res, err
	}
	switch scriptType {
	case P2SHP2WSH:
		if !bytes.Equal(in.SignatureScript, nestedScriptSig(script)) {
			return res, fmt.Errorf("%w: a P2SH-P2WSH scriptSig must be exactly the push of the witness program", ErrMalformedSignature)
		}
	case P2SH:
		// Every push minimally encoded, in the one form Assemble writes.
		if want, err := p2shScriptSig(sigs, script); err != nil || !bytes.Equal(want, in.SignatureScript) {
			return res, fmt.Errorf("%w: scriptSig pushes are not minimally encoded", ErrMalformedSignature)
		}
	}
	if len(sigs) < tmpl.M {
		return res, fmt.Errorf("%w: %d of %d", ErrNotEnoughSignatures, len(sigs), tmpl.M)
	}
	if len(sigs) > tmpl.M {
		return res, fmt.Errorf("%w: %d signatures for a %d-of-%d script", ErrMalformedSignature, len(sigs), tmpl.M, tmpl.N())
	}
	parsed := make([]*ecdsa.Signature, len(sigs))
	for i, s := range sigs {
		if parsed[i], err = parseStrictSignature(s); err != nil {
			return res, fmt.Errorf("signature %d: %w", i, err)
		}
	}

	// Match signatures to keys the way OP_CHECKMULTISIG does, to report which
	// keys signed and to give a typed error before the engine runs.
	digest, err := sigHash(scriptType, script, pkScript, tx)
	if err != nil {
		return res, err
	}
	k := 0
	for _, s := range parsed {
		for k < tmpl.N() && !s.Verify(digest, tmpl.pubKeys[k]) {
			k++
		}
		if k == tmpl.N() {
			break
		}
		res.KeyIndices = append(res.KeyIndices, k)
		k++
	}
	res.ValidSignatures = len(res.KeyIndices)
	if res.ValidSignatures < tmpl.M {
		return res, fmt.Errorf("%w: %d of %d signatures verify in script order", ErrSignatureInvalid, res.ValidSignatures, tmpl.M)
	}

	if err := engine(pkScript, tx); err != nil {
		return res, fmt.Errorf("%w: refused by the script engine (%s)", ErrSignatureInvalid, failureReason(err))
	}

	// Refusals that are left for last so they mean "valid otherwise".
	if trezorOutput {
		return res, ErrTrezorVariant
	}
	if tx.LockTime != 0 || in.Sequence != 0 {
		return res, fmt.Errorf("%w: nLockTime %d, nSequence %d", ErrTimeLockNotAllowed, tx.LockTime, in.Sequence)
	}
	return res, nil
}

// decodeFull reads "ful" + base64 of a transaction in standard serialization,
// with nothing left over and nothing non-canonical.
func decodeFull(fullSig string) (*wire.MsgTx, error) {
	if len(fullSig) > MaxFullSignatureLength {
		return nil, fmt.Errorf("%w: longer than %d characters", ErrMalformedSignature, MaxFullSignatureLength)
	}
	if !strings.HasPrefix(fullSig, FullPrefix) {
		return nil, fmt.Errorf("%w: not a BIP-322 full (%q) signature", ErrMalformedSignature, FullPrefix)
	}
	body := fullSig[len(FullPrefix):]
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("%w: base64: %v", ErrMalformedSignature, err)
	}
	// One string form only. Go's decoder skips CR and LF anywhere in the
	// input, even in strict mode, and the lenient one also ignores non-zero
	// padding bits; re-encoding and comparing refuses every such variant.
	if base64.StdEncoding.EncodeToString(raw) != body {
		return nil, fmt.Errorf("%w: base64 is not in its standard form (padded, no line breaks, zero padding bits)", ErrMalformedSignature)
	}
	if err := prescanToSign(raw); err != nil {
		return nil, err
	}
	var tx wire.MsgTx
	rd := bytes.NewReader(raw)
	if err := tx.Deserialize(rd); err != nil {
		return nil, fmt.Errorf("%w: transaction: %v", ErrMalformedSignature, err)
	}
	// prescanToSign has already refused trailing bytes, and btcd refuses
	// every non-canonical encoding found so far (non-minimal counts, a
	// segwit marker with no witness). These two checks are kept so that the
	// one-string-form rule does not depend on either.
	if rd.Len() != 0 {
		return nil, fmt.Errorf("%w: %d bytes after the transaction", ErrMalformedSignature, rd.Len())
	}
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil || !bytes.Equal(buf.Bytes(), raw) {
		return nil, fmt.Errorf("%w: transaction is not in standard serialization", ErrMalformedSignature)
	}
	return &tx, nil
}

// maxAddressLength is the longest address decodeAddress reads: the bech32
// limit (BIP-173), well over a regtest P2WSH address (64). Base58 decoding
// takes time quadratic in the length (a 1 MiB string took 5-10 s).
const maxAddressLength = 90

// decodeAddress accepts a P2WSH, P2SH or P2TR address of net in its standard
// spelling.
func decodeAddress(address string, net *chaincfg.Params) (btcutil.Address, error) {
	if len(address) > maxAddressLength {
		return nil, fmt.Errorf("%w: address is longer than %d characters", ErrAddressMismatch, maxAddressLength)
	}
	addr, err := btcutil.DecodeAddress(address, net)
	if err != nil {
		return nil, fmt.Errorf("%w: address does not decode", ErrAddressMismatch)
	}
	// DecodeAddress does not check the network of a bech32 address.
	if !addr.IsForNet(net) || addr.EncodeAddress() != address {
		return nil, fmt.Errorf("%w: address is not a standard %s address", ErrAddressMismatch, net.Name)
	}
	switch addr.(type) {
	case *btcutil.AddressWitnessScriptHash, *btcutil.AddressScriptHash, *btcutil.AddressTaproot:
		return addr, nil
	default:
		return nil, fmt.Errorf("%w: only P2WSH, P2SH and P2TR addresses carry a multisig script", ErrUnsupportedScriptType)
	}
}

// maxWitnessItems bounds the witness items prescanToSign lets through: the
// most any OP_CHECKMULTISIG spend can have (the dummy, 20 signatures and the
// script). A template allows 17, and so does a P2TR spend (15 slots, the leaf
// and the control block); the margin lets ParseTemplate or
// ParseMultiATemplate, not this scan, report a script with too many keys.
const maxWitnessItems = txscript.MaxPubKeysPerMultiSig + 2

// prescanToSign walks a serialized to_sign without allocating: version, an
// optional segwit marker and flag, exactly one input and one output, at most
// maxWitnessItems witness items, the lock time and nothing after it, with
// every declared count and length within the bytes that remain.
//
// btcd's MsgTx.Deserialize allocates from declared counts before anything
// checks them: a 15-character "ful" string made it allocate 81 MiB, 71
// characters 142 MiB. Nothing that fails this reaches it.
func prescanToSign(raw []byte) error {
	rd := bytes.NewReader(raw)
	fail := func(what string) error {
		return fmt.Errorf("%w: %s", ErrMalformedSignature, what)
	}
	skip := func(n uint64) bool {
		if n > uint64(rd.Len()) {
			return false
		}
		_, err := rd.Seek(int64(n), io.SeekCurrent)
		return err == nil
	}
	varInt := func() (uint64, bool) {
		v, err := wire.ReadVarInt(rd, 0)
		return v, err == nil
	}
	skipVarBytes := func() bool {
		n, ok := varInt()
		return ok && skip(n)
	}

	if !skip(4) {
		return fail("to_sign is cut short")
	}
	segwit := len(raw) > 4 && raw[4] == 0x00
	if segwit {
		if len(raw) < 6 || raw[5] != 0x01 {
			return fail("unknown segwit flag")
		}
		skip(2)
	}
	if n, ok := varInt(); !ok || n != 1 {
		return fail("to_sign must have exactly one input")
	}
	if !skip(32+4) || !skipVarBytes() || !skip(4) {
		return fail("to_sign input is cut short")
	}
	if n, ok := varInt(); !ok || n != 1 {
		return fail("to_sign must have exactly one output")
	}
	if !skip(8) || !skipVarBytes() {
		return fail("to_sign output is cut short")
	}
	if segwit {
		items, ok := varInt()
		if !ok || items > maxWitnessItems {
			return fail("too many witness items")
		}
		for i := uint64(0); i < items; i++ {
			if !skipVarBytes() {
				return fail("witness is cut short")
			}
		}
	}
	if !skip(4) {
		return fail("to_sign lock time is cut short")
	}
	if rd.Len() != 0 {
		return fail("bytes after the transaction")
	}
	return nil
}

// splitSpend takes the script and the signatures out of the input, and the
// script type from the address and where the data is. A P2SH input with a
// witness is P2SH-P2WSH. The exact form of a P2SH or P2SH-P2WSH scriptSig is
// checked by VerifyFull once the script has passed ParseTemplate, so that a
// script that is not a template is reported as such.
func splitSpend(addr btcutil.Address, in *wire.TxIn) (ScriptType, []byte, [][]byte, error) {
	switch addr.(type) {
	case *btcutil.AddressWitnessScriptHash:
		if len(in.SignatureScript) != 0 {
			return "", nil, nil, fmt.Errorf("%w: a P2WSH input has an empty scriptSig", ErrMalformedSignature)
		}
		script, sigs, err := splitItems(in.Witness)
		return P2WSH, script, sigs, err
	case *btcutil.AddressScriptHash:
		if len(in.Witness) > 0 {
			script, sigs, err := splitItems(in.Witness)
			return P2SHP2WSH, script, sigs, err
		}
		items, err := scriptSigPushes(in.SignatureScript)
		if err != nil {
			return "", nil, nil, err
		}
		script, sigs, err := splitItems(items)
		return P2SH, script, sigs, err
	default:
		return "", nil, nil, ErrUnsupportedScriptType
	}
}

// splitItems reads [dummy, sig..., script]: the empty dummy OP_CHECKMULTISIG
// pops, the signatures, and the script last.
func splitItems(items [][]byte) ([]byte, [][]byte, error) {
	if len(items) < 2 {
		return nil, nil, fmt.Errorf("%w: expected the CHECKMULTISIG dummy, the signatures and the script", ErrMalformedSignature)
	}
	if len(items[0]) != 0 {
		return nil, nil, fmt.Errorf("%w: the CHECKMULTISIG dummy must be empty", ErrMalformedSignature)
	}
	sigs := items[1 : len(items)-1]
	for i, s := range sigs {
		if len(s) == 0 {
			return nil, nil, fmt.Errorf("%w: signature %d is empty", ErrMalformedSignature, i)
		}
	}
	return items[len(items)-1], sigs, nil
}

// scriptSigPushes returns the data of a scriptSig made only of pushes.
func scriptSigPushes(scriptSig []byte) ([][]byte, error) {
	var items [][]byte
	tok := txscript.MakeScriptTokenizer(0, scriptSig)
	for tok.Next() {
		op := tok.Opcode()
		if op != txscript.OP_0 && (op < txscript.OP_DATA_1 || op > txscript.OP_PUSHDATA4) {
			return nil, fmt.Errorf("%w: scriptSig may contain only pushes", ErrMalformedSignature)
		}
		items = append(items, tok.Data())
	}
	if err := tok.Err(); err != nil {
		return nil, fmt.Errorf("%w: scriptSig: %v", ErrMalformedSignature, err)
	}
	return items, nil
}
