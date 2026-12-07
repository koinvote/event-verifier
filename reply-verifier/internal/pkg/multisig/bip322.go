package multisig

import (
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// The BIP-322 virtual transactions (BIP-322 2.1.0, "Full").
//
//	to_spend: nVersion 0, nLockTime 0, one input spending 000...000:0xFFFFFFFF
//	          with nSequence 0 and scriptSig OP_0 PUSH32[message_hash], one
//	          output of value 0 paying the address's scriptPubKey.
//	to_sign:  nVersion 0 or 2, nLockTime 0, one input spending to_spend:0 with
//	          nSequence 0, one output of value 0 with scriptPubKey OP_RETURN.
//
// message_hash is the BIP-340 tagged hash of the message bytes as they are,
// with the tag "BIP0322-signed-message".

const bip322Tag = "BIP0322-signed-message"

// toSignOutput selects the scriptPubKey of the to_sign output.
type toSignOutput int

const (
	// outputStandard is OP_RETURN (6a), the only output BIP-322 allows.
	outputStandard toSignOutput = iota
	// outputTrezor is OP_RETURN OP_0 (6a00). Trezor firmware cannot produce
	// an output without data, so it signs this transaction instead. It is
	// built only to recognize such signatures and refuse them with
	// ErrTrezorVariant; nothing accepts it.
	outputTrezor
)

func (o toSignOutput) pkScript() []byte {
	if o == outputTrezor {
		return []byte{txscript.OP_RETURN, txscript.OP_0}
	}
	return []byte{txscript.OP_RETURN}
}

// messageHash is sha256_tag("BIP0322-signed-message", message).
func messageHash(message string) chainhash.Hash {
	return *chainhash.TaggedHash([]byte(bip322Tag), []byte(message))
}

// buildToSpend returns to_spend for message and the address's scriptPubKey.
func buildToSpend(message string, pkScript []byte) *wire.MsgTx {
	h := messageHash(message)
	scriptSig := make([]byte, 0, 2+chainhash.HashSize)
	scriptSig = append(scriptSig, txscript.OP_0, txscript.OP_DATA_32)
	scriptSig = append(scriptSig, h[:]...)

	tx := wire.NewMsgTx(0)
	in := wire.NewTxIn(wire.NewOutPoint(&chainhash.Hash{}, 0xFFFFFFFF), scriptSig, nil)
	in.Sequence = 0
	tx.AddTxIn(in)
	tx.AddTxOut(wire.NewTxOut(0, append([]byte(nil), pkScript...)))
	return tx
}

// buildToSign returns the unsigned to_sign spending output 0 of the
// transaction toSpendID, with the given version and output.
func buildToSign(toSpendID chainhash.Hash, version int32, out toSignOutput) *wire.MsgTx {
	tx := wire.NewMsgTx(version)
	in := wire.NewTxIn(wire.NewOutPoint(&toSpendID, 0), nil, nil)
	in.Sequence = 0
	tx.AddTxIn(in)
	tx.AddTxOut(wire.NewTxOut(0, out.pkScript()))
	return tx
}

// sigHash is the SIGHASH_ALL digest each key signs for input 0 of toSign:
// BIP-143 with the template as witness script and an amount of 0 for P2WSH and
// P2SH-P2WSH, the legacy digest with the template as redeem script for P2SH.
// pkScript is the address's scriptPubKey (the output to_sign spends).
func sigHash(scriptType ScriptType, script, pkScript []byte, toSign *wire.MsgTx) ([]byte, error) {
	switch scriptType {
	case P2WSH, P2SHP2WSH:
		fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, 0)
		hashes := txscript.NewTxSigHashes(toSign, fetcher)
		return txscript.CalcWitnessSigHash(script, hashes, txscript.SigHashAll, toSign, 0, 0)
	case P2SH:
		// The engine removes the signatures from the script before hashing
		// (FindAndDelete). That never changes a template: its only pushes are
		// 33-byte keys starting 02/03, and a signature starts 0x30.
		return txscript.CalcSignatureHash(script, txscript.SigHashAll, toSign, 0)
	default:
		return nil, ErrUnsupportedScriptType
	}
}

// runEngine executes input 0 of toSign against pkScript with the standard
// verification flags. Those include every BIP-322 "required rule" (strict and
// low-S signatures, NULLFAIL, minimal pushes, clean stack, minimal IF) and the
// upgradeable-NOP and witness-version discouragement. Only call it on a
// transaction whose script passed ParseTemplate.
func runEngine(pkScript []byte, toSign *wire.MsgTx) error {
	fetcher := txscript.NewCannedPrevOutputFetcher(pkScript, 0)
	vm, err := txscript.NewEngine(pkScript, toSign, 0, txscript.StandardVerifyFlags, nil,
		txscript.NewTxSigHashes(toSign, fetcher), 0, fetcher)
	if err != nil {
		return err
	}
	return vm.Execute()
}
