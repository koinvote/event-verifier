package multisig

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
)

// AddressFromScript returns the address a multisig template has when wrapped
// as scriptType on net. The script must pass ParseTemplate.
func AddressFromScript(scriptType ScriptType, script []byte, net *chaincfg.Params) (btcutil.Address, error) {
	if net == nil {
		return nil, errors.New("multisig: no network parameters given")
	}
	if _, err := ParseTemplate(script); err != nil {
		return nil, err
	}
	switch scriptType {
	case P2WSH:
		h := sha256.Sum256(script)
		return btcutil.NewAddressWitnessScriptHash(h[:], net)
	case P2SHP2WSH:
		return btcutil.NewAddressScriptHash(witnessProgram(script), net)
	case P2SH:
		// ParseTemplate caps the script at MaxTemplateSize (513 bytes), so it
		// fits the 520-byte redeem script push.
		return btcutil.NewAddressScriptHash(script, net)
	default:
		return nil, ErrUnsupportedScriptType
	}
}

// BindAddress confirms that the template script, wrapped as scriptType, is the
// script behind address on net, and returns the decoded address.
//
// The address must be written exactly as the network encodes it: a bech32
// address in lowercase, the prefix of this network. Anything else is refused
// with ErrAddressMismatch, as is a script that hashes to another address.
func BindAddress(address string, scriptType ScriptType, script []byte, net *chaincfg.Params) (btcutil.Address, error) {
	want, err := AddressFromScript(scriptType, script, net)
	if err != nil {
		return nil, err
	}
	if address != want.EncodeAddress() {
		// No address or script in the text: callers may log errors, and the
		// multisig flow keeps addresses out of logs.
		return nil, fmt.Errorf("%w (as %s on %s)", ErrAddressMismatch, scriptType, net.Name)
	}
	return want, nil
}

// witnessProgram is the version 0 witness program of a P2WSH script:
// OP_0 OP_DATA_32 SHA-256(script). Nested in P2SH, it is the redeem script.
func witnessProgram(script []byte) []byte {
	h := sha256.Sum256(script)
	p := make([]byte, 0, 2+sha256.Size)
	p = append(p, txscript.OP_0, txscript.OP_DATA_32)
	return append(p, h[:]...)
}

// nestedScriptSig is the only scriptSig a P2SH-P2WSH spend may carry: one push
// of the witness program.
func nestedScriptSig(script []byte) []byte {
	p := witnessProgram(script)
	return append([]byte{byte(len(p))}, p...)
}
