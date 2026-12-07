package check

import (
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
)

// AddressProblem is what CheckAddress found wrong with an address, if
// anything.
type AddressProblem int

const (
	// AddressOK: a mainnet address in its standard spelling.
	AddressOK AddressProblem = iota
	// AddressNotMainnet: empty, too long, not an address, or not mainnet.
	AddressNotMainnet
	// AddressNotCanonical: a mainnet address written in another spelling
	// than its standard one (a bech32 address in capitals).
	AddressNotCanonical
)

// maxAddressBytes is the backend's limit on btc_address (binding:"max=100"
// in internal/api/request/reply_request.go).
const maxAddressBytes = 100

// CheckAddress is the backend's view of a reply address: at most 100 bytes,
// a mainnet address, and written exactly as it re-encodes
// (requireCanonicalAddress, internal/service/address_canonical.go). It does
// not trim: s is checked as given. The address type is not checked here; the
// signature verifiers refuse the types they do not accept.
func CheckAddress(s string) AddressProblem {
	if s == "" || len(s) > maxAddressBytes {
		return AddressNotMainnet
	}
	addr, err := btcutil.DecodeAddress(s, &chaincfg.MainNetParams)
	if err != nil || !addr.IsForNet(&chaincfg.MainNetParams) {
		return AddressNotMainnet
	}
	if addr.EncodeAddress() != s {
		return AddressNotCanonical
	}
	return AddressOK
}
