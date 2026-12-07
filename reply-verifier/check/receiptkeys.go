package check

import (
	"crypto/ed25519"
	"encoding/base64"
)

// BuiltinReceiptKeys are the receipt public keys koinvote.com publishes at
// GET https://koinvote.com/api/v1/receipt/pub-keys and on its verification
// page, by kid. The README lists the same table, and a test holds the two
// together.
//
// Fetched from that address on 2026-12-07, when it listed these two keys,
// both active (the backend has no way to retire a key). kvpub_2 has signed
// the production receipts since 2026-02-12; kvpub_1 signed them on
// 2026-02-11 and 2026-02-12 only. The test site publishes its own list, which
// is not this one, so a test-site receipt is checked with --receipt-pubkey.
var BuiltinReceiptKeys = map[string]ed25519.PublicKey{
	"kvpub_1": mustKey("ED/kBYrzVcJp07jrGCMvRMvgSeJjdgidkiLF1TWVMyo="),
	"kvpub_2": mustKey("zpZeJrbkCI41aIbFIKJqHjg1Hs4jgMNaA9W2wHQPXSs="),
}

func mustKey(b64 string) ed25519.PublicKey {
	k, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(k) != ed25519.PublicKeySize {
		panic("check: built-in receipt key " + b64 + " is not Base64 of 32 bytes")
	}
	return ed25519.PublicKey(k)
}
