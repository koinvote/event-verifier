// Package check holds reply-verifier's verification rules as plain
// functions: the address pre-check, the routing of a signature to the
// backend's multisig or single-signature verifier and the classification of
// their results, the reply plaintext and its answer hash, and receipts.
//
// The signature checks themselves are the Koinvote backend's code, copied
// byte for byte under internal/pkg; this package only decides which of them
// to call and names the outcome. It reads no input, prints nothing and never
// touches the network.
package check

// Outcome is what one check found.
type Outcome int

const (
	// Valid: checked and correct.
	Valid Outcome = iota
	// NotValid: checked and wrong.
	NotValid
	// CouldNotCheck: the input does not allow a check.
	CouldNotCheck
)
