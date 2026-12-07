package check

// Spec §7 B-25: the multisig error classification of §3.5, tested on its own.
//
// SPEC-AMBIGUITY: §3.5 names the function check.classifyMultisig(err) but not
// its result type. It is taken to be func(error) Class, with nil giving
// ClassOK (B-25: "nil → OK").

import (
	"errors"
	"fmt"
	"testing"

	"koinvote/internal/pkg/multisig"
)

// classifyOrder is §3.5, in order.
//
// SPEC-AMBIGUITY: §7 B-25 says "ten sentinel errors"; §3.5 lists nine
// sentinels and "other". The nine are tested here, "other" with errors that
// wrap none of them, including the multisig package's sentinels that §3.5
// does not list (taken literally: they fall through to "other").
var classifyOrder = []struct {
	name  string
	err   error
	class Class
}{
	{"ErrTrezorVariant", multisig.ErrTrezorVariant, ClassMultisigTrezor},
	{"ErrTimeLockNotAllowed", multisig.ErrTimeLockNotAllowed, ClassMultisigTimeLock},
	{"ErrUnsupportedScriptType", multisig.ErrUnsupportedScriptType, ClassMultisigUnsupported},
	{"ErrAddressMismatch", multisig.ErrAddressMismatch, ClassMultisigAddress},
	{"ErrTemplateInvalid", multisig.ErrTemplateInvalid, ClassMultisigTemplate},
	{"ErrNotEnoughSignatures", multisig.ErrNotEnoughSignatures, ClassMultisigNotEnough},
	{"ErrSignatureNotStrict", multisig.ErrSignatureNotStrict, ClassMultisigNotStrict},
	{"ErrSignatureInvalid", multisig.ErrSignatureInvalid, ClassMultisigInvalid},
	{"ErrMalformedSignature", multisig.ErrMalformedSignature, ClassMultisigMalformed},
}

func TestClassifyMultisigEachSentinel(t *testing.T) {
	if got := classifyMultisig(nil); got != ClassOK {
		t.Errorf("nil: %d, want ClassOK", got)
	}
	for _, c := range classifyOrder {
		if got := classifyMultisig(c.err); got != c.class {
			t.Errorf("%s bare: %d, want %d", c.name, got, c.class)
		}
		if got := classifyMultisig(fmt.Errorf("x: %w", c.err)); got != c.class {
			t.Errorf("%s wrapped: %d, want %d", c.name, got, c.class)
		}
		if got := classifyMultisig(fmt.Errorf("outer: %w", fmt.Errorf("signature 0: %w", c.err))); got != c.class {
			t.Errorf("%s wrapped twice: %d, want %d", c.name, got, c.class)
		}
	}
	// "Other": anything §3.5 does not list, including the package's other
	// sentinels when they come alone.
	for _, err := range []error{
		errors.New("other"),
		fmt.Errorf("multisig: no network parameters given"),
		multisig.ErrTooManyKeys,
		multisig.ErrKeyNotInScript,
		multisig.ErrDescriptorInvalid,
		multisig.ErrCombinationLimit,
	} {
		if got := classifyMultisig(err); got != ClassMultisigOther {
			t.Errorf("%q: %d, want ClassMultisigOther", err, got)
		}
	}
}

// The order decides when an error wraps two sentinels, whichever is wrapped
// first in the message.
func TestClassifyMultisigOrder(t *testing.T) {
	// The two cases §7 B-25 names.
	tooMany := fmt.Errorf("%w: %w: 16 keys", multisig.ErrTemplateInvalid, multisig.ErrTooManyKeys)
	if got := classifyMultisig(tooMany); got != ClassMultisigTemplate {
		t.Errorf("ErrTemplateInvalid with ErrTooManyKeys: %d, want ClassMultisigTemplate", got)
	}
	trezorAndInvalid := fmt.Errorf("%w; %w", multisig.ErrSignatureInvalid, multisig.ErrTrezorVariant)
	if got := classifyMultisig(trezorAndInvalid); got != ClassMultisigTrezor {
		t.Errorf("ErrTrezorVariant with ErrSignatureInvalid: %d, want ClassMultisigTrezor", got)
	}
	combination := fmt.Errorf("%w: %w: stopped", multisig.ErrNotEnoughSignatures, multisig.ErrCombinationLimit)
	if got := classifyMultisig(combination); got != ClassMultisigNotEnough {
		t.Errorf("ErrNotEnoughSignatures with ErrCombinationLimit: %d, want ClassMultisigNotEnough", got)
	}

	// Every pair, both ways round.
	for i, a := range classifyOrder {
		for _, b := range classifyOrder[i+1:] {
			for _, err := range []error{
				fmt.Errorf("%w: %w", a.err, b.err),
				fmt.Errorf("%w: %w", b.err, a.err),
			} {
				if got := classifyMultisig(err); got != a.class {
					t.Errorf("%s with %s (%q): %d, want %d (%s comes first in §3.5)", a.name, b.name, err, got, a.class, a.name)
				}
			}
		}
	}
}
