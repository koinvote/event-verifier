package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"koinvote/check"
)

// usageText is spec §2.8.6, word for word.
const usageText = `Usage: verify-reply [flags]

Checks the Bitcoin signature of a Koinvote reply. Run it without flags and
paste what it asks for: the Bitcoin address, the plaintext, the signature and,
optionally, the answer text.

Flags:
  --signature-file <file>   read the signature from a text file instead of pasting it
  --answer-file <file>      read the answer text from a text file (for answers with line breaks)
  --receipt <file>          check a receipt file you downloaded, and the reply signature in it
  --receipt-pubkey <key>    with --receipt: the server's public key (Base64) to use
                            instead of the built-in list
  --version                 print the version and exit
`

// The verdict lines and their colours (bold, as event-verifier's: the weight
// carries when a remapped palette loses the hue).
const (
	verdictPassed   = "Verification passed."
	verdictFailed   = "Verification failed."
	verdictCouldNot = "Could not verify."

	ansiBoldGreen  = "\033[1;32m"
	ansiBoldRed    = "\033[1;31m"
	ansiBoldYellow = "\033[1;33m"
	ansiReset      = "\033[0m"
)

// Question names, used in their prompts and in the lines about their input.
const (
	nameAddress   = "Bitcoin address"
	namePlaintext = "Plaintext"
	nameSignature = "Signature"
	nameAnswer    = "Answer text"
)

// The prompts (spec §2.8.1).
const (
	promptAddress   = nameAddress + ": "
	promptPlaintext = namePlaintext + ": "
	promptSignature = nameSignature + ": "
	promptAnswer    = "Answer text (optional, press Enter to skip): "
)

// report collects the outcome of each check made and the lines that go
// under the verdict, in the order of spec §2.8.2.
type report struct {
	outcomes []check.Outcome
	lines    []string
}

func (r *report) add(o check.Outcome, lines ...string) {
	r.outcomes = append(r.outcomes, o)
	r.lines = append(r.lines, lines...)
}

// note adds lines that carry no outcome of their own (AN-SKIP, N-FMT).
func (r *report) note(lines ...string) {
	r.lines = append(r.lines, lines...)
}

// verdict is spec §2.9: any NotValid fails, then any CouldNotCheck, and only
// all Valid passes.
func verdict(outcomes []check.Outcome) (text, colour string, code int) {
	couldNot := false
	for _, o := range outcomes {
		switch o {
		case check.NotValid:
			return verdictFailed, ansiBoldRed, exitFailed
		case check.CouldNotCheck:
			couldNot = true
		}
	}
	if couldNot || len(outcomes) == 0 {
		return verdictCouldNot, ansiBoldYellow, exitCouldNot
	}
	return verdictPassed, ansiBoldGreen, exitPassed
}

// print writes the verdict and the lines to w, all at once, and returns the
// exit status. Only the verdict is coloured, and only on a terminal.
func (r *report) print(w io.Writer, colour bool) int {
	text, c, code := verdict(r.outcomes)
	var b strings.Builder
	if colour {
		b.WriteString(c + text + ansiReset)
	} else {
		b.WriteString(text)
	}
	b.WriteByte('\n')
	for _, l := range r.lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	_, _ = io.WriteString(w, b.String())
	return code
}

// isCharDevice is event-verifier's test for colour: stdout is a file and a
// character device.
func isCharDevice(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// --- receipt lines ------------------------------------------------------------

func receiptLine(res check.ReceiptResult) string {
	r := res.Receipt
	switch res.Class {
	case check.ReceiptOK:
		if res.UsedOverride {
			return "Receipt: the server signature is valid (key given with --receipt-pubkey)."
		}
		return "Receipt: the server signature is valid (key " + r.KID + ")."
	case check.ReceiptBadSignature:
		return "Receipt: the server signature is NOT valid."
	case check.ReceiptFieldsDiffer:
		return "Receipt: the receipt's fields differ from what the server signed (first difference: " + res.FirstDifference + ")."
	case check.ReceiptNotReceipt:
		return "Receipt: this is not a Koinvote receipt file (" + res.Reason + ")."
	case check.ReceiptBadVersion:
		return "Receipt: unsupported receipt version " + quote(r.Version) + "; update this tool (git pull) and build it again."
	case check.ReceiptBadAlg:
		return "Receipt: unsupported signature algorithm " + quote(r.Alg) + "."
	case check.ReceiptUnknownKID:
		return "Receipt: unknown key ID " + quote(r.KID) + ". Copy that key from the Koinvote verification page and run again with --receipt-pubkey <key>."
	}
	return "Receipt: this is not a Koinvote receipt file."
}

// quote puts a value read from a receipt file between double quotes. A value
// with nothing but printable characters (every value Koinvote writes) is
// shown as it is; control characters, quotes and backslashes are escaped as
// in Go, so a crafted file cannot send escape sequences to the terminal that
// redraw or recolour the verdict.
func quote(s string) string {
	return strconv.Quote(s)
}

// displayable shows a value read from a file on the terminal: control and
// formatting characters (escape sequences, bidirectional overrides) and
// invalid UTF-8 are escaped as in Go; everything else is shown as it is.
func displayable(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// --- signature lines ------------------------------------------------------------

func signatureLines(r check.SignatureResult) []string {
	var lines []string
	switch r.Class {
	case check.ClassOK:
		if r.Multisig {
			s := "s"
			if r.ValidSigs == 1 {
				s = ""
			}
			return []string{fmt.Sprintf("Signature: valid. This address is a %d-of-%d multisig; the signature contains %d valid signature%s over exactly this plaintext.", r.M, r.N, r.ValidSigs, s)}
		}
		return []string{"Signature: valid. It was made with this address's key over exactly this plaintext (" + r.Format + ")."}
	case check.ClassSingleTooLong:
		return []string{"Signature: NOT valid. It is longer than any signature Koinvote accepts."}
	case check.ClassSingleMismatch:
		lines = []string{"Signature: NOT valid. It was made with another address, or over different text."}
	case check.ClassSingleInvalid:
		lines = []string{"Signature: NOT valid."}
	case check.ClassMultisigTrezor:
		lines = []string{"Signature: NOT valid. It was made over the non-standard form that Trezor signs (OP_RETURN OP_0); Koinvote does not accept it."}
	case check.ClassMultisigTimeLock:
		lines = []string{"Signature: NOT valid. It sets a time lock (nLockTime or nSequence); Koinvote does not accept time locks."}
	case check.ClassMultisigUnsupported:
		lines = []string{`Signature: NOT valid. A "ful" signature is accepted only from a multisig address: bc1q... with 62 characters, bc1p..., or 3...`}
	case check.ClassMultisigAddress:
		lines = []string{"Signature: NOT valid. The multisig script inside it does not belong to this address."}
	case check.ClassMultisigTemplate:
		lines = []string{"Signature: NOT valid. The script inside it is not a standard m-of-n multisig (1 <= m <= n <= 15, compressed keys, or x-only keys for bc1p, no repeats)."}
	case check.ClassMultisigNotEnough:
		lines = []string{fmt.Sprintf("Signature: NOT valid. It does not contain the %d signatures this %d-of-%d multisig requires.", r.M, r.M, r.N)}
	case check.ClassMultisigNotStrict:
		lines = []string{"Signature: NOT valid. A signature inside it is not in the strict form Koinvote accepts (strict DER, low S, SIGHASH_ALL; for bc1p, 64 bytes, or 65 ending in SIGHASH_ALL)."}
	case check.ClassMultisigInvalid:
		lines = []string{"Signature: NOT valid. It was not made over this plaintext for this address (it may belong to another reply)."}
	case check.ClassMultisigMalformed:
		lines = []string{
			"Signature: NOT valid. It cannot be read as a BIP-322 full signature.",
			"  If you pasted it, it may have been cut off. Save it in a text file and run: ./verify-reply --signature-file <file>",
		}
	default: // check.ClassMultisigOther
		lines = []string{"Signature: NOT valid."}
	}
	if r.Err != nil {
		lines = append(lines, "  Detail: "+r.Err.Error())
	}
	return lines
}

// --- input problem lines --------------------------------------------------------

func missingLine(name string) string { return name + ": missing." }

func tooLongLine(name string) string {
	return fmt.Sprintf("%s: longer than %d bytes.", name, maxLineBytes)
}

func unreadableLine(name string, err error) string {
	return name + ": cannot read the input: " + err.Error()
}

func signatureCutLine(k int) string {
	return fmt.Sprintf("Signature: too long or cut off (%d characters were read). Save it in a text file and run: ./verify-reply --signature-file <file>", k)
}

func plaintextCutLine(k int) string {
	return fmt.Sprintf("Plaintext: too long or cut off (%d characters were read).", k)
}

func answerCutLine(k int) string {
	return fmt.Sprintf("Answer text: too long or cut off (%d characters were read). Save it in a text file and run again with --answer-file <file>.", k)
}

func addressLine(p check.AddressProblem) string {
	if p == check.AddressNotCanonical {
		return "Bitcoin address: write it exactly as shown on the reply (a bc1 address in lowercase)."
	}
	return "Bitcoin address: this is not a Bitcoin mainnet address."
}
