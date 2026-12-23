package cli

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"koinvote/check"
	"koinvote/internal/pkg/replytext"
)

// usageText is spec §2.8.6 with --preimage-file (spec 2.6) after
// --answer-file. Run without flags the tool asks for three inputs, and
// --answer asks for the fourth: the first paragraph says so, and --answer
// has its entry before the two files that give the fourth input instead.
// No line is wider than 80 columns: an entry's words go on over the lines
// under it, in the column the entries start in.
const usageText = `Usage: verify-reply [flags]

Checks the Bitcoin signature of a Koinvote reply. Run it without flags and
paste what it asks for: the Bitcoin address, the plaintext and the signature.
To check the answer too, add --answer.

Flags:
  --signature-file <file>   read the signature from a text file instead of
                            pasting it
  --answer                  also check the answer: ask for the answer text,
                            or for a second-format plaintext the SHA-256
                            preimage line
  --answer-file <file>      read the answer text from a text file (for answers
                            with line breaks)
  --preimage-file <file>    read the SHA-256 preimage line from a file,
                            byte for byte
  --receipt <file>          check a receipt file you downloaded,
                            and the reply signature in it
  --receipt-pubkey <key>    with --receipt: the server's public key (Base64)
                            to use instead of the built-in list
  --version                 print the version and exit
`

// narrowNote follows the first verdict on a terminal narrower than 80
// columns (spec 6.7 item 2), word for word, when the verdict is repeated as
// the last line; narrowNoteOnce when it is not (report.print).
const (
	narrowNote     = "Note: this window is narrower than 80 columns, so long lines wrap. The first and the last line are the result."
	narrowNoteOnce = "Note: this window is narrower than 80 columns, so long lines wrap. The first line is the result."
)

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
	namePreimage  = "SHA-256 preimage"
)

// The prompts (spec §2.8.1). The fourth question is asked on a terminal only
// with --answer, and must then be answered as the other three are: its
// prompt is its name, as theirs are.
const (
	promptAddress   = nameAddress + ": "
	promptPlaintext = namePlaintext + ": "
	promptSignature = nameSignature + ": "
	promptAnswer    = nameAnswer + ": "
	promptPreimage  = namePreimage + ": "
)

// resultLine is one line under the verdict, marked where it is made with how
// it may be laid out on a terminal. own is set for a line of the tool's own
// words, made whole: on a terminal whose width is known it is broken at its
// spaces (layout.breakOwn). It is unset for the lines layout.wrap and
// layout.fit make, which hold text that came in or stand above it: they are
// printed as those two laid them out, so that no text that came in is moved
// to the start of a row or broken anew.
type resultLine struct {
	text string
	own  bool
}

// ownLines marks lines of the tool's own words.
func ownLines(texts ...string) []resultLine {
	ls := make([]resultLine, len(texts))
	for i, s := range texts {
		ls[i] = resultLine{text: s, own: true}
	}
	return ls
}

// laidOutLines marks the lines layout.wrap or layout.fit made.
func laidOutLines(rows []string) []resultLine {
	ls := make([]resultLine, len(rows))
	for i, s := range rows {
		ls[i] = resultLine{text: s}
	}
	return ls
}

// report collects the outcome of each check made and the lines that go
// under the verdict, in the order of spec §2.8.2.
type report struct {
	outcomes []check.Outcome
	lines    []resultLine
}

func (r *report) add(o check.Outcome, lines ...resultLine) {
	r.outcomes = append(r.outcomes, o)
	r.lines = append(r.lines, lines...)
}

// note adds lines that carry no outcome of their own (AN-SKIP, N-FMT).
func (r *report) note(lines ...resultLine) {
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
//
// The verdict is written again as the last line (spec 6.1 item 2), after
// everything else: whatever text that came in the lines between hold, and
// however a terminal scrolls them, the line left at the bottom of the screen
// is the tool's verdict. It is written once, as the first line, only when
// everything the user sees on the screen was laid out by the tool for a
// width it knows, and is the tool's own words: the tool is used by hand
// (byHand: stdin is a terminal); the result goes to a terminal whose width
// is known (l.ownCols above 0), and so do the prompts and the echo
// (errLayout.ownCols above 0: on stderr of no known width the echo is laid
// out for 80 columns, and a narrower window folds it); and every line of
// the result is the tool's own (none was made where values are laid out).
// If any of these does not hold, it is written again.
//
// On a terminal narrower than 80 columns (l.narrow) a fixed note follows the
// first verdict (spec 6.7 item 2): there the terminal folds the long lines,
// and the reader is told where the result is: in the first and the last
// line, or in the first only.
//
// The lines of the tool's own words, the note among them, are laid out for
// the terminal by l.breakOwn; the others are written as they were made. The
// verdict is short and is never broken.
func (r *report) print(w io.Writer, colour bool, l, errLayout layout, byHand bool) int {
	text, c, code := verdict(r.outcomes)
	if colour {
		text = c + text + ansiReset
	}
	again := !byHand || l.ownCols <= 0 || errLayout.ownCols <= 0
	for _, line := range r.lines {
		again = again || !line.own
	}
	var b strings.Builder
	b.WriteString(text)
	b.WriteByte('\n')
	lines := r.lines
	if l.narrow {
		note := narrowNote
		if !again {
			note = narrowNoteOnce
		}
		lines = append(ownLines(note), lines...)
	}
	for _, line := range lines {
		rows := []string{line.text}
		if line.own {
			rows = l.breakOwn(line.text)
		}
		for _, row := range rows {
			b.WriteString(row)
			b.WriteByte('\n')
		}
	}
	if again {
		b.WriteString(text)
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

// receiptLines is the receipt's line. The version, algorithm and key ID of
// R-VER, R-ALG and R-KID come from the file, which anyone can write: they
// are shown and laid out as any text that came in (quote, fitShown). The
// key ID of R-OK is one of the built-in table's, and the other lines name
// nothing from the file: they are the tool's own.
func receiptLines(res check.ReceiptResult, l layout) []resultLine {
	r := res.Receipt
	switch res.Class {
	case check.ReceiptOK:
		if res.UsedOverride {
			return ownLines("Receipt: the server signature is valid (key given with --receipt-pubkey).")
		}
		return ownLines("Receipt: the server signature is valid (key " + r.KID + ").")
	case check.ReceiptBadSignature:
		return ownLines("Receipt: the server signature is NOT valid.")
	case check.ReceiptFieldsDiffer:
		return ownLines("Receipt: the receipt's fields differ from what the server signed (first difference: " + res.FirstDifference + ").")
	case check.ReceiptNotReceipt:
		return ownLines("Receipt: this is not a Koinvote receipt file (" + res.Reason + ").")
	case check.ReceiptBadVersion:
		return laidOutLines(l.fit("Receipt: unsupported receipt version ", quote(r.Version), "; update this tool (git pull) and build it again."))
	case check.ReceiptBadAlg:
		return laidOutLines(l.fit("Receipt: unsupported signature algorithm ", quote(r.Alg), "."))
	case check.ReceiptUnknownKID:
		return laidOutLines(l.fit("Receipt: unknown key ID ", quote(r.KID), ". Copy that key from the Koinvote verification page and run again with --receipt-pubkey <key>."))
	}
	return ownLines("Receipt: this is not a Koinvote receipt file.")
}

// maxReceiptValueRunes is the most characters of a receipt's version,
// algorithm or key ID shown (answer v2 spec 6.1 item 5).
const maxReceiptValueRunes = 64

// quote shows a value read from a receipt file, which anyone can write: its
// first 64 characters, written as shownValue writes the question's values,
// and "…" after the closing quote when there were more. A value Koinvote
// writes is short and plain, and is shown as it is. A crafted one can send
// no escape sequence to the terminal, and cannot be long enough or hold
// enough spaces to push a line of its own to the start of a row.
func quote(s string) string {
	if utf8.RuneCountInString(s) <= maxReceiptValueRunes {
		return shownValue(s)
	}
	n := 0
	for i := range s {
		if n == maxReceiptValueRunes {
			return shownValue(s[:i]) + "…"
		}
		n++
	}
	return shownValue(s)
}

// --- signature lines ------------------------------------------------------------

// signatureLines is the signature's line, and its Detail: the line is the
// tool's own, the Detail laid out as any text that came in.
func signatureLines(r check.SignatureResult, l layout) []resultLine {
	var lines []string
	switch r.Class {
	case check.ClassOK:
		if r.Multisig {
			s := "s"
			if r.ValidSigs == 1 {
				s = ""
			}
			return ownLines(fmt.Sprintf("Signature: valid. This address is a %d-of-%d multisig; the signature contains %d valid signature%s over exactly this plaintext.", r.M, r.N, r.ValidSigs, s))
		}
		return ownLines("Signature: valid. It was made with this address's key over exactly this plaintext (" + r.Format + ").")
	case check.ClassSingleTooLong:
		return ownLines("Signature: NOT valid. It is longer than any signature Koinvote accepts.")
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
	out := ownLines(lines...)
	if r.Err != nil {
		// The error text is the copied verifiers'; the single-signature
		// one names the address given and the address the signature's key
		// makes (spec 6.6 rule two, place 5). Every Detail goes the one way
		// text that came in goes, whether it holds any or not.
		out = append(out, laidOutLines(l.wrap("  Detail: ", shownValue(r.Err.Error())))...)
	}
	return out
}

// --- input problem lines --------------------------------------------------------

func missingLine(name string) string { return name + ": missing." }

func tooLongLine(name string) string {
	return fmt.Sprintf("%s: longer than %d bytes.", name, maxLineBytes)
}

// cannotReadLines is head and the os package's error. The error names the
// file, which was given on the command line: it is shown as any text that
// came in (spec 6.6 rule two, place 6).
func cannotReadLines(head string, err error, l layout) []resultLine {
	return laidOutLines(l.fit(head, shownValue(err.Error()), ""))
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

func preimageTooLongLine(nbytes int) string {
	return fmt.Sprintf("SHA-256 preimage: too long (%d bytes were read). Save it in a text file and run again with --preimage-file <file>.", nbytes)
}

func addressLine(p check.AddressProblem) string {
	if p == check.AddressNotCanonical {
		return "Bitcoin address: write it exactly as shown on the reply (a bc1 address in lowercase)."
	}
	return "Bitcoin address: this is not a Bitcoin mainnet address."
}

// --- plaintext and preimage lines (spec 2.4) --------------------------------------

// plaintextLines say which format a Koinvote reply plaintext is in, and what
// its account part asks for.
func plaintextLines(p check.Plaintext) []string {
	lines := []string{"Plaintext: a Koinvote reply in the first format: it names the answer by the answer's own SHA-256."}
	if p.Format == 2 {
		lines = []string{"Plaintext: a Koinvote reply in the second format: it names the answer together with the question it answers."}
	}
	switch p.Account {
	case "login":
		lines = append(lines, "  It also asks to log in with this address (account:login).")
	case "bind":
		lines = append(lines, "  It also asks to add this address to the signer's account (account:bind).")
	}
	return lines
}

// AN2-FORM.
func preimageFormLine(reason string) string {
	return "Answer: the preimage is NOT in the form Koinvote writes (" + reason + ")."
}

// AN2-NO and its hints. The second hint is spec 2.3's: on a terminal 0x7F is
// the delete key, so a line holding U+007F cannot be pasted as it is, and
// nothing tells such a line from one copied wrongly.
func preimageNoLines(got, named [32]byte) []string {
	return []string{
		"Answer: does NOT match. The SHA-256 of the preimage is " + hex.EncodeToString(got[:]) + "; the plaintext names " + hex.EncodeToString(named[:]) + ".",
		"  Copy the line with the copy button on the reply's plaintext page, not by selecting it.",
		"  If the line holds unusual characters, save it in a text file and run again with --preimage-file <file>.",
	}
}

// AN2-OK and the question as signed, for the reader to compare with the
// event page: the tool does not connect to the site, so this is the only way
// to tell the question is that event's.
//
// Each value is shown as the line writes it, in quotes and with its escapes
// kept (shownValue), each field on lines of its own. The title, description and options
// are written by the event's creator: shown unescaped, a description holding
// line breaks and `answer: "..."` would put a line that looks like the
// answer above the real one.
//
// The question is shown only when the reply's signature (and the receipt,
// in receipt mode) verified (spec 6.1 item 1): otherwise notShown says
// which did not, in one fixed line under the AN2-OK line. A question shown under a
// signature that does not bind it would be text of anyone's choosing.
//
// Each value goes through wrapShown: one that takes more than 60 columns is
// broken by the tool, so that no row of an 80-column terminal starts with
// the value's own text. The lines of the values, " (option N)" after the
// answer's included, are laid out there and nowhere else; the lines around
// them are the tool's own.
func preimageOKLines(r check.PreimageResult, notShown string, l layout) []resultLine {
	lines := ownLines("Answer: matches. The SHA-256 of the preimage (" + hex.EncodeToString(r.SHA256[:]) + ") is the one in the plaintext.")
	if notShown != "" {
		return append(lines, ownLines("  The question and answer are not shown: "+notShown)...)
	}
	q := r.Question
	lines = append(lines, ownLines("  Question, as signed:")...)
	var values []string
	values = append(values, l.wrap("    title: ", shownValue(q.Title))...)
	values = append(values, l.wrap("    description: ", shownValue(q.Description))...)
	values = append(values, l.wrap("    type: ", shownValue(q.Type))...)
	which := 0
	for i, o := range q.Options {
		values = append(values, l.wrap(fmt.Sprintf("    option %d: ", i+1), shownValue(o))...)
		if o == r.Answer && which == 0 {
			which = i + 1
		}
	}
	values = append(values, l.wrap("    answer: ", shownValue(r.Answer))...)
	// The options are distinct (CheckCanonicalLine), so the number names
	// the one option the answer is, even when two look the same. It goes
	// after the answer's last line, or on a continuation line of its own
	// when the line would be wider than 80 columns with it (spec 6.6).
	if q.Type == replytext.TypeSingle && which > 0 {
		n := fmt.Sprintf("(option %d)", which)
		if last := values[len(values)-1]; displayWidth(last+" "+n) <= l.lineCols {
			values[len(values)-1] = last + " " + n
		} else {
			values = append(values, continuationPrefix+n)
		}
	}
	lines = append(lines, laidOutLines(values)...)
	return append(lines, ownLines("  Compare these with the event page: this tool does not connect to the site.")...)
}

// shownValue writes s as the line writes a string (answer v2 spec 3.2): in
// double quotes, with " and \ escaped, U+0008, U+0009, U+000A, U+000C and
// U+000D as \b \t \n \f \r, and the rest of U+0000 to U+001F as \u00xx.
// Nothing is unescaped, so no value can start a new line of output or close
// its quotes early.
//
// Then, for the eye only, these are written as \u{X}, in upper-case hex
// without leading zeros (spec 2.4, 6.1 item 4); the hash is of the line's
// own bytes:
//   - each character hiddenRune names, wherever it is;
//   - U+0020 at the start or the end of the value, or next to another
//     U+0020: a run of spaces is how a value is made to fill a terminal row
//     and push its own text to the start of the next, and one at either end
//     cannot be seen. A single space between two other characters is left
//     as it is, so that ordinary text reads as it is written;
//   - a combining mark (Mn, Me, Mc) that starts the value, which would
//     otherwise be drawn over the tool's own opening quote.
//
// A \ in the value is written \\, so a value that spells out "\u{202E}"
// shows as "\\u{202E}" and cannot pass for one. Characters that only look
// like a quote, such as U+02BA, are left as they are: with the question
// shown only after the signature verified, the values broken by the tool and
// the verdict repeated last, they can make no line of their own.
//
// The values come from a line CheckCanonicalLine accepted, or from a receipt
// read by encoding/json, so they are valid UTF-8; a byte that is not would
// be written as \x{XX}.
func shownValue(s string) string {
	const hexDigits = "0123456789abcdef"
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x{%02X}`, s[i])
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte(hexDigits[r>>4])
			b.WriteByte(hexDigits[r&0xf])
		case hiddenRune(r),
			r == ' ' && (i == 0 || i+size == len(s) || s[i-1] == ' ' || s[i+size] == ' '),
			i == 0 && isMark(r):
			fmt.Fprintf(&b, `\u{%X}`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	b.WriteByte('"')
	return b.String()
}

// hiddenRune reports whether r is written \u{X} wherever it is in a value
// (spec 2.4, 6.1 item 4): characters that cannot be seen, that look like
// nothing or like a space, or that reorder or join the text around them.
// They are the C1 controls and DEL, the soft hyphen, the bidirectional
// marks, embeddings, overrides and isolates, the zero-width characters, the
// line and paragraph separators, the byte order mark, the interlinear
// annotation characters, U+2800 (a braille pattern of no dots), U+1D159 (a
// musical notehead drawn as nothing) and U+FFFC (the object replacement
// character, drawn as a box or as nothing), every space
// separator but U+0020 (Zs), every character of the categories Cf (format),
// Zl, Zp, Co (private use) and Cn (unassigned, which noncharacters such as
// U+FFFE are too), and the Other_Default_Ignorable_Code_Point and
// Variation_Selector characters (the Hangul fillers, U+034F, the variation
// selectors).
//
// The same list decides what the line editor echoes as "?" (spec 6.2).
func hiddenRune(r rune) bool {
	switch {
	case r >= 0x7f && r <= 0x9f, r == 0xad, r == 0x61c, r == 0x180e,
		r >= 0x200b && r <= 0x200f, r >= 0x2028 && r <= 0x202e,
		r >= 0x2060 && r <= 0x2069, r == 0xfeff, r >= 0xfff9 && r <= 0xfffb,
		r == 0x2800, r == 0x1d159, r == 0xfffc:
		return true
	case r != ' ' && unicode.Is(unicode.Zs, r):
		return true
	}
	return unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cn,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// isMark reports whether r is a combining mark, drawn over the character
// before it.
func isMark(r rune) bool { return unicode.In(r, unicode.Mn, unicode.Me, unicode.Mc) }
