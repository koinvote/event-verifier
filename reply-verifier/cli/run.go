// Package cli is verify-reply's command line: flags, reading the input,
// printing the result and the exit status (reply-verifier spec §2). The
// checks themselves are in package check.
package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"

	"koinvote/check"
)

// BuildInfo is what --version prints.
type BuildInfo struct {
	Version       string // main's toolVersion
	BackendCommit string // the first line of BACKEND_COMMIT
}

// Exit statuses (spec §2.9).
const (
	exitPassed    = 0
	exitFailed    = 1
	exitCouldNot  = 2
	exitUsage     = 2
	exitCancelled = 130
	exitHangUp    = 129
	exitTerm      = 143
)

// exit ends the program from the signal handler, which cannot return through
// Run while the reading is blocked on the terminal.
var exit = os.Exit

// bom is the UTF-8 byte order mark, dropped from the start of a file
// (spec §2.5).
var bom = []byte("\xef\xbb\xbf")

// Run runs verify-reply with args (without the program name) and returns
// its exit status. stdin is read in interactive mode when it is a terminal,
// and in pipe mode otherwise (spec §2.2). Prompts, echo and the receipt's
// summary go to stderr; the result goes to stdout only.
func Run(info BuildInfo, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil {
		stdin = strings.NewReader("")
	}

	// --- 1. flags -----------------------------------------------------------
	fs := flag.NewFlagSet("verify-reply", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	sigFile := fs.String("signature-file", "", "")
	answerFile := fs.String("answer-file", "", "")
	receiptFile := fs.String("receipt", "", "")
	pubKey := fs.String("receipt-pubkey", "", "")
	version := fs.Bool("version", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, usageText)
			return 0
		}
		return usageError(stderr, err.Error())
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if fs.NArg() > 0 {
		return usageError(stderr, "verify-reply: unexpected argument: "+fs.Arg(0))
	}
	if set["receipt"] && set["signature-file"] {
		return usageError(stderr, "verify-reply: --receipt and --signature-file cannot be used together.")
	}
	var override ed25519.PublicKey
	if set["receipt-pubkey"] {
		if !set["receipt"] {
			return usageError(stderr, "verify-reply: --receipt-pubkey needs --receipt.")
		}
		k, ok := parsePublicKey(*pubKey)
		if !ok {
			return usageError(stderr, "verify-reply: --receipt-pubkey: not a Base64 Ed25519 public key (32 bytes).")
		}
		override = k
	}
	if *version {
		commit := info.BackendCommit
		if len(commit) > 12 {
			commit = commit[:12]
		}
		_, _ = fmt.Fprintf(stdout, "%s (backend %s)\n", info.Version, commit)
		return 0
	}

	r := &runner{stdout: stdout, stderr: stderr, colour: isCharDevice(stdout)}

	// --- 2. the receipt -----------------------------------------------------
	if set["receipt"] {
		raw, _, err := readFile(*receiptFile, check.MaxReceiptBytes)
		if err != nil {
			return r.problem("Receipt: cannot read the file: " + err.Error())
		}
		res := check.CheckReceipt(raw, check.BuiltinReceiptKeys, override)
		switch res.Class {
		case check.ReceiptOK, check.ReceiptBadSignature, check.ReceiptFieldsDiffer:
		default:
			// The file cannot be checked; nothing else is.
			return r.problem(receiptLine(res))
		}
		r.receipt = &res
	}

	// --- 3. the files -------------------------------------------------------
	var sigFromFile string
	if set["signature-file"] {
		b, tooLarge, err := readFile(*sigFile, maxLineBytes)
		switch {
		case err != nil:
			return r.problem("Signature file: cannot read the file: " + err.Error())
		case tooLarge:
			return r.problem("Signature file: larger than 65536 bytes.")
		}
		s := strings.TrimSpace(string(bytes.TrimPrefix(b, bom)))
		switch {
		case s == "":
			return r.problem("Signature file: it is empty.")
		case hasInnerSpace(s):
			return r.problem("Signature file: it must contain only the signature, on one line.")
		}
		sigFromFile = s
	}
	var answerFromFile string
	if set["answer-file"] {
		b, tooLarge, err := readFile(*answerFile, maxLineBytes)
		switch {
		case err != nil:
			return r.problem("Answer file: cannot read the file: " + err.Error())
		case tooLarge:
			return r.problem("Answer file: larger than 65536 bytes.")
		}
		s := strings.ReplaceAll(string(bytes.TrimPrefix(b, bom)), "\r\n", "\n")
		if strings.TrimSpace(s) == "" {
			return r.problem("Answer file: it is empty.")
		}
		answerFromFile = s
	}

	// --- 4. the questions ---------------------------------------------------
	var qs []question
	if r.receipt == nil {
		qs = append(qs, qAddress, qPlaintext)
		if !set["signature-file"] {
			qs = append(qs, qSignature)
		}
	}
	if !set["answer-file"] {
		qs = append(qs, qAnswer)
	}
	in := r.read(stdin, qs)
	if in.cancelled {
		_, _ = io.WriteString(stderr, "\nCancelled.\n")
		return exitCancelled
	}
	if in.problem != "" {
		return r.problem(in.problem)
	}
	answers := map[string]typed{}
	for i, q := range qs {
		answers[q.name] = in.answers[i]
	}

	// The values checked, and which of them were typed (the cut-off rules
	// are about typed lines only; files and receipts are not cut off).
	var address, plaintext, sig string
	if r.receipt != nil {
		rc := r.receipt.Receipt
		address, plaintext, sig = rc.Addr, rc.Plaintext, rc.UserSig
	} else {
		address, plaintext = answers[nameAddress].text, answers[namePlaintext].text
		sig = sigFromFile
	}
	sigLine, sigTyped := answers[nameSignature]
	if sigTyped {
		sig = sigLine.text
	}
	answerLine, answerTyped := answers[nameAnswer]
	answer := strings.TrimSpace(answerFromFile)
	if answerTyped {
		answer = answerLine.text
	}

	// --- 6. cut off ---------------------------------------------------------
	var cut []string
	if pt, ok := answers[namePlaintext]; ok && looksCutOff(pt.runes, pt.nbytes, false, false) {
		cut = append(cut, plaintextCutLine(pt.runes))
	}
	if sigTyped && looksCutOff(sigLine.runes, sigLine.nbytes, false, false) {
		cut = append(cut, signatureCutLine(sigLine.runes))
	}
	if answerTyped && looksCutOff(answerLine.runes, answerLine.nbytes, false, false) {
		cut = append(cut, answerCutLine(answerLine.runes))
	}
	if len(cut) > 0 {
		return r.problem(cut...)
	}

	// --- 7. the address -----------------------------------------------------
	if p := check.CheckAddress(address); p != check.AddressOK {
		return r.problem(addressLine(p))
	}

	// --- 8. the signature ---------------------------------------------------
	rep := r.newReport()
	sr := check.CheckSignature(address, plaintext, sig)
	if sigTyped && in.fallback && looksCutOff(sigLine.runes, sigLine.nbytes, true, sr.Outcome() == check.Valid) {
		rep.add(check.CouldNotCheck, signatureCutLine(sigLine.runes))
	} else {
		rep.add(sr.Outcome(), signatureLines(sr)...)
	}

	// --- 9. the plaintext and the answer ------------------------------------
	pt, ptOK := check.ParsePlaintext(plaintext)
	switch {
	case answer == "":
		rep.note("Answer: not checked.")
		if !ptOK {
			rep.note("Note: the plaintext is not in the Koinvote reply format.")
		}
	case !ptOK:
		rep.add(check.CouldNotCheck, "Answer: not checked; the plaintext is not in the Koinvote reply format.")
	default:
		h, err := check.AnswerHash(pt.Kind, answer)
		named := hex.EncodeToString(pt.AnswerHash[:])
		switch {
		case err != nil: // ParsePlaintext gives only the kinds AnswerHash takes
			rep.add(check.CouldNotCheck, "Answer: not checked; the plaintext is not in the Koinvote reply format.")
		case h == pt.AnswerHash:
			rep.add(check.Valid, "Answer: matches. Its SHA-256 ("+named+") is the one in the plaintext.")
		case answerTyped && in.fallback && looksCutOff(answerLine.runes, answerLine.nbytes, true, false):
			rep.add(check.CouldNotCheck, answerCutLine(answerLine.runes))
		default:
			lines := []string{
				"Answer: does NOT match. Its SHA-256 is " + hex.EncodeToString(h[:]) + "; the plaintext names " + named + ".",
				"  Enter the answer exactly as written in its original language; if the page shows a translation, switch to the original first.",
			}
			if pt.Kind == check.KindOpen {
				lines = append(lines, "  If the answer has more than one line, save it in a text file and run again with --answer-file <file>.")
			}
			rep.add(check.NotValid, lines...)
		}
	}

	// --- 10. the result -----------------------------------------------------
	return rep.print(stdout, r.colour)
}

// runner holds what the steps of Run share.
type runner struct {
	stdout, stderr io.Writer
	colour         bool
	receipt        *check.ReceiptResult // set once a receipt has been checked
}

// newReport starts the result; in receipt mode its first line is the
// receipt's.
func (r *runner) newReport() *report {
	rep := &report{}
	if r.receipt != nil {
		rep.add(r.receipt.Class.Outcome(), receiptLine(*r.receipt))
	}
	return rep
}

// problem prints the verdict and the lines about an input that cannot be
// checked (spec §2.8.2: the verdict and that line only). Once a receipt has
// been checked its line comes first, as the receipt's check does not depend
// on the input that failed, and it may be what fails (spec §11: the receipt
// line is printed above an address problem).
func (r *runner) problem(lines ...string) int {
	rep := r.newReport()
	rep.add(check.CouldNotCheck, lines...)
	return rep.print(r.stdout, r.colour)
}

// read reads the answers to qs: on the terminal when stdin is one, otherwise
// one line each.
func (r *runner) read(stdin io.Reader, qs []question) readResult {
	if len(qs) == 0 {
		return readResult{}
	}
	f, ok := stdin.(*os.File)
	if !ok || f == nil || !term.IsTerminal(int(f.Fd())) {
		return readPipe(stdin, qs)
	}

	if r.receipt != nil {
		// Which reply the answer is for (spec §2.6). The values come from
		// a file: nothing in them may act on the terminal.
		rc := r.receipt.Receipt
		_, _ = io.WriteString(r.stderr, "Bitcoin address: "+displayable(rc.Addr)+"\nPlaintext: "+displayable(rc.Plaintext)+"\n")
	}

	s := &session{fd: int(f.Fd())}
	stop := handleSignals(s, r.stderr)
	res := readInteractive(s, f, r.stderr, qs)
	stop()
	if !res.cancelled {
		// Spec §2.3 item 10: a blank line between the questions and the
		// result.
		_, _ = io.WriteString(r.stderr, "\n")
	}
	return res
}

// handleSignals restores the terminal and exits on SIGINT (130, after
// "Cancelled."), SIGTERM (143) and SIGHUP (129) while the questions are
// asked (spec §2.3 item 11). In raw mode Ctrl-C is a byte, not a signal;
// these come from elsewhere, or from the keyboard in the canonical-mode
// fallback. The returned function stops the handling.
func handleSignals(s *session, stderr io.Writer) (stop func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		select {
		case sig := <-ch:
			s.restore()
			code := exitTerm
			switch sig {
			case syscall.SIGINT:
				_, _ = io.WriteString(stderr, "\nCancelled.\n")
				code = exitCancelled
			case syscall.SIGHUP:
				code = exitHangUp
			}
			exit(code)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

// usageError prints a command-line mistake, a blank line and the usage text
// to stderr (spec §2.1).
func usageError(stderr io.Writer, msg string) int {
	_, _ = io.WriteString(stderr, msg+"\n\n"+usageText)
	return exitUsage
}

// parsePublicKey reads --receipt-pubkey: standard Base64 with padding,
// written exactly as it encodes (no line breaks, no stray bits), of 32 bytes.
func parsePublicKey(s string) (ed25519.PublicKey, bool) {
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(k) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(k) != s {
		return nil, false
	}
	return ed25519.PublicKey(k), true
}

// readFile reads at most limit bytes of the named file, and reports a file
// that has more. The error is the os package's.
func readFile(path string, limit int) (b []byte, tooLarge bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b, err = io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > limit {
		return b, true, nil
	}
	return b, false, nil
}
