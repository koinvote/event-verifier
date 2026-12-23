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

	// How wide the lines may be on each output (spec 6.7 item 2), found
	// once: the result goes to stdout, prompts, echo and usage to stderr.
	outLayout, errLayout := layoutFor(stdout), layoutFor(stderr)

	// --- 1. flags -----------------------------------------------------------
	fs := flag.NewFlagSet("verify-reply", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	sigFile := fs.String("signature-file", "", "")
	// --answer: ask for the fourth input too, and require it.
	askAnswer := fs.Bool("answer", false, "")
	answerFile := fs.String("answer-file", "", "")
	// --preimage-file (spec 2.2): the SHA-256 preimage line of a
	// second-format plaintext, read from a file.
	preimageFile := fs.String("preimage-file", "", "")
	receiptFile := fs.String("receipt", "", "")
	pubKey := fs.String("receipt-pubkey", "", "")
	version := fs.Bool("version", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, usageText)
			return 0
		}
		// The flag package's message names what was typed (a flag that
		// does not exist, a value that is not one): it is shown as any
		// text that came in (spec 6.6 rule two).
		return usageError(stderr, errLayout.wrap("", shownValue(err.Error()))...)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if fs.NArg() > 0 {
		return usageError(stderr, errLayout.fit("verify-reply: unexpected argument: ", shownValue(fs.Arg(0)), "")...)
	}
	if set["receipt"] && set["signature-file"] {
		return usageError(stderr, "verify-reply: --receipt and --signature-file cannot be used together.")
	}
	// Each names the one fourth input; a plaintext calls for only one of
	// them (spec 2.2).
	if set["preimage-file"] && set["answer-file"] {
		return usageError(stderr, "verify-reply: --preimage-file and --answer-file cannot be used together.")
	}
	// --answer asks for the fourth input, which either file already gives.
	if *askAnswer && (set["answer-file"] || set["preimage-file"]) {
		return usageError(stderr, "verify-reply: --answer cannot be used with --answer-file or --preimage-file.")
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

	_, byHand := terminalIn(stdin)
	r := &runner{stdout: stdout, stderr: stderr, colour: isCharDevice(stdout), byHand: byHand, out: outLayout, errOut: errLayout}

	// --- 2. the receipt -----------------------------------------------------
	if set["receipt"] {
		raw, _, err := readFile(*receiptFile, check.MaxReceiptBytes)
		if err != nil {
			return r.problem(cannotReadLines("Receipt: cannot read the file: ", err, r.out)...)
		}
		res := check.CheckReceipt(raw, check.BuiltinReceiptKeys, override)
		switch res.Class {
		case check.ReceiptOK, check.ReceiptBadSignature, check.ReceiptFieldsDiffer:
		default:
			// The file cannot be checked; nothing else is.
			return r.problem(receiptLines(res, r.out)...)
		}
		r.receipt = &res
	}

	// --- 3. the files -------------------------------------------------------
	var sigFromFile string
	if set["signature-file"] {
		b, tooLarge, err := readFile(*sigFile, maxLineBytes)
		switch {
		case err != nil:
			return r.problem(cannotReadLines("Signature file: cannot read the file: ", err, r.out)...)
		case tooLarge:
			return r.problem(ownLines("Signature file: larger than 65536 bytes.")...)
		}
		s := strings.TrimSpace(string(bytes.TrimPrefix(b, bom)))
		switch {
		case s == "":
			return r.problem(ownLines("Signature file: it is empty.")...)
		case hasInnerSpace(s):
			return r.problem(ownLines("Signature file: it must contain only the signature, on one line.")...)
		}
		sigFromFile = s
	}
	var answerFromFile string
	if set["answer-file"] {
		b, tooLarge, err := readFile(*answerFile, maxLineBytes)
		switch {
		case err != nil:
			return r.problem(cannotReadLines("Answer file: cannot read the file: ", err, r.out)...)
		case tooLarge:
			return r.problem(ownLines("Answer file: larger than 65536 bytes.")...)
		}
		s := strings.ReplaceAll(string(bytes.TrimPrefix(b, bom)), "\r\n", "\n")
		if strings.TrimSpace(s) == "" {
			return r.problem(ownLines("Answer file: it is empty.")...)
		}
		answerFromFile = s
	}
	var preimageFromFile string
	if set["preimage-file"] {
		// The limit is of the preimage itself (spec 6.3): a byte order
		// mark and the one line break that ends the file are read past it.
		b, tooLarge, err := readFile(*preimageFile, maxLineBytes+len(bom)+len("\r\n"))
		switch {
		case err != nil:
			return r.problem(cannotReadLines("Preimage file: cannot read the file: ", err, r.out)...)
		case tooLarge:
			return r.problem(ownLines("Preimage file: larger than 65536 bytes.")...)
		}
		// Byte for byte (spec 2.2): only the byte order mark an editor may
		// add and the one line break that ends the file go. Nothing is
		// trimmed and no line ending converted, as any other byte is part
		// of what is hashed.
		s := string(bytes.TrimPrefix(b, bom))
		if t, ok := strings.CutSuffix(s, "\r\n"); ok {
			s = t
		} else {
			s = strings.TrimSuffix(s, "\n")
		}
		switch {
		case len(s) > maxLineBytes:
			return r.problem(ownLines("Preimage file: larger than 65536 bytes.")...)
		case s == "":
			return r.problem(ownLines("Preimage file: it is empty.")...)
		}
		preimageFromFile = s
	}

	// --- 4. the questions ---------------------------------------------------
	var qs []question
	if r.receipt == nil {
		qs = append(qs, qAddress, qPlaintext)
		if !set["signature-file"] {
			qs = append(qs, qSignature)
		}
	}
	// The fourth input, when no file gives it. On a terminal it is asked for
	// only with --answer; from a file or a pipe its line is read when there
	// is one, and may be missing or empty. With --answer it must be given,
	// as the other three must.
	fileGivesFourth := set["answer-file"] || set["preimage-file"]
	if !fileGivesFourth && (*askAnswer || !r.byHand) {
		// The fourth question is the one the plaintext calls for
		// (spec 2.1): known up front in receipt mode, otherwise once the
		// plaintext has been given.
		if r.receipt != nil {
			qs = append(qs, fourthQuestion(r.receipt.Receipt.Plaintext, *askAnswer))
		} else {
			qs = append(qs, question{choose: func(plaintext string) question { return fourthQuestion(plaintext, *askAnswer) }})
		}
	}
	// answerLeftOut: used by hand, the answer was neither asked for (no
	// --answer) nor given by a file. The result then says nothing about it:
	// no Plaintext line and no "Answer: not checked.".
	answerLeftOut := r.byHand && !*askAnswer && !fileGivesFourth
	in := r.read(stdin, qs)
	if in.cancelled {
		_, _ = io.WriteString(stderr, "\nCancelled.\n")
		return exitCancelled
	}
	if in.unreadable != nil {
		return r.problem(cannotReadLines(in.unreadableName+": cannot read the input: ", in.unreadable, r.out)...)
	}
	if in.problem != "" {
		return r.problem(ownLines(in.problem)...)
	}
	answers := map[string]typed{}
	for i, q := range in.asked {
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
	preimageLine, preimageTyped := answers[namePreimage]
	// answer is the fourth input, whichever question or file gave it: an
	// answer's text for a first-format plaintext, a preimage for a
	// second-format one.
	answer := strings.TrimSpace(answerFromFile)
	switch {
	case set["preimage-file"]:
		answer = preimageFromFile
	case answerTyped:
		answer = answerLine.text
	case preimageTyped:
		answer = preimageLine.text
	}

	// --- 4a. the file for the plaintext's format (spec 2.2) -----------------
	// The file was read before the plaintext was known; only now can the
	// tool tell it was the other one.
	pt, ptOK := check.ParsePlaintext(plaintext)
	switch {
	case ptOK && pt.Format == 1 && set["preimage-file"]:
		return r.problem(ownLines("Preimage file: this plaintext names its answer by the answer's own SHA-256; use --answer-file.")...)
	case ptOK && pt.Format == 2 && set["answer-file"]:
		return r.problem(ownLines("Answer file: this plaintext names its answer together with the question; use --preimage-file.")...)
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
	// A preimage is not held to the 4,096 characters of T3 (spec 2.3): it
	// can be far longer. Its limit is in bytes.
	if preimageTyped && preimageLine.overflow {
		cut = append(cut, preimageTooLongLine(preimageLine.nbytes))
	}
	if len(cut) > 0 {
		return r.problem(ownLines(cut...)...)
	}

	// --- 7. the address -----------------------------------------------------
	if p := check.CheckAddress(address); p != check.AddressOK {
		return r.problem(ownLines(addressLine(p))...)
	}

	// --- 8. the signature ---------------------------------------------------
	rep := r.newReport()
	sr := check.CheckSignature(address, plaintext, sig)
	sigOutcome := sr.Outcome()
	if sigTyped && in.fallback && looksCutOff(sigLine.runes, sigLine.nbytes, true, sigOutcome == check.Valid) {
		sigOutcome = check.CouldNotCheck
		rep.add(sigOutcome, ownLines(signatureCutLine(sigLine.runes))...)
	} else {
		rep.add(sigOutcome, signatureLines(sr, r.out)...)
	}

	// --- 9. the plaintext and the answer ------------------------------------
	// The Plaintext line has no outcome of its own (spec 2.5). It tells what
	// the answer is checked against, and is left out with the answer.
	if ptOK && !answerLeftOut {
		rep.note(ownLines(plaintextLines(pt)...)...)
	}
	switch {
	case answer == "":
		if !answerLeftOut {
			rep.note(ownLines("Answer: not checked.")...)
		}
		// Printed in either case: it is about the plaintext that was
		// signed, not about the answer.
		if !ptOK {
			rep.note(ownLines("Note: the plaintext is not in the Koinvote reply format.")...)
		}
	case !ptOK:
		rep.add(check.CouldNotCheck, ownLines("Answer: not checked; the plaintext is not in the Koinvote reply format.")...)
	case pt.Format == 2:
		// Both checks are made and both reported (spec 1.2): the form
		// first, then the hash.
		res := check.CheckPreimage(pt, answer)
		if !res.Canonical {
			rep.add(check.NotValid, ownLines(preimageFormLine(res.Reason))...)
		}
		if !res.Matches {
			rep.add(check.NotValid, ownLines(preimageNoLines(res.SHA256, pt.AnswerHash)...)...)
		}
		if res.Outcome == check.Valid {
			// The question is shown only under a signature (and a
			// receipt) that verified (spec 6.1 item 1); the signature is
			// named when both did not.
			notShown := ""
			switch {
			case sigOutcome != check.Valid:
				notShown = "the signature did not verify."
			case r.receipt != nil && r.receipt.Class.Outcome() != check.Valid:
				notShown = "the receipt did not verify."
			}
			rep.add(check.Valid, preimageOKLines(res, notShown, r.out)...)
		}
	default:
		h, err := check.AnswerHash(pt.Kind, answer)
		named := hex.EncodeToString(pt.AnswerHash[:])
		switch {
		case err != nil: // ParsePlaintext gives only the kinds AnswerHash takes
			rep.add(check.CouldNotCheck, ownLines("Answer: not checked; the plaintext is not in the Koinvote reply format.")...)
		case h == pt.AnswerHash:
			rep.add(check.Valid, ownLines("Answer: matches. Its SHA-256 ("+named+") is the one in the plaintext.")...)
		case answerTyped && in.fallback && looksCutOff(answerLine.runes, answerLine.nbytes, true, false):
			rep.add(check.CouldNotCheck, ownLines(answerCutLine(answerLine.runes))...)
		default:
			lines := []string{
				"Answer: does NOT match. Its SHA-256 is " + hex.EncodeToString(h[:]) + "; the plaintext names " + named + ".",
				"  Enter the answer exactly as written in its original language; if the page shows a translation, switch to the original first.",
			}
			if pt.Kind == check.KindOpen {
				lines = append(lines, "  If the answer has more than one line, save it in a text file and run again with --answer-file <file>.")
			}
			rep.add(check.NotValid, ownLines(lines...)...)
		}
	}

	// --- 10. the result -----------------------------------------------------
	return rep.print(stdout, r.colour, r.out, r.errOut, r.byHand)
}

// fourthQuestion is the question a plaintext calls for after the signature
// (spec 2.1): the SHA-256 preimage for the second format; the answer's text
// for the first, and for a plaintext that is not a Koinvote reply's, as
// before. required is set with --answer: the question must then be answered,
// and a missing line is reported as the other questions' are.
func fourthQuestion(plaintext string, required bool) question {
	q := qAnswer
	if p, ok := check.ParsePlaintext(plaintext); ok && p.Format == 2 {
		q = qPreimage
	}
	q.required = required
	return q
}

// runner holds what the steps of Run share.
type runner struct {
	stdout, stderr io.Writer
	colour         bool
	byHand         bool                 // stdin is a terminal: the tool is used by hand
	receipt        *check.ReceiptResult // set once a receipt has been checked
	out, errOut    layout               // of stdout and of stderr
}

// newReport starts the result; in receipt mode its first line is the
// receipt's.
func (r *runner) newReport() *report {
	rep := &report{}
	if r.receipt != nil {
		rep.add(r.receipt.Class.Outcome(), receiptLines(*r.receipt, r.out)...)
	}
	return rep
}

// problem prints the verdict and the lines about an input that cannot be
// checked (spec §2.8.2: the verdict and that line only). Once a receipt has
// been checked its line comes first, as the receipt's check does not depend
// on the input that failed, and it may be what fails (spec §11: the receipt
// line is printed above an address problem).
func (r *runner) problem(lines ...resultLine) int {
	rep := r.newReport()
	rep.add(check.CouldNotCheck, lines...)
	return rep.print(r.stdout, r.colour, r.out, r.errOut, r.byHand)
}

// terminalIn returns stdin as a file when it is a terminal: the questions are
// then asked there, and otherwise read one line each.
func terminalIn(stdin io.Reader) (*os.File, bool) {
	f, ok := stdin.(*os.File)
	if !ok || f == nil || !term.IsTerminal(int(f.Fd())) {
		return nil, false
	}
	return f, true
}

// read reads the answers to qs: on the terminal when stdin is one, otherwise
// one line each.
func (r *runner) read(stdin io.Reader, qs []question) readResult {
	f, ok := terminalIn(stdin)
	if !ok {
		if len(qs) == 0 {
			return readResult{}
		}
		return readPipe(stdin, qs)
	}

	if r.receipt != nil {
		// Which reply is checked (spec §2.6), shown whether or not a
		// question follows. The values come from a file and are not
		// checked yet: they are shown as any text that came in (spec 6.6
		// rule two, place 3).
		rc := r.receipt.Receipt
		summary := append(r.errOut.wrap("Bitcoin address: ", shownValue(rc.Addr)), r.errOut.wrap("Plaintext: ", shownValue(rc.Plaintext))...)
		_, _ = io.WriteString(r.stderr, strings.Join(summary, "\n")+"\n")
	}
	if len(qs) == 0 {
		// Nothing to ask (receipt mode without --answer): the blank line
		// before the result, as after the questions.
		if r.receipt != nil {
			_, _ = io.WriteString(r.stderr, "\n")
		}
		return readResult{}
	}

	s := &session{fd: int(f.Fd())}
	stop := handleSignals(s, r.stderr)
	res := readInteractive(s, f, r.stderr, r.errOut, qs)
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
func usageError(stderr io.Writer, lines ...string) int {
	_, _ = io.WriteString(stderr, strings.Join(lines, "\n")+"\n\n"+usageText)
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
