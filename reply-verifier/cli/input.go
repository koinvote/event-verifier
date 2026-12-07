package cli

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	// maxLineBytes is the longest line read in pipe mode (spec §2.4), not
	// counting its line ending, and the size limit of --signature-file and
	// --answer-file (spec §2.5).
	maxLineBytes = 65536

	// maxLineRunes is C of spec §2.3 item 9: the most characters the
	// interactive reader keeps on one line. More are dropped, and the line
	// then counts as C characters for the cut-off rules of §2.3.1. It is far
	// above the 4,096 of T1-T3, so any line that long is reported as cut off
	// whatever else it holds.
	maxLineRunes = 65536

	// cutOffRunes is T1-T3 of spec §2.3.1: a signature, plaintext or answer
	// line of this many characters cannot be one Koinvote accepts, whether
	// it was cut off or is too long.
	cutOffRunes = 4096

	// fallbackCutOffBytes is T4: in the canonical-mode fallback the terminal
	// limits a line to about 1,024 bytes (macOS) or 4,096 (Linux); a line
	// this long that does not verify may have been cut there.
	fallbackCutOffBytes = 1000
)

// looksCutOff is spec §2.3.1. k is the line's length in characters, nbytes
// in bytes; fallback says it was read in the canonical-mode fallback; valid
// says its result was Valid (signature) or matched (answer). T1-T3 hold in
// every mode, before anything is checked; T4 only in the fallback, once the
// result is known.
func looksCutOff(k, nbytes int, fallback, valid bool) bool {
	if k >= cutOffRunes {
		return true
	}
	return fallback && nbytes >= fallbackCutOffBytes && !valid
}

// question is one thing the tool asks for.
type question struct {
	name     string // in lines about its input: "Bitcoin address", ...
	prompt   string
	required bool
}

var (
	qAddress   = question{nameAddress, promptAddress, true}
	qPlaintext = question{namePlaintext, promptPlaintext, true}
	qSignature = question{nameSignature, promptSignature, true}
	qAnswer    = question{nameAnswer, promptAnswer, false}
)

// typed is a line given in answer to a question.
type typed struct {
	text   string // trimmed (spec §2.7 step 5)
	runes  int    // K: characters, or maxLineRunes when more were dropped
	nbytes int    // bytes of text
}

func newTyped(line string, overflow bool) typed {
	text := strings.TrimSpace(line)
	t := typed{text: text, runes: utf8.RuneCountInString(text), nbytes: len(text)}
	if overflow {
		t.runes = maxLineRunes
	}
	return t
}

// readResult is how reading the questions ended.
type readResult struct {
	answers   []typed // one per question, when problem and cancelled are unset
	problem   string  // a line about the input (missing, too long, unreadable)
	cancelled bool    // Ctrl-C
	fallback  bool    // read in the canonical-mode fallback (T4 applies)
}

// --- pipe mode -------------------------------------------------------------------

type lineStatus int

const (
	lineOK lineStatus = iota
	lineEOF
	lineTooLong
	lineError
)

// lineReader reads lines of at most maxLineBytes, without their line ending:
// the \n and one \r right before it. The last line needs no line ending.
type lineReader struct {
	r *bufio.Reader
}

func newLineReader(r io.Reader) *lineReader {
	return &lineReader{r: bufio.NewReaderSize(r, 64*1024)}
}

func (lr *lineReader) next() (string, lineStatus, error) {
	var buf []byte
	for {
		chunk, err := lr.r.ReadSlice('\n')
		buf = append(buf, chunk...)
		switch {
		case err == nil: // buf ends with \n
			line := buf[:len(buf)-1]
			line = bytes.TrimSuffix(line, []byte("\r"))
			if len(line) > maxLineBytes {
				return "", lineTooLong, nil
			}
			return string(line), lineOK, nil
		case errors.Is(err, bufio.ErrBufferFull):
			// Without its \r\n a line of more than maxLineBytes + 1 bytes
			// so far is too long already; stop reading there.
			if len(buf) > maxLineBytes+1 {
				return "", lineTooLong, nil
			}
		case errors.Is(err, io.EOF):
			if len(buf) == 0 {
				return "", lineEOF, nil
			}
			if len(buf) > maxLineBytes {
				return "", lineTooLong, nil
			}
			return string(buf), lineOK, nil
		default:
			return "", lineError, err
		}
	}
}

// readPipe reads one line per question (spec §2.4). A required question
// whose line is missing, empty or only white space stops the reading; so
// does a line that is too long or cannot be read.
func readPipe(in io.Reader, qs []question) readResult {
	lr := newLineReader(in)
	var res readResult
	for _, q := range qs {
		line, status, err := lr.next()
		switch status {
		case lineTooLong:
			return readResult{problem: tooLongLine(q.name)}
		case lineError:
			return readResult{problem: unreadableLine(q.name, err)}
		case lineEOF:
			line = ""
		}
		t := newTyped(line, false)
		if q.required && t.text == "" {
			return readResult{problem: missingLine(q.name)}
		}
		res.answers = append(res.answers, t)
	}
	return res
}

// --- interactive mode ------------------------------------------------------------

// session is the terminal while the questions are asked. restore puts back
// the settings it had before raw mode, once, whichever way the program
// leaves: the reading's own defer, or a signal.
type session struct {
	fd    int
	mu    sync.Mutex
	saved *term.State // nil until raw mode is on, and in the fallback
	ended bool
}

// makeRaw switches the terminal to raw mode. It fails if the session has
// already ended (a signal came first).
func (s *session) makeRaw() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return errSessionEnded
	}
	st, err := term.MakeRaw(s.fd)
	if err != nil {
		return err
	}
	s.saved = st
	return nil
}

var errSessionEnded = errors.New("the terminal session has ended")

// restore drops what was typed and not read (spec §2.3 item 7: input after
// the last question is discarded, and must not reach the shell), then puts
// the terminal settings back exactly as they were.
func (s *session) restore() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	s.ended = true
	flushInput(s.fd)
	if s.saved != nil {
		_ = term.Restore(s.fd, s.saved)
	}
}

// readInteractive asks the questions on a terminal (spec §2.3): in raw mode,
// with this package's own line editor, or, if raw mode cannot be had, line by
// line in the terminal's canonical mode. The terminal is restored before it
// returns, however the reading ends.
func readInteractive(s *session, in io.Reader, echo io.Writer, qs []question) readResult {
	defer s.restore()
	if err := s.makeRaw(); err != nil {
		if errors.Is(err, errSessionEnded) {
			return readResult{cancelled: true}
		}
		return readCanonical(in, echo, qs)
	}
	ed := &editor{in: in, echo: echo}
	var res readResult
	for _, q := range qs {
		for {
			ed.write(q.prompt)
			line, overflow, ev := ed.readLine()
			switch ev {
			case evCancel:
				return readResult{cancelled: true}
			case evEOF:
				if q.required {
					return readResult{problem: missingLine(q.name)}
				}
				line, overflow = "", false
			}
			t := newTyped(line, overflow)
			if q.required && t.text == "" && !overflow {
				continue // spec §2.3 item 8: ask again
			}
			res.answers = append(res.answers, t)
			break
		}
	}
	return res
}

// readCanonical is the fallback of spec §2.3 item 12: the terminal's own
// line editing, one line per question, the same prompts and rules. Ctrl-C
// arrives as SIGINT there.
func readCanonical(in io.Reader, echo io.Writer, qs []question) readResult {
	lr := newLineReader(in)
	res := readResult{fallback: true}
	for _, q := range qs {
		for {
			_, _ = io.WriteString(echo, q.prompt)
			line, status, err := lr.next()
			switch status {
			case lineTooLong:
				return readResult{problem: tooLongLine(q.name), fallback: true}
			case lineError:
				return readResult{problem: unreadableLine(q.name, err), fallback: true}
			case lineEOF:
				_, _ = io.WriteString(echo, "\n")
				if q.required {
					return readResult{problem: missingLine(q.name), fallback: true}
				}
				line = ""
			}
			t := newTyped(line, false)
			if q.required && t.text == "" && status != lineEOF {
				continue
			}
			res.answers = append(res.answers, t)
			break
		}
	}
	return res
}

// editor is the raw-mode line editor of spec §2.3: it echoes what is typed,
// ends a line at CR or LF, deletes a character at DEL or BS, cancels at
// Ctrl-C, ends the input at Ctrl-D on an empty line, and drops escape
// sequences (bracketed paste markers, arrow keys) and other control
// characters. Bytes read past the end of a line are kept for the next one, so
// a paste of several lines answers several questions.
type editor struct {
	in      io.Reader
	echo    io.Writer
	pending []byte // read, not yet processed
	readBuf [4096]byte
	eof     bool

	esc    escState
	escLen int
	lastCR bool // the byte before was a CR: a LF right after it is its pair

	out []byte // echo not yet written
}

type event int

const (
	evLine event = iota
	evEOF
	evCancel
)

type escState int

const (
	escNone escState = iota
	escStart
	escCSI
	escSS3
)

// maxEscapeLen bounds a CSI sequence; a longer one is not a key or a paste
// marker, and the bytes after it are read as text again.
const maxEscapeLen = 32

const (
	keyCtrlC     = 0x03
	keyCtrlD     = 0x04
	keyBackspace = 0x08
	keyTab       = 0x09
	keyLF        = 0x0a
	keyCR        = 0x0d
	keyEscape    = 0x1b
	keyDelete    = 0x7f
)

func (e *editor) write(s string) {
	e.out = append(e.out, s...)
}

func (e *editor) flush() {
	if len(e.out) > 0 {
		_, _ = e.echo.Write(e.out)
		e.out = e.out[:0]
	}
}

// readLine reads one line. overflow says characters past maxLineRunes were
// dropped.
func (e *editor) readLine() (line string, overflow bool, ev event) {
	var buf []byte
	runes := 0
	for {
		if len(e.pending) == 0 {
			e.flush()
			if e.eof {
				if len(buf) > 0 {
					e.write("\r\n")
					e.flush()
					return string(buf), overflow, evLine
				}
				return "", false, evEOF
			}
			n, err := e.in.Read(e.readBuf[:])
			e.pending = e.readBuf[:n]
			if err != nil {
				// End of input, or a terminal that cannot be read any
				// more: what was typed so far is the last line.
				e.eof = true
			}
			continue
		}
		b := e.pending[0]
		e.pending = e.pending[1:]

		afterCR := e.lastCR
		e.lastCR = false

		if e.esc != escNone {
			if e.escape(b) {
				continue
			}
			// Not part of the sequence: read b as typed.
		}

		switch {
		case b == keyCR || b == keyLF:
			if b == keyLF && afterCR {
				continue // the LF of a CRLF: the CR ended the line
			}
			e.lastCR = b == keyCR
			e.write("\r\n")
			e.flush()
			return string(buf), overflow, evLine
		case b == keyCtrlC:
			e.flush()
			return "", false, evCancel
		case b == keyCtrlD:
			if len(buf) == 0 && !overflow {
				e.write("\r\n")
				e.flush()
				return "", false, evEOF
			}
			// Ctrl-D on a line with text does nothing (spec §11).
		case b == keyDelete || b == keyBackspace:
			if len(buf) == 0 {
				continue
			}
			r, size := utf8.DecodeLastRune(buf)
			if buf[len(buf)-size]&0xc0 != 0x80 {
				runes--
			}
			buf = buf[:len(buf)-size]
			if isWide(r) {
				e.write("\b\b  \b\b")
			} else {
				e.write("\b \b")
			}
		case b == keyEscape:
			e.esc, e.escLen = escStart, 0
		case b < 0x20 && b != keyTab:
			// Other control characters are not text.
		default:
			if overflow {
				continue
			}
			if b&0xc0 != 0x80 { // the first byte of a character
				if runes == maxLineRunes {
					overflow = true
					continue
				}
				runes++
			}
			buf = append(buf, b)
			e.out = append(e.out, b)
		}
	}
}

// escape reads b as part of an escape sequence and reports whether it was.
// ESC [ ... final (CSI: arrow keys, Delete, bracketed paste markers) and
// ESC O x (SS3: arrow keys in application mode) are dropped whole, and so is
// ESC followed by a printable ASCII character (Alt + key). A control
// character or a non-ASCII byte ends the sequence and is read as typed.
func (e *editor) escape(b byte) bool {
	switch e.esc {
	case escStart:
		switch {
		case b == '[':
			e.esc = escCSI
			return true
		case b == 'O':
			e.esc = escSS3
			return true
		case b == keyEscape:
			return true
		case b >= 0x20 && b < 0x7f:
			e.esc = escNone
			return true
		}
	case escCSI:
		e.escLen++
		switch {
		case b >= 0x20 && b <= 0x3f && e.escLen <= maxEscapeLen: // parameters, intermediates
			return true
		case b >= 0x40 && b <= 0x7e:
			e.esc = escNone
			return true
		}
	case escSS3:
		if b >= 0x40 && b <= 0x7e {
			e.esc = escNone
			return true
		}
	}
	e.esc = escNone
	return false
}

// isWide reports whether r takes two columns on a terminal (East Asian Wide
// and Fullwidth), for erasing it on screen. It affects only the echo.
func isWide(r rune) bool {
	switch {
	case r < 0x1100:
		return false
	case r <= 0x115f, // Hangul Jamo initials
		r >= 0x2e80 && r <= 0x303e, // CJK radicals, punctuation
		r >= 0x3041 && r <= 0x33ff, // kana, CJK symbols
		r >= 0x3400 && r <= 0x4dbf, // CJK extension A
		r >= 0x4e00 && r <= 0x9fff, // CJK unified ideographs
		r >= 0xa000 && r <= 0xa4cf, // Yi
		r >= 0xac00 && r <= 0xd7a3, // Hangul syllables
		r >= 0xf900 && r <= 0xfaff, // CJK compatibility ideographs
		r >= 0xfe30 && r <= 0xfe4f, // CJK compatibility forms
		r >= 0xff00 && r <= 0xff60, // fullwidth forms
		r >= 0xffe0 && r <= 0xffe6,
		r >= 0x1f300 && r <= 0x1f64f, // pictographs, emoticons
		r >= 0x1f900 && r <= 0x1f9ff,
		r >= 0x20000 && r <= 0x3fffd: // CJK extensions B and later
		return true
	}
	return false
}

// hasInnerSpace reports whether s contains white space (unicode.IsSpace).
func hasInnerSpace(s string) bool {
	return strings.IndexFunc(s, unicode.IsSpace) >= 0
}
