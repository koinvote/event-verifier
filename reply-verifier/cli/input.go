package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	// maxLineBytes is the longest line read in pipe mode (spec §2.4), not
	// counting its line ending, and the size limit of --signature-file,
	// --answer-file and --preimage-file (spec §2.5, spec 2.2). It is also the
	// most bytes the interactive reader keeps of a preimage (spec 2.3).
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

	// maxEchoColumn is the last column the echo of a line reaches (spec
	// 6.6 rule three), the prompt's columns included: one short of the
	// window, so that the cursor rests in its last column and the terminal
	// does not fold the line. "Bitcoin address: " and an address of 62
	// characters, the longest there is, end exactly there.
	maxEchoColumn = 79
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

	// preimage marks the SHA-256 preimage of a second-format plaintext
	// (spec 2.3): its line is kept byte for byte, not trimmed, and is held
	// to maxLineBytes bytes instead of the 4,096 characters of §2.3.1.
	preimage bool

	// choose, when set, stands for a question that depends on the
	// plaintext given before it (spec 2.1): the reader asks the one choose
	// returns for that plaintext.
	choose func(plaintext string) question
}

var (
	qAddress   = question{name: nameAddress, prompt: promptAddress, required: true}
	qPlaintext = question{name: namePlaintext, prompt: promptPlaintext, required: true}
	qSignature = question{name: nameSignature, prompt: promptSignature, required: true}
	qAnswer    = question{name: nameAnswer, prompt: promptAnswer}
	qPreimage  = question{name: namePreimage, prompt: promptPreimage, preimage: true}
)

// resolve returns the question to ask for q, given the questions asked and
// answered so far.
func resolve(q question, asked []question, got []typed) question {
	if q.choose == nil {
		return q
	}
	for i, a := range asked {
		if a.name == namePlaintext {
			return q.choose(got[i].text)
		}
	}
	return q.choose("")
}

// typed is a line given in answer to a question.
type typed struct {
	text     string // trimmed (spec §2.7 step 5), but for a preimage
	runes    int    // K: characters, or maxLineRunes when more were dropped
	nbytes   int    // bytes of text; for a preimage, every byte of its line read
	overflow bool   // a preimage of more than maxLineBytes bytes
}

// typedFor is the answer to q read from line. nread is the number of bytes
// of the line read, those dropped included.
func typedFor(q question, line string, overflow bool, nread int) typed {
	if q.preimage {
		// Byte for byte: the line is hashed as it is, and white space
		// around it is not the way Koinvote writes one, which must show.
		// A line of nothing but white space is no preimage, and is left
		// empty like an answer.
		text := line
		if strings.TrimSpace(line) == "" {
			text = ""
		}
		return typed{text: text, runes: utf8.RuneCountInString(text), nbytes: nread, overflow: overflow}
	}
	return newTyped(line, overflow)
}

// newTyped is the answer to a question other than the preimage: trimmed,
// and counted for the cut-off rules of §2.3.1.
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
	asked   []question // the questions asked, each choose resolved
	answers []typed    // one per question, when problem and cancelled are unset
	problem string     // a line about the input (missing, too long)

	// unreadable is the error reading the question unreadableName: it is
	// shown as any text that came in, as an io.Reader may say anything
	// (spec 6.7 item 4).
	unreadable     error
	unreadableName string

	cancelled bool // Ctrl-C
	fallback  bool // read in the canonical-mode fallback (T4 applies)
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
	// One byte more than the longest line and its CR LF: a buffer that
	// fills with no LF in it is a line too long already, decided at once
	// (spec 6.6), not after waiting for input that may never come.
	return &lineReader{r: bufio.NewReaderSize(r, maxLineBytes+2)}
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
		q = resolve(q, res.asked, res.answers)
		line, status, err := lr.next()
		switch status {
		case lineTooLong:
			return readResult{problem: tooLongLine(q.name)}
		case lineError:
			return readResult{unreadable: err, unreadableName: q.name}
		case lineEOF:
			line = ""
		}
		t := typedFor(q, line, false, len(line))
		if q.required && t.text == "" {
			return readResult{problem: missingLine(q.name)}
		}
		res.asked = append(res.asked, q)
		res.answers = append(res.answers, t)
	}
	// Nothing after the lines asked for is read (spec 6.5): stdin may be
	// a pipe its writer never closes, and the result must not wait on it.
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
func readInteractive(s *session, in io.Reader, echo io.Writer, l layout, qs []question) readResult {
	defer s.restore()
	if err := s.makeRaw(); err != nil {
		if errors.Is(err, errSessionEnded) {
			return readResult{cancelled: true}
		}
		return readCanonical(in, echo, qs)
	}
	ed := &editor{in: in, echo: echo, layout: l}
	var res readResult
	for _, q := range qs {
		q = resolve(q, res.asked, res.answers)
		maxBytes := 0
		if q.preimage {
			maxBytes = maxLineBytes
		}
		for {
			ed.prompt = q.prompt
			ed.write(q.prompt)
			line, overflow, nread, ev := ed.readLineLimit(maxBytes)
			switch ev {
			case evCancel:
				return readResult{cancelled: true}
			case evEOF:
				if q.required {
					return readResult{problem: missingLine(q.name)}
				}
				line, overflow, nread = "", false, 0
			}
			t := typedFor(q, line, overflow, nread)
			if q.required && t.text == "" && !overflow {
				continue // spec §2.3 item 8: ask again
			}
			res.asked = append(res.asked, q)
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
		q = resolve(q, res.asked, res.answers)
		for {
			_, _ = io.WriteString(echo, q.prompt)
			line, status, err := lr.next()
			switch status {
			case lineTooLong:
				return readResult{problem: tooLongLine(q.name), fallback: true}
			case lineError:
				return readResult{unreadable: err, unreadableName: q.name, fallback: true}
			case lineEOF:
				_, _ = io.WriteString(echo, "\n")
				if q.required {
					return readResult{problem: missingLine(q.name), fallback: true}
				}
				line = ""
			}
			t := typedFor(q, line, false, len(line))
			if q.required && t.text == "" && status != lineEOF {
				continue
			}
			res.asked = append(res.asked, q)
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

	// prompt is the question's prompt, on the line the echo is on: the
	// line is redrawn with it (spec 6.6 rule three).
	prompt string

	// layout is stderr's: where the echo ends (spec 6.7 item 2). The zero
	// layout is wideLayout's.
	layout layout

	// The echo of the line being read (spec 6.2, 6.6 rule three, 6.7 item
	// 1). echoPend is the end of the line whose character is not whole yet.
	// contentW is the columns the line's whole characters take as echoed
	// (a "?" for each that is not shown as it is). scrolled says the row
	// shows the end of the line after "…"; dirty that the row must be drawn
	// again before the next read.
	echoPend []byte
	contentW int
	scrolled bool
	dirty    bool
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

// glyph is how the echo shows the first character of p: as itself when it
// can be seen, as "?" when it cannot (echoHidden) or its bytes are not
// UTF-8 (spec 6.2). A terminal is sent nothing it could read as a control:
// not the C1 controls, which UTF-8 carries as two bytes and some terminals
// obey (U+009B is CSI, U+009D is OSC), nor bidirectional controls that
// reorder what is shown. size is the bytes of p it stands for.
func glyph(p []byte) (form []byte, size int) {
	r, size := utf8.DecodeRune(p)
	if r == utf8.RuneError && size == 1 || echoHidden(r) {
		return []byte{'?'}, size
	}
	return p[:size], size
}

// limitCol is the last column the echo reaches while a line is typed:
// column 79, or W - 1 on a terminal W columns wide under 80.
func (e *editor) limitCol() int {
	if e.layout.echoLimit > 0 {
		return e.layout.echoLimit
	}
	return maxEchoColumn
}

// lineCol is the last column of the row once the line has ended.
func (e *editor) lineCol() int {
	if e.layout.lineCols > 0 {
		return e.layout.lineCols
	}
	return maxLineColumns
}

// startEcho begins the echo of a line, after its prompt.
func (e *editor) startEcho() {
	e.echoPend, e.contentW, e.scrolled, e.dirty = nil, 0, false, false
}

// promptFills reports whether the prompt leaves no room on its row for
// "…" and one character: in a window narrower than the prompt, which the
// window has already folded. Drawing the row again would print the prompt
// once more on every key, so the line is then not echoed at all.
func (e *editor) promptFills() bool {
	return e.limitCol()-displayWidth(e.prompt) < displayWidth("…")+1
}

// fits reports whether the prompt and the whole line end by limitCol.
func (e *editor) fits() bool {
	return displayWidth(e.prompt)+e.contentW <= e.limitCol()
}

// added takes b, a byte just added to the line. Once a character is whole
// it is echoed at the end of the row, if the row still holds the whole
// line; otherwise the row is drawn again, scrolled (render).
func (e *editor) added(b byte) {
	e.echoPend = append(e.echoPend, b)
	for len(e.echoPend) > 0 && utf8.FullRune(e.echoPend) {
		form, size := glyph(e.echoPend)
		e.echoPend = e.echoPend[size:]
		e.contentW += displayWidth(string(form))
		if e.promptFills() {
			continue
		}
		if !e.dirty && !e.scrolled && e.fits() {
			e.out = append(e.out, form...)
		} else {
			e.dirty = true
		}
	}
}

// removed takes the end of the line backspace removed, the bytes of one
// character, and has the row drawn again.
func (e *editor) removed(p []byte) {
	form, _ := glyph(p)
	e.contentW -= displayWidth(string(form))
	e.dirty = true
}

// render draws the row again when it changed in a way that cannot be
// written at its end (spec 6.6 rule three, 6.7 item 1): back to the start of
// the row, the row cleared, the prompt, and the line when it fits by
// limitCol; otherwise "…" and as much of the end of the line as fits, so
// that what was typed last is in sight. The row is never longer, and never
// starts with anything but the prompt. Drawing it anew needs no guess of how
// wide the terminal drew each character to erase it.
func (e *editor) render(buf []byte) {
	if !e.dirty || e.promptFills() {
		e.dirty = false
		return
	}
	e.dirty = false
	whole := buf[:len(buf)-len(e.echoPend)]
	e.write("\r\x1b[K" + e.prompt)
	if e.fits() {
		e.out = append(e.out, glyphsFrom(whole, e.contentW)...)
		e.scrolled = false
		return
	}
	e.write("…")
	e.out = append(e.out, glyphsTo(whole, e.limitCol()-displayWidth(e.prompt)-displayWidth("…"))...)
	e.scrolled = true
}

// glyphsFrom is how the echo shows the start of p, up to cols columns.
func glyphsFrom(p []byte, cols int) []byte {
	var out []byte
	w := 0
	for len(p) > 0 {
		form, size := glyph(p)
		if w+displayWidth(string(form)) > cols {
			break
		}
		out = append(out, form...)
		w += displayWidth(string(form))
		p = p[size:]
	}
	return out
}

// glyphsTo is how the echo shows the end of p, up to cols columns.
func glyphsTo(p []byte, cols int) []byte {
	var forms [][]byte
	w := 0
	for len(p) > 0 {
		_, size := utf8.DecodeLastRune(p)
		form, _ := glyph(p[len(p)-size:])
		if w+displayWidth(string(form)) > cols {
			break
		}
		forms = append(forms, form)
		w += displayWidth(string(form))
		p = p[:len(p)-size]
	}
	var out []byte
	for i := len(forms) - 1; i >= 0; i-- {
		out = append(out, forms[i]...)
	}
	return out
}

// endEcho ends the echo of a line of n characters and the row with it.
// When the line fits by limitCol, the row is the prompt and the line. When
// it does not, or characters were dropped (unseen), the row settles as the
// prompt, the start of the line and " … (n characters)", ending by lineCol:
// the count tells the line was read whole, and how long it is.
func (e *editor) endEcho(buf []byte, n int, unseen bool) {
	// The bytes of a character left unfinished are each a "?".
	if len(e.echoPend) > 0 {
		e.contentW += len(e.echoPend)
		e.echoPend = nil
		e.dirty = true
	}
	if !unseen && e.fits() {
		e.render(buf)
		e.write("\r\n")
		return
	}
	tail := fmt.Sprintf(" … (%d characters)", n)
	if e.promptFills() {
		// Nothing of the line was echoed: its count goes where the
		// cursor is, after the prompt.
		if n > 0 {
			e.write(tail)
		}
		e.write("\r\n")
		e.dirty = false
		return
	}
	pw := displayWidth(e.prompt)
	room := max(0, min(e.limitCol()-pw, e.lineCol()-pw-displayWidth(tail)))
	e.write("\r\x1b[K" + e.prompt)
	e.out = append(e.out, glyphsFrom(buf, room)...)
	e.write(tail + "\r\n")
	e.dirty, e.scrolled = false, false
}

// echoHidden reports whether r is echoed as "?": a character the question
// block writes as \u{X} (hiddenRune), or one that is not printable.
func echoHidden(r rune) bool {
	return hiddenRune(r) || !unicode.IsPrint(r)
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
	line, overflow, _, ev = e.readLineLimit(0)
	return line, overflow, ev
}

// readLineLimit reads one line. With maxBytes 0 it keeps at most
// maxLineRunes characters; with maxBytes above 0, at most maxBytes bytes (a
// preimage, spec 2.3). overflow says more were dropped; nread is the number
// of bytes of text read for the line, those dropped included.
func (e *editor) readLineLimit(maxBytes int) (line string, overflow bool, nread int, ev event) {
	var buf []byte
	runes := 0
	dropped := 0
	droppedRunes := 0 // characters dropped, for the count after the echo
	e.startEcho()
	for {
		if len(e.pending) == 0 {
			// What was read so far is drawn once, before waiting for more.
			e.render(buf)
			e.flush()
			if e.eof {
				if len(buf) > 0 {
					e.endEcho(buf, utf8.RuneCount(buf)+droppedRunes, overflow)
					e.flush()
					return string(buf), overflow, len(buf) + dropped, evLine
				}
				return "", false, 0, evEOF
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
			e.endEcho(buf, utf8.RuneCount(buf)+droppedRunes, overflow)
			e.flush()
			return string(buf), overflow, len(buf) + dropped, evLine
		case b == keyCtrlC:
			e.flush()
			return "", false, 0, evCancel
		case b == keyCtrlD:
			if len(buf) == 0 && !overflow {
				e.render(buf)
				e.write("\r\n")
				e.flush()
				return "", false, 0, evEOF
			}
			// Ctrl-D on a line with text does nothing (spec §11).
		case b == keyDelete || b == keyBackspace:
			if len(buf) == 0 {
				continue
			}
			if n := len(e.echoPend); n > 0 {
				// The end of a character not echoed yet: nothing on the
				// screen changes.
				if buf[len(buf)-1]&0xc0 != 0x80 {
					runes--
				}
				buf = buf[:len(buf)-1]
				e.echoPend = e.echoPend[:n-1]
				continue
			}
			_, size := utf8.DecodeLastRune(buf)
			if buf[len(buf)-size]&0xc0 != 0x80 {
				runes--
			}
			e.removed(buf[len(buf)-size:])
			buf = buf[:len(buf)-size]
		case b == keyEscape:
			e.esc, e.escLen = escStart, 0
		case b < 0x20 && b != keyTab:
			// Other control characters are not text.
		default:
			if maxBytes > 0 {
				// Counted in bytes, as the limit is; the bytes past it
				// are counted for the message, not kept.
				if overflow || len(buf) == maxBytes {
					overflow = true
					dropped++
					if b&0xc0 != 0x80 {
						droppedRunes++
					}
					continue
				}
			} else {
				if overflow {
					if b&0xc0 != 0x80 {
						droppedRunes++
					}
					continue
				}
				if b&0xc0 != 0x80 { // the first byte of a character
					if runes == maxLineRunes {
						overflow = true
						droppedRunes++
						continue
					}
					runes++
				}
			}
			buf = append(buf, b)
			e.added(b)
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

// hasInnerSpace reports whether s contains white space (unicode.IsSpace).
func hasInnerSpace(s string) bool {
	return strings.IndexFunc(s, unicode.IsSpace) >= 0
}
