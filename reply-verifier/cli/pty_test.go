//go:build darwin || linux

package cli_test

// Spec §7 D-48 to D-61: the interactive mode, run as a real program on a
// pseudo-terminal. The binary is built with go build from this module; its
// stdin and stderr are the pty, so prompts and echo are read from the pty
// master, and its stdout is, depending on the case, a pipe (results kept
// apart from the prompts), the same pty, or a second pty (colours).
//
// Every case has a 10-second deadline, and every case compares the pty's
// termios after the program has exited with the one before it started, field
// by field (D-57).

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

const (
	promptAddress   = "Bitcoin address: "
	promptPlaintext = "Plaintext: "
	promptSignature = "Signature: "
	// Asked with --answer only, and then to be answered.
	promptAnswer = "Answer text: "

	ptyDeadline = 10 * time.Second
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type stdoutMode int

const (
	stdoutPipe    stdoutMode = iota // results apart from prompts
	stdoutSamePty                   // everything on one terminal, as people run it
	stdoutOwnPty                    // results on a terminal of their own
)

type session struct {
	t        *testing.T
	cmd      *exec.Cmd
	ptmx     *os.File
	tty      *os.File
	ptmx2    *os.File
	term     syncBuffer // read from the pty master: prompts, echo, stderr
	stdout   syncBuffer // the program's stdout (pipe or second pty)
	copied   chan struct{}
	copied2  chan struct{}
	exited   chan struct{}
	before   *unix.Termios
	deadline time.Time
	finished bool
	code     int

	// The program's stdout: a pipe, or a terminal of outCols columns (0: one
	// that reports no width). Its stderr, where the prompts and the echo go:
	// a terminal of errCols columns (0: one that reports no width), or with
	// errCols below 0 a pipe.
	mode    stdoutMode
	outCols int
	errCols int
}

// stdoutSized reports whether the session's stdout is a terminal whose
// width the program can find: the tool's own lines are then broken.
func (s *session) stdoutSized() bool { return s.mode != stdoutPipe && s.outCols > 0 }

// mayPrintOnce reports whether the verdict may be printed once: only when
// stdout and stderr are both terminals whose width the program can find.
func (s *session) mayPrintOnce() bool { return s.stdoutSized() && s.errCols > 0 }

func getTermios(t *testing.T, f *os.File) *unix.Termios {
	t.Helper()
	tios, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatalf("read termios: %v", err)
	}
	return tios
}

func startSession(t *testing.T, bin string, mode stdoutMode, args ...string) *session {
	t.Helper()
	return startSessionSize(t, bin, mode, 80, args...)
}

// startSessionSize is startSession on a terminal of cols columns (answer v2
// spec 6.7 item 2), the second terminal of stdoutOwnPty too.
func startSessionSize(t *testing.T, bin string, mode stdoutMode, cols int, args ...string) *session {
	t.Helper()
	return startSessionSizes(t, bin, mode, cols, cols, args...)
}

// startSessionSizes is startSession with the prompts' terminal cols
// columns wide and, with stdoutOwnPty, stdout's outCols (answer v2 spec 6.8
// item 2: the two may differ).
func startSessionSizes(t *testing.T, bin string, mode stdoutMode, cols, outCols int, args ...string) *session {
	t.Helper()
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("open pty: %v", err)
	}
	if err := pty.Setsize(ptmx, &pty.Winsize{Rows: 24, Cols: uint16(cols)}); err != nil {
		t.Fatal(err)
	}
	s := &session{
		t: t, ptmx: ptmx, tty: tty,
		copied: make(chan struct{}), copied2: make(chan struct{}), exited: make(chan struct{}),
		deadline: time.Now().Add(ptyDeadline),
		mode:     mode, outCols: outCols, errCols: cols,
	}
	if mode == stdoutSamePty {
		s.outCols = cols
	}
	s.before = getTermios(t, tty)

	cmd := exec.Command(bin, args...)
	cmd.Stdin = tty
	cmd.Stderr = tty
	// A session of its own, kept away from the terminal running the tests.
	// The pty is not made its controlling terminal: macOS revokes a
	// controlling terminal when its session leader exits, and the settings
	// could then not be read back afterwards (D-57). Ctrl-C is therefore
	// tested as the byte 0x03 the program reads in raw mode (§2.3 item 4),
	// and signals are sent to the process.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var tty2 *os.File
	switch mode {
	case stdoutPipe:
		cmd.Stdout = &s.stdout
		close(s.copied2)
	case stdoutSamePty:
		cmd.Stdout = tty
		close(s.copied2)
	case stdoutOwnPty:
		s.ptmx2, tty2, err = pty.Open()
		if err != nil {
			t.Fatalf("open second pty: %v", err)
		}
		if err := pty.Setsize(s.ptmx2, &pty.Winsize{Rows: 24, Cols: uint16(outCols)}); err != nil {
			t.Fatal(err)
		}
		cmd.Stdout = tty2
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", bin, err)
	}
	s.cmd = cmd
	if tty2 != nil {
		tty2.Close() // the child has its own copy; EOF once it exits
		go func() { _, _ = io.Copy(&s.stdout, s.ptmx2); close(s.copied2) }()
	}
	go func() { _, _ = io.Copy(&s.term, ptmx); close(s.copied) }()
	go func() { _ = cmd.Wait(); close(s.exited) }()

	t.Cleanup(func() {
		select {
		case <-s.exited:
		default:
			_ = cmd.Process.Kill()
			<-s.exited
		}
		ptmx.Close()
		tty.Close()
		if s.ptmx2 != nil {
			s.ptmx2.Close()
		}
	})
	return s
}

func (s *session) fail(format string, args ...any) {
	s.t.Helper()
	s.t.Fatalf("%s\n--- terminal so far ---\n%q\n--- stdout so far ---\n%q", fmt.Sprintf(format, args...), s.term.String(), s.stdout.String())
}

// waitFor waits until the terminal shows text at least n times.
func (s *session) waitFor(text string, n int) {
	s.t.Helper()
	for strings.Count(s.term.String(), text) < n {
		select {
		case <-s.exited:
			// Give the reader a moment for what was written before exit.
			time.Sleep(100 * time.Millisecond)
			if strings.Count(s.term.String(), text) >= n {
				return
			}
			s.fail("the program exited before showing %q (%d times)", text, n)
		default:
		}
		if time.Now().After(s.deadline) {
			s.fail("no %q (%d times) within %v", text, n, ptyDeadline)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// send writes data to the terminal in one write, as a paste does.
func (s *session) send(data string) {
	s.t.Helper()
	done := make(chan error, 1)
	go func() {
		n, err := s.ptmx.Write([]byte(data))
		if err == nil && n != len(data) {
			err = fmt.Errorf("short write %d of %d", n, len(data))
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			s.fail("write to the pty: %v", err)
		}
	case <-time.After(time.Until(s.deadline)):
		s.fail("writing %d bytes to the pty did not finish within the deadline", len(data))
	}
}

func (s *session) signal(sig os.Signal) {
	s.t.Helper()
	if err := s.cmd.Process.Signal(sig); err != nil {
		s.fail("signal: %v", err)
	}
}

// finish waits for the program to exit and for its output, compares the
// terminal settings with those before it started (D-57), and returns the
// exit status. A death by signal fails the test: the spec asks for an exit
// status after the terminal is restored.
func (s *session) finish() int {
	s.t.Helper()
	select {
	case <-s.exited:
	case <-time.After(time.Until(s.deadline)):
		s.fail("the program did not exit within %v", ptyDeadline)
	}
	after := getTermios(s.t, s.tty)
	s.tty.Close()
	for _, ch := range []chan struct{}{s.copied, s.copied2} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			// The master can stay readable on some systems; what was written
			// before exit has been read by now.
		}
	}
	s.finished = true
	compareTermios(s.t, s.before, after)
	// Whatever the run, what it printed on stdout starts with its verdict;
	// it is repeated as the last line, but may not be when stdout is a
	// terminal whose width the program finds (assertVerdict). A cancelled
	// run prints nothing.
	assertVerdict(s.t, "stdout", strings.ReplaceAll(s.stdout.String(), "\r\n", "\n"), s.mayPrintOnce())

	ws, ok := s.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok {
		s.fail("no wait status")
	}
	if ws.Signaled() {
		// SPEC-AMBIGUITY: §2.3 item 11 says the program exits with 143,
		// 129 or 130 after restoring the terminal. Dying by the signal
		// (re-raising it) shows the same $? in a shell but is not an exit
		// status; it is refused here.
		s.fail("the program was killed by %v instead of exiting with a status", ws.Signal())
	}
	s.code = ws.ExitStatus()
	return s.code
}

func compareTermios(t *testing.T, before, after *unix.Termios) {
	t.Helper()
	if before.Iflag != after.Iflag {
		t.Errorf("termios Iflag %#x after, %#x before", after.Iflag, before.Iflag)
	}
	if before.Oflag != after.Oflag {
		t.Errorf("termios Oflag %#x after, %#x before", after.Oflag, before.Oflag)
	}
	if before.Cflag != after.Cflag {
		t.Errorf("termios Cflag %#x after, %#x before", after.Cflag, before.Cflag)
	}
	if before.Lflag != after.Lflag {
		t.Errorf("termios Lflag %#x after, %#x before", after.Lflag, before.Lflag)
	}
	if before.Cc != after.Cc {
		t.Errorf("termios Cc %v after, %v before", after.Cc, before.Cc)
	}
	if before.Ispeed != after.Ispeed || before.Ospeed != after.Ospeed {
		t.Errorf("termios speeds %d/%d after, %d/%d before", after.Ispeed, after.Ospeed, before.Ispeed, before.Ospeed)
	}
}

// assertRaw checks, while a question waits, that the terminal is out of
// canonical mode (the line-length limit) and does not echo by itself.
func (s *session) assertRaw() {
	s.t.Helper()
	cur := getTermios(s.t, s.tty)
	if cur.Lflag&unix.ICANON != 0 {
		s.fail("the terminal is still in canonical mode while a question waits (spec §2.3 item 1)")
	}
	if cur.Lflag&unix.ECHO != 0 {
		s.fail("the terminal still echoes by itself while a question waits (raw mode, spec §2.3)")
	}
}

func (s *session) expectExit(want int) {
	s.t.Helper()
	if got := s.finish(); got != want {
		s.t.Errorf("exit status %d, want %d\n--- terminal ---\n%q\n--- stdout ---\n%q", got, want, s.term.String(), s.stdout.String())
	}
}

func (s *session) expectStdout(want string) {
	s.t.Helper()
	if !s.finished {
		s.t.Fatal("expectStdout before finish")
	}
	// The verdict is repeated as the last line, but for a result of the
	// tool's own words only on a terminal whose width the program finds
	// (expected).
	want = s.expected(want)
	if got := s.stdout.String(); normDetail(got) != normDetail(want) {
		s.t.Errorf("stdout\n got: %q\nwant: %q\n--- terminal ---\n%q", got, want, s.term.String())
	}
}

// answerAll goes through the four questions, one line per prompt: the
// session must have been started with --answer.
func (s *session) answerAll(address, plaintext, sig, answer string) {
	s.t.Helper()
	s.waitFor(promptAddress, 1)
	s.send(address + "\r")
	s.waitFor(promptPlaintext, 1)
	s.send(plaintext + "\r")
	s.waitFor(promptSignature, 1)
	s.send(sig + "\r")
	s.waitFor(promptAnswer, 1)
	s.send(answer + "\r")
}

func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "verify-reply")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", bin, ".")
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func TestInteractive(t *testing.T) {
	bin := buildBinary(t)
	r := golden(t, "r-wsh-v0-single")
	ok := v0 + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash)

	// D-48.
	t.Run("D48 prompts in order on the terminal, results on stdout", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.waitFor(promptAddress, 1)
		s.assertRaw()
		s.answerAll(r.Address, r.Plaintext, r.Full, "Yes")
		s.expectExit(0)
		s.expectStdout(ok)
		term := s.term.String()
		// Counted on the rows the terminal shows: the tool may redraw a
		// prompt's line (answer v2 spec 6.6 rule three).
		rows := renderScreen(term)
		last := -1
		for _, p := range []string{promptAddress, promptPlaintext, promptSignature, promptAnswer} {
			if n := len(promptRows(rows, p)); n != 1 {
				t.Errorf("prompt %q shown on %d rows, want one", p, n)
				continue
			}
			i := promptRows(rows, p)[0]
			if i <= last {
				t.Errorf("prompt %q out of order", p)
			}
			last = i
		}
		for _, result := range []string{"Verification", "valid.", "Answer: matches"} {
			if strings.Contains(term, result) {
				t.Errorf("the terminal (stderr) shows %q; results go to stdout only", result)
			}
		}
		// The typed input is echoed, as much as the prompt's line holds
		// (answer v2 spec 6.6 rule three).
		assertEchoRow(t, "the address", rows, promptAddress, r.Address)
	})

	// D-49: the case the macOS 1,024-byte canonical line limit breaks.
	t.Run("D49 15-of-15 signature pasted in one write", func(t *testing.T) {
		r15 := golden(t, "r-sh-15of15-v2-single")
		if len(r15.Full) < 2200 {
			t.Fatalf("15-of-15 full is %d characters", len(r15.Full))
		}
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerAll(r15.Address, r15.Plaintext, r15.Full, "Yes")
		s.expectExit(0)
		s.expectStdout(v0 + msOK(15, 15, 15) + pV1 + anOK(r15.AnswerHash))
	})

	// D-50.
	t.Run("D50 4,500-character signature is reported cut off", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe)
		s.answerThree(r.Address, r.Plaintext, "ful"+strings.Repeat("A", 4497))
		s.exitsWithoutAsking(fourthPrompts...)
		s.expectExit(2)
		// §2.3 item 9: K is the component's limit C (>= 4,096) or the whole
		// line if C is larger.
		m := regexp.MustCompile(`^Could not verify\.\nSignature: too long or cut off \((\d+) characters were read\)\. Save it in a text file and run: \./verify-reply --signature-file <file>\nCould not verify\.\n$`).FindStringSubmatch(s.stdout.String())
		if m == nil {
			t.Fatalf("stdout %q, want the verdict and S-CUT only", s.stdout.String())
		}
		if k, _ := strconv.Atoi(m[1]); k < 4096 || k > 4500 {
			t.Errorf("K = %d, want 4,096 to 4,500", k)
		}
	})

	// D-51.
	t.Run("D51 open answer of 500 Chinese characters", func(t *testing.T) {
		answer := []rune(strings.Repeat("多簽回覆驗證工具測試答案", 50))[:500]
		if len(string(answer)) != 1500 {
			t.Fatalf("answer is %d bytes", len(string(answer)))
		}
		rp := openReply(t, string(answer))
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerAll(rp.address, rp.plaintext, rp.signature, string(answer))
		s.expectExit(0)
		s.expectStdout(v0 + ssOK("BIP-137") + pV1 + anOK(sha(string(answer))))
	})

	// D-52, §2.3 item 3: both backspace bytes, by rune.
	t.Run("D52 backspace", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerAll(
			r.Address[:4]+"X\x7f"+r.Address[4:],
			r.Plaintext[:10]+"ZZ\x08\x08"+r.Plaintext[10:],
			r.Full[:100]+"簽\x7f"+r.Full[100:],
			"Yes多\x7f",
		)
		s.expectExit(0)
		s.expectStdout(ok)
	})

	// D-53, §2.3 item 8.
	// With --answer the fourth question is to be answered as the other
	// three are.
	t.Run("D53 empty Enter repeats the prompt", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.waitFor(promptAddress, 1)
		s.send("\r")
		s.waitFor(promptAddress, 2)
		s.send("   \r")
		s.waitFor(promptAddress, 3)
		s.send(r.Address + "\r")
		s.waitFor(promptPlaintext, 1)
		s.send("\r")
		s.waitFor(promptPlaintext, 2)
		s.send(r.Plaintext + "\r")
		s.waitFor(promptSignature, 1)
		s.send("\r")
		s.waitFor(promptSignature, 2)
		s.send(r.Full + "\r")
		s.waitFor(promptAnswer, 1)
		s.send("\r")
		s.waitFor(promptAnswer, 2)
		s.send("Yes\r")
		s.expectExit(0)
		s.expectStdout(ok)

		rows := renderScreen(s.term.String())
		if n := len(promptRows(rows, promptAddress)); n != 3 {
			t.Errorf("address prompt shown on %d rows, want 3", n)
		}
		if n := len(promptRows(rows, promptAnswer)); n != 2 {
			t.Errorf("answer prompt shown on %d rows, want 2", n)
		}
		// Nothing else on the rows of a prompt that was asked again.
		for _, p := range []string{promptAddress, promptPlaintext, promptSignature, promptAnswer} {
			at := promptRows(rows, p)
			for _, i := range at[:len(at)-1] {
				if rows[i] != strings.TrimRight(p, " ") {
					t.Errorf("a %q row answered with nothing shows %q", p, rows[i])
				}
			}
		}
	})

	// D-54, §2.3 item 4.
	for _, at := range []struct {
		name   string
		args   []string
		before []string // lines answered before Ctrl-C
		typed  string   // typed on the line, then Ctrl-C
	}{
		{"address", nil, nil, ""},
		{"address, mid-line", nil, nil, "bc1q"},
		{"plaintext", nil, []string{r.Address}, ""},
		{"signature", nil, []string{r.Address, r.Plaintext}, "ful"},
		{"answer", []string{"--answer"}, []string{r.Address, r.Plaintext, r.Full}, ""},
	} {
		at := at
		t.Run("D54 Ctrl-C at the "+at.name, func(t *testing.T) {
			s := startSession(t, bin, stdoutPipe, at.args...)
			prompts := []string{promptAddress, promptPlaintext, promptSignature, promptAnswer}
			for i, line := range at.before {
				s.waitFor(prompts[i], 1)
				s.send(line + "\r")
			}
			s.waitFor(prompts[len(at.before)], 1)
			s.send(at.typed + "\x03")
			s.expectExit(130)
			s.expectStdout("")
			if !strings.Contains(s.term.String(), "\nCancelled.") {
				t.Errorf("no newline and Cancelled. on the terminal")
			}
		})
	}

	// D-55, §2.3 item 5.
	// With --answer the fourth question is to be answered: Ctrl-D there
	// ends the input as it does at the other three.
	t.Run("D55 Ctrl-D", func(t *testing.T) {
		for _, c := range []struct {
			name   string
			args   []string
			before []string
			stdout string
			code   int
		}{
			{"address", nil, nil, v2 + "Bitcoin address: missing.\n", 2},
			{"plaintext", nil, []string{r.Address}, v2 + "Plaintext: missing.\n", 2},
			{"signature", nil, []string{r.Address, r.Plaintext}, v2 + "Signature: missing.\n", 2},
			{"answer", []string{"--answer"}, []string{r.Address, r.Plaintext, r.Full}, v2 + "Answer text: missing.\n", 2},
		} {
			t.Run(c.name, func(t *testing.T) {
				s := startSession(t, bin, stdoutPipe, c.args...)
				prompts := []string{promptAddress, promptPlaintext, promptSignature, promptAnswer}
				for i, line := range c.before {
					s.waitFor(prompts[i], 1)
					s.send(line + "\r")
				}
				s.waitFor(prompts[len(c.before)], 1)
				s.send("\x04")
				s.expectExit(c.code)
				s.expectStdout(c.stdout)
			})
		}
	})

	// D-56, §2.3 item 11.
	for _, c := range []struct {
		name   string
		args   []string
		sig    syscall.Signal
		code   int
		answer int // questions answered first
	}{
		{"SIGTERM at the address", nil, syscall.SIGTERM, 143, 0},
		{"SIGTERM at the signature", nil, syscall.SIGTERM, 143, 2},
		{"SIGHUP at the address", nil, syscall.SIGHUP, 129, 0},
		{"SIGHUP at the answer", []string{"--answer"}, syscall.SIGHUP, 129, 3},
		{"SIGINT at the plaintext", nil, syscall.SIGINT, 130, 1},
	} {
		c := c
		t.Run("D56 "+c.name, func(t *testing.T) {
			s := startSession(t, bin, stdoutPipe, c.args...)
			prompts := []string{promptAddress, promptPlaintext, promptSignature, promptAnswer}
			for i, line := range []string{r.Address, r.Plaintext, r.Full}[:c.answer] {
				s.waitFor(prompts[i], 1)
				s.send(line + "\r")
			}
			s.waitFor(prompts[c.answer], 1)
			s.signal(c.sig)
			s.expectExit(c.code)
			s.expectStdout("")
			if c.sig == syscall.SIGINT && !strings.Contains(s.term.String(), "Cancelled.") {
				t.Error("SIGINT: no Cancelled. on the terminal")
			}
		})
	}

	// D-57: the terminal settings after every way out. finish() compares
	// them in every case of this test; these are the ways out not covered
	// above.
	t.Run("D57 terminal restored after a file problem", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--signature-file", filepath.Join(t.TempDir(), "missing.txt"))
		s.expectExit(2)
		if !strings.HasPrefix(s.stdout.String(), v2+"Signature file: cannot read the file:") {
			t.Errorf("stdout %q", s.stdout.String())
		}
	})
	t.Run("D57 terminal restored after a receipt problem", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--receipt", receiptPath(t, "not-json.json"))
		s.expectExit(2)
		s.expectStdout(v2 + rNot("not JSON"))
	})
	t.Run("D57 terminal restored after an address problem", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe)
		s.answerThree(strings.ToUpper(r.Address), r.Plaintext, r.Full)
		s.exitsWithoutAsking(fourthPrompts...)
		s.expectExit(2)
		s.expectStdout(v2 + aCanon)
	})
	t.Run("D57 terminal restored after a failed verification", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerAll(r.Address, r.Plaintext, r.Full, "No")
		s.expectExit(1)
		s.expectStdout(v1 + msOK(2, 3, 2) + pV1 + anNO(sha("No"), r.AnswerHash, false))
	})

	// D-58, §2.3 item 6.
	t.Run("D58 bracketed paste markers and arrow keys", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.answerAll(
			r.Address+"\x1b[D\x1b[C",
			"\x1b[200~"+r.Plaintext+"\x1b[201~",
			"\x1b[200~"+r.Full+"\x1b[201~",
			"Yes\x1b[D\x1b[C\x1b[3~",
		)
		s.expectExit(0)
		s.expectStdout(ok)
	})
	t.Run("D58 a paste marker split from its line", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.waitFor(promptAddress, 1)
		s.send("\x1b[200~")
		s.send(r.Address)
		s.send("\x1b[201~\r")
		s.waitFor(promptPlaintext, 1)
		s.send(r.Plaintext + "\r")
		s.waitFor(promptSignature, 1)
		s.send(r.Full + "\r")
		s.waitFor(promptAnswer, 1)
		s.send("Yes\r")
		s.expectExit(0)
		s.expectStdout(ok)
	})

	// D-59, §2.3 item 7.
	t.Run("D59 four lines in one paste", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.waitFor(promptAddress, 1)
		s.send(r.Address + "\r" + r.Plaintext + "\r" + r.Full + "\rYes\r")
		s.expectExit(0)
		s.expectStdout(ok)
	})
	t.Run("D59 more lines than questions", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.waitFor(promptAddress, 1)
		s.send(r.Address + "\r" + r.Plaintext + "\r" + r.Full + "\rYes\rNo\rmore\r")
		s.expectExit(0)
		s.expectStdout(ok)
	})
	t.Run("D59 two lines, then two", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer")
		s.waitFor(promptAddress, 1)
		s.send(r.Address + "\r" + r.Plaintext + "\r")
		s.waitFor(promptSignature, 1)
		s.send(r.Full + "\nYes\n") // LF also ends a line
		s.expectExit(0)
		s.expectStdout(ok)
	})

	// D-60.
	t.Run("D60 --signature-file asks no signature", func(t *testing.T) {
		sig := writeFile(t, "sig.txt", []byte(r.Full+"\n"))
		s := startSession(t, bin, stdoutPipe, "--answer", "--signature-file", sig)
		s.waitFor(promptAddress, 1)
		s.send(r.Address + "\r")
		s.waitFor(promptPlaintext, 1)
		s.send(r.Plaintext + "\r")
		s.waitFor(promptAnswer, 1)
		s.send("Yes\r")
		s.expectExit(0)
		s.expectStdout(ok)
		if strings.Contains(s.term.String(), promptSignature) {
			t.Error("the signature prompt was shown with --signature-file")
		}
	})
	t.Run("D60 --receipt shows the address and plaintext, asks the answer only", func(t *testing.T) {
		s := startSession(t, bin, stdoutPipe, "--answer", "--receipt", receiptPath(t, "valid-multisig.json"), "--receipt-pubkey", testReceiptPubKeyBase64())
		s.waitFor(promptAnswer, 1)
		term := s.term.String()
		// Shown and broken as any text from a file (answer v2 spec 6.6).
		ia, ip, iq := summaryIndexes(t, term, r.Address, r.Plaintext, promptAnswer)
		if ia < 0 || ip < 0 || !(ia < ip && ip < iq) {
			t.Errorf("want the receipt's address, then its plaintext, then the answer prompt; terminal %q", term)
		}
		if strings.Contains(term, promptSignature) {
			t.Error("a signature prompt in receipt mode")
		}
		s.send("Yes\r")
		s.expectExit(0)
		s.expectStdout(v0 + rOKOverride + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash))
		if n := len(promptRows(renderScreen(s.term.String()), promptAnswer)); n != 1 {
			t.Errorf("answer prompt shown %d times", n)
		}
	})
	t.Run("D60 --answer-file asks no answer", func(t *testing.T) {
		ans := writeFile(t, "answer.txt", []byte("Yes\n"))
		s := startSession(t, bin, stdoutPipe, "--answer-file", ans)
		s.waitFor(promptAddress, 1)
		s.send(r.Address + "\r")
		s.waitFor(promptPlaintext, 1)
		s.send(r.Plaintext + "\r")
		s.waitFor(promptSignature, 1)
		s.send(r.Full + "\r")
		s.expectExit(0)
		s.expectStdout(ok)
		if strings.Contains(s.term.String(), "Answer text") {
			t.Error("the answer prompt was shown with --answer-file")
		}
	})

	// D-61, §2.2: colour on the verdict line only, and only when stdout is
	// a terminal.
	for _, c := range []struct {
		name   string
		answer string
		code   int
		want   string
	}{
		{"passed", "Yes", 0, "\x1b[1;32mVerification passed.\x1b[0m\n" + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash)},
		{"failed", "No", 1, "\x1b[1;31mVerification failed.\x1b[0m\n" + msOK(2, 3, 2) + pV1 + anNO(sha("No"), r.AnswerHash, false)},
		{"could not verify", strings.Repeat("Y", 4096), 2, "\x1b[1;33mCould not verify.\x1b[0m\n" + anCut(4096)},
	} {
		c := c
		t.Run("D61 colour when "+c.name, func(t *testing.T) {
			s := startSession(t, bin, stdoutOwnPty, "--answer")
			s.answerAll(r.Address, r.Plaintext, r.Full, c.answer)
			s.expectExit(c.code)
			got := strings.ReplaceAll(s.stdout.String(), "\r\n", "\n")
			// The verdict is coloured. These results are the tool's own words
			// only: the verdict is not repeated last. The tool's own lines are
			// broken at spaces on a terminal: joined back, they are the lines.
			checkLaidOut(t, "stdout on a terminal", onSizedTerminal(t, c.want), got, 80, &laidOutCount{})
		})
	}
	t.Run("D61 all on one terminal: results printed after the terminal is restored", func(t *testing.T) {
		s := startSession(t, bin, stdoutSamePty, "--answer")
		s.answerAll(r.Address, r.Plaintext, r.Full, "Yes")
		s.expectExit(0)
		term := s.term.String()
		// With output processing back on, each result line ends CR LF; a
		// result written while the terminal was still raw would end LF only.
		// The tool's own lines are broken at spaces: joined back, the
		// result is the lines, the tool's own words only, so the verdict is
		// printed once.
		verdict := "\x1b[1;32mVerification passed.\x1b[0m\r\n"
		i := strings.Index(term, verdict)
		if i < 0 {
			t.Fatalf("terminal %q: no result that starts with %q", term, verdict)
		}
		result := term[i:]
		if strings.Count(result, "\n") != strings.Count(result, "\r\n") {
			t.Errorf("a line of the result ends LF only: %q", result)
		}
		want := strings.TrimSuffix(verdict, "\r\n") + "\n" + msOK(2, 3, 2) + pV1 + anOK(r.AnswerHash)
		checkLaidOut(t, "the result on the terminal", want, strings.ReplaceAll(result, "\r\n", "\n"), 80, &laidOutCount{})
	})
}
