package cli_test

// Spec 6.5 (b): input that stays open does not hold the tool. Another
// program may write the lines and keep its end of the pipe open; the tool
// reads the lines it needs, prints its result and returns, as 1.1.0 did.

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"koinvote/cli"
)

const openPipeDeadline = 5 * time.Second

// runOpenPipe runs cli.Run with stdin a pipe that is written with input and
// then left open. It fails the test if Run has not returned within
// openPipeDeadline, and in every case closes the pipe before it returns and
// waits for Run, so that no goroutine is left behind. asFile chooses an
// os.Pipe (what a shell gives) over an io.Pipe.
func runOpenPipe(t *testing.T, args []string, input string, asFile bool) (result, time.Duration) {
	t.Helper()
	var stdin io.Reader
	var closeAll func()
	if asFile {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		// The kernel buffers a few lines; more than its buffer holds waits
		// for the reader, so the write is made from a goroutine, which ends
		// once its write is read or the pipe is closed.
		go func() { _, _ = io.WriteString(w, input) }()
		stdin, closeAll = r, func() { w.Close(); r.Close() }
	} else {
		r, w := io.Pipe()
		// An io.Pipe write waits for the reader: write from a goroutine,
		// which ends once its write has been read or the pipe is closed.
		go func() { _, _ = io.WriteString(w, input) }()
		stdin, closeAll = r, func() { w.Close(); r.Close() }
	}

	type done struct {
		r result
		p any
	}
	ch := make(chan done, 1)
	start := time.Now()
	go func() {
		var out, errb bytes.Buffer
		var d done
		defer func() {
			d.p = recover()
			d.r.stdout, d.r.stderr = out.String(), errb.String()
			ch <- d
		}()
		d.r.code = cli.Run(testInfo, args, stdin, &out, &errb)
	}()

	select {
	case d := <-ch:
		elapsed := time.Since(start)
		closeAll()
		if d.p != nil {
			t.Fatalf("cli.Run(%q) panicked: %v", args, d.p)
		}
		return d.r, elapsed
	case <-time.After(openPipeDeadline):
		elapsed := time.Since(start)
		// Let Run go: with the pipe closed it reads the end of the input.
		closeAll()
		select {
		case <-ch:
		case <-time.After(openPipeDeadline):
			t.Errorf("cli.Run(%q) did not return even after its stdin was closed", args)
		}
		t.Fatalf("cli.Run(%q) did not return within %v with its stdin left open: it is stuck waiting for more input (spec 6.5, 6.6)", args, elapsed.Round(time.Millisecond))
	}
	return result{}, 0
}

func TestRunReturnsWithStdinLeftOpen(t *testing.T) {
	r := golden(t, "r-wsh-v0-single")
	line := answerLine(t, sampleQuestion, "Yes")
	r2 := v2Reply(t, line, "")
	pub := testReceiptPubKeyBase64()
	v1Receipt := receiptPath(t, "valid-multisig.json")
	v2Receipt := signedReceiptFile(t, "1.0", r2.address, r2.plaintext, r2.signature)

	for _, c := range []struct {
		name  string
		args  []string
		input string
	}{
		{"first format, four lines", nil, lines(r.Address, r.Plaintext, r.Full, "Yes")},
		{"second format, four lines", nil, pipe(r2, line)},
		{"fourth question left empty", nil, lines(r.Address, r.Plaintext, r.Full, "")},
		{"second format, preimage left empty", nil, pipe(r2, "")},
		{"--preimage-file, three lines", preimageFile(t, line), lines(r2.address, r2.plaintext, r2.signature)},
		{"--signature-file and --preimage-file, two lines", append([]string{"--signature-file", writeFile(t, "sig.txt", []byte(r2.signature))}, preimageFile(t, line)...), lines(r2.address, r2.plaintext)},
		// Nothing to read from stdin: it must not be read at all.
		{"--receipt and --answer-file, nothing written", []string{"--receipt", v1Receipt, "--receipt-pubkey", pub, "--answer-file", writeFile(t, "answer.txt", []byte("Yes\n"))}, ""},
		{"--receipt and --preimage-file, nothing written", append([]string{"--receipt", v2Receipt, "--receipt-pubkey", pub}, preimageFile(t, line)...), ""},
		{"--receipt, one line", []string{"--receipt", v2Receipt, "--receipt-pubkey", pub}, line + "\n"},
	} {
		for _, asFile := range []bool{true, false} {
			kind := map[bool]string{true: "os.Pipe", false: "io.Pipe"}[asFile]
			t.Run(c.name+", "+kind, func(t *testing.T) {
				// The result with the same input from a closed source.
				want := run(t, c.args, c.input)
				if want.code != 0 || !strings.HasPrefix(want.stdout, v0) {
					t.Fatalf("test case: with closed input the result is %q (code %d), not a pass", want.stdout, want.code)
				}
				got, elapsed := runOpenPipe(t, c.args, c.input, asFile)
				if got != want {
					t.Errorf("with stdin left open: got %q (code %d), want %q (code %d)", got.stdout, got.code, want.stdout, want.code)
				}
				t.Logf("returned after %v", elapsed.Round(time.Millisecond))
			})
		}
	}
}
