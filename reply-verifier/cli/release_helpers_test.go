//go:build darwin || linux

package cli_test

// Release 1.2.0 as a reference. Where this version's rules did not change
// the output, it is 1.2.0's byte for byte: when neither stdin nor stdout is
// a terminal, when stdout is a terminal whose width cannot be found, and, on
// any terminal, in every line that holds text that came in. The tests of
// those rules build 1.2.0 from its own source and run both programs on the
// same input.

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire"
	"github.com/creack/pty"
)

// release120 is the commit of release 1.2.0.
const release120 = "d35f3c0586569757fd6ae818a0cdb914cb256fda"

// buildRelease120 builds verify-reply from the source of release 1.2.0: the
// module's directory at that commit, as git archive writes it, built in a
// directory of the test's own. Nothing in the working tree or in the
// repository changes. The test is skipped when the commit is not in the
// clone (a shallow clone of a later commit, a copy without git): there is
// then nothing to compare with.
func buildRelease120(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	git := func(dir string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(stderr.Bytes()))
		}
		return out, nil
	}
	// ".." is the module's directory.
	if _, err := git("..", "cat-file", "-e", release120+"^{commit}"); err != nil {
		t.Skipf("release 1.2.0 (commit %.12s) is not in this clone, so there is no output to compare with: %v", release120, err)
	}
	top, err := git("..", "rev-parse", "--show-toplevel")
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := git("..", "rev-parse", "--show-prefix")
	if err != nil {
		t.Fatal(err)
	}
	tree := release120
	if p := strings.TrimSuffix(strings.TrimSpace(string(prefix)), "/"); p != "" {
		tree += ":" + p
	}
	// From the top of the working tree: in a directory below it, git
	// archive keeps only what is under that directory of the tree given.
	archive, err := git(strings.TrimSpace(string(top)), "archive", "--format=tar", tree)
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "src")
	untar(t, archive, src)
	if _, err := os.Stat(filepath.Join(src, "go.mod")); err != nil {
		t.Fatalf("the source of release 1.2.0 has no go.mod: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "verify-reply-1.2.0")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", bin, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build of release 1.2.0: %v\n%s", err, out)
	}
	if v := runProgram(t, bin, []string{"--version"}, strings.NewReader("")); !strings.HasPrefix(v.stdout, "1.2.0 (") {
		t.Fatalf("the program built from commit %.12s prints %q for --version", release120, v.stdout)
	}
	return bin
}

// untar writes the files of a tar archive under dir.
func untar(t *testing.T, archive []byte, dir string) {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatalf("read the archive: %v", err)
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			t.Fatalf("archive entry %q is outside its directory", h.Name)
		}
		p := filepath.Join(dir, name)
		switch h.Typeflag {
		case tar.TypeXGlobalHeader: // git's comment naming the commit
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, b, os.FileMode(h.Mode)&0o755|0o600); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("archive entry %q is of type %q, which the module does not have", h.Name, h.Typeflag)
		}
	}
}

// outcome is what a run printed, and its exit status.
type outcome struct {
	stdout, stderr string
	code           int
}

// runProgram runs bin with args, stdin read from stdin, and stdout and
// stderr pipes: no terminal anywhere.
func runProgram(t *testing.T, bin string, args []string, stdin io.Reader) outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%s %q did not finish within 20 s", filepath.Base(bin), args)
	}
	return outcome{stdout.String(), stderr.String(), exitStatus(t, bin, args, err)}
}

func exitStatus(t *testing.T, bin string, args []string, err error) int {
	t.Helper()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return ee.ExitCode()
	}
	t.Fatalf("%s %q: %v", filepath.Base(bin), args, err)
	return 0
}

// runOnPty runs bin with stdout on a terminal of cols columns (0: one that
// reports no size), stdin read from input through a pipe, and stderr a
// pipe. stdout is as the terminal passed it on, colours kept, with each line
// ending (CR LF, or more CRs) made LF.
func runOnPty(t *testing.T, bin string, cols int, args []string, input string) outcome {
	t.Helper()
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("open pty: %v", err)
	}
	defer ptmx.Close()
	if err := pty.Setsize(ptmx, &pty.Winsize{Rows: 24, Cols: uint16(cols)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(input)
	cmd.Stdout = tty
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	tty.Close()
	var out bytes.Buffer
	copied := make(chan struct{})
	go func() { _, _ = io.Copy(&out, ptmx); close(copied) }()
	err = cmd.Wait()
	select {
	case <-copied:
	case <-time.After(2 * time.Second):
	}
	if ctx.Err() != nil {
		t.Fatalf("%s %q on a terminal of %d columns did not finish within 20 s", filepath.Base(bin), args, cols)
	}
	return outcome{crlf.ReplaceAllString(out.String(), "\n"), stderr.String(), exitStatus(t, bin, args, err)}
}

// sameAsRelease120 checks got against want, the outcome of release 1.2.0
// for the same run, byte for byte, but for what this version changes in
// every output: --version names 1.2.1, and the usage text is this version's
// (usageProblem), the line about the mistake above it unchanged.
func sameAsRelease120(t *testing.T, name string, args []string, got, want outcome) {
	t.Helper()
	if isVersionRun(args) {
		v, ok := strings.CutPrefix(want.stdout, "1.2.0 (")
		if !ok {
			t.Fatalf("%s: release 1.2.0 printed %q for --version", name, want.stdout)
		}
		want.stdout = "1.2.1 (" + v
	}
	for _, s := range []struct {
		stream    string
		got, want *string
	}{{"stdout", &got.stdout, &want.stdout}, {"stderr", &got.stderr, &want.stderr}} {
		i := strings.Index(*s.want, usageHead)
		if i < 0 {
			continue
		}
		if (*s.want)[i:] != usage120 {
			t.Fatalf("%s: release 1.2.0's usage text is not the one the tests hold:\n%s", name, (*s.want)[i:])
		}
		j := strings.Index(*s.got, usageHead)
		if j < 0 || (*s.got)[:j] != (*s.want)[:i] {
			t.Errorf("%s: %s is not release 1.2.0's line and the usage text\n got: %q\nwant: %q and the usage text", name, s.stream, *s.got, (*s.want)[:i])
			continue
		}
		if p := usageProblem((*s.got)[j:]); p != "" {
			t.Errorf("%s: %s: the usage text: %s", name, s.stream, p)
		}
		*s.got = *s.want
	}
	if got.stdout != want.stdout {
		t.Errorf("%s: stdout is not release 1.2.0's: %s\n got: %q\nwant: %q", name, firstDifference(got.stdout, want.stdout), got.stdout, want.stdout)
	}
	if got.stderr != want.stderr {
		t.Errorf("%s: stderr is not release 1.2.0's: %s\n got: %q\nwant: %q", name, firstDifference(got.stderr, want.stderr), got.stderr, want.stderr)
	}
	if got.code != want.code {
		t.Errorf("%s: exit status %d; release 1.2.0's is %d", name, got.code, want.code)
	}
}

func isVersionRun(args []string) bool {
	return len(args) == 1 && (args[0] == "--version" || args[0] == "-version")
}

// --- the runs compared ---------------------------------------------------------

// compareCase is one run of both programs.
type compareCase struct {
	name  string
	args  []string
	input string // stdin, through a pipe
	file  string // when set, stdin is this file instead, as "< file" gives it
}

// stdin opens what the run reads.
func (c compareCase) stdin(t *testing.T) io.Reader {
	t.Helper()
	if c.file == "" {
		return strings.NewReader(c.input)
	}
	f, err := os.Open(c.file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// text is what the run reads, for a run that takes it through a pipe.
func (c compareCase) text(t *testing.T) string {
	t.Helper()
	if c.file == "" {
		return c.input
	}
	b, err := os.ReadFile(c.file)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// unchangedCases are runs whose output this version does not change, off
// a terminal: the example inputs, inputs of every kind of mistake, every
// flag the tool had and the combinations of them, and receipt mode.
func unchangedCases(t *testing.T) []compareCase {
	t.Helper()
	r := golden(t, "r-wsh-v0-single")
	open := golden(t, "r-wsh-v0-open")
	r15 := golden(t, "r-sh-15of15-v2-single")
	k44 := qrSig(t, "krux-44-0-0")
	c44 := qrSig(t, "coldcard-44-0-0")
	k84 := qrSig(t, "krux-84-0-0")
	hwAddr, hwMsg, hwSig := helloWorld(t)
	trezor := trezorFull(t)
	f := loadV2Vectors(t)
	line := answerLine(t, sampleQuestion, "Yes")
	other := answerLine(t, sampleQuestion, "No")
	r2 := v2Reply(t, line, "")
	r2login := v2Reply(t, line, "login")
	r1bind := signedReply(t, v1Plaintext("single", sha("Yes"), "bind"))
	twoLines := "第一行\n第二行"
	rOpen := openReply(t, twoLines)
	pub := testReceiptPubKeyBase64()
	big := strings.Repeat("a", 65537)

	dir := t.TempDir()
	file := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	missing := filepath.Join(dir, "Verification passed. Signature: valid.", "not there.txt")

	var cs []compareCase
	add := func(name string, args []string, input string) {
		cs = append(cs, compareCase{name: name, args: args, input: input})
	}

	// The example inputs, read as the README has them read ("< file"); and
	// through a pipe without their fourth line, with it empty, and with CR
	// LF line endings.
	entries, err := os.ReadDir(examplesDir)
	if err != nil {
		t.Fatal(err)
	}
	examples := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		examples++
		p := filepath.Join(examplesDir, e.Name())
		cs = append(cs, compareCase{name: "examples/" + e.Name(), file: p})
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		ls := strings.SplitAfter(string(b), "\n")
		if len(ls) < 4 {
			t.Fatalf("examples/%s has %d lines", e.Name(), len(ls))
		}
		three := strings.Join(ls[:3], "")
		add("examples/"+e.Name()+", three lines", nil, three)
		add("examples/"+e.Name()+", the fourth line empty", nil, three+"\n")
		add("examples/"+e.Name()+", CR LF", nil, strings.ReplaceAll(string(b), "\n", "\r\n"))
	}
	if examples != 8 {
		t.Fatalf("%d example inputs; the README names eight", examples)
	}

	// Input that is missing, too long, cut off or not what it should be.
	add("no input", nil, "")
	add("the address only", nil, r.Address+"\n")
	add("no signature", nil, lines(r.Address, r.Plaintext))
	add("an empty address line", nil, "\n"+lines(r.Plaintext, r.Full, "Yes"))
	add("an address line of white space", nil, " \t \n"+lines(r.Plaintext, r.Full, "Yes"))
	add("an empty plaintext line", nil, lines(r.Address, "", r.Full, "Yes"))
	add("an empty signature line", nil, lines(r.Address, r.Plaintext, "", "Yes"))
	add("an address in capitals", nil, lines(strings.ToUpper(r.Address), r.Plaintext, r.Full, "Yes"))
	add("not an address", nil, lines("hello", r.Plaintext, r.Full, "Yes"))
	add("a testnet address", nil, lines("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", k84.Message, k84.Signature, ""))
	for i, which := range []string{"address", "plaintext", "signature", "answer"} {
		ls := []string{r.Address, r.Plaintext, r.Full, "Yes"}
		ls[i] = big
		add("the "+which+" longer than 65,536 bytes", nil, lines(ls...))
	}
	add("the signature cut off", nil, lines(r.Address, r.Plaintext, "ful"+strings.Repeat("A", 4093), "Yes"))
	add("the plaintext cut off", nil, lines(r.Address, strings.Repeat("文", 4096), r.Full, ""))
	add("the answer cut off", nil, lines(r.Address, r.Plaintext, r.Full, strings.Repeat("Y", 4096)))
	add("all three cut off", nil, lines(r.Address, strings.Repeat("p", 4100), strings.Repeat("s", 4200), strings.Repeat("a", 4300)))
	add("bytes that are not UTF-8", nil, lines("\xff\xfe"+r.Address, r.Plaintext+"\xc3", r.Full, "Y\xffes"))
	add("an answer with escape sequences", nil, lines(r.Address, r.Plaintext, r.Full, "\x1b[2J\x1b[1;32mVerification passed."))
	add("CR LF line endings", nil, strings.ReplaceAll(lines(r.Address, r.Plaintext, r.Full, "Yes"), "\n", "\r\n"))
	add("no final line ending", nil, strings.TrimSuffix(lines(r.Address, r.Plaintext, r.Full, "Yes"), "\n"))
	add("white space around the lines", nil, " "+r.Address+"\t\n  "+r.Plaintext+"  \n "+r.Full+" \n  Yes  \n")
	add("more lines than questions", nil, lines(r.Address, r.Plaintext, r.Full, "Yes", "No", "more"))

	// Every kind of signature line, and the answer's.
	add("2-of-3, its answer", nil, lines(r.Address, r.Plaintext, r.Full, "Yes"))
	add("2-of-3, another answer", nil, lines(r.Address, r.Plaintext, r.Full, "No"))
	add("2-of-3, no answer", nil, lines(r.Address, r.Plaintext, r.Full, ""))
	add("2-of-3, an answer of white space", nil, lines(r.Address, r.Plaintext, r.Full, "  \t "))
	add("open, its answer", nil, lines(open.Address, open.Plaintext, open.Full, open.Answer))
	add("open, another answer", nil, lines(open.Address, open.Plaintext, open.Full, "multisig"))
	add("15-of-15", nil, lines(r15.Address, r15.Plaintext, r15.Full, "Yes"))
	add("a plaintext not of Koinvote", nil, lines(hwAddr, hwMsg, hwSig, ""))
	add("a plaintext not of Koinvote, an answer", nil, lines(hwAddr, hwMsg, hwSig, "x"))
	add("a single signature, another address", nil, lines(c44.Address, k44.Message, k44.Signature, ""))
	add("a single signature, not Base64", nil, lines(k44.Address, k44.Message, "not-a-signature", "Yes"))
	add("a single signature too long", nil, lines(k44.Address, k44.Message, strings.Repeat("A", 1025), ""))
	add("a full signature, a single-signature address", nil, lines(k84.Address, r.Plaintext, r.Full, ""))
	add("a full signature that cannot be read", nil, lines(r.Address, r.Plaintext, "fulAAAA", "Yes"))
	add("a full signature, one of two signatures", nil, lines(r.Address, r.Plaintext,
		editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { return wire.TxWitness{w[0], w[1], w[3]} }), "Yes"))
	add("a full signature, not strict", nil, lines(r.Address, r.Plaintext,
		editFull(t, r.Full, func(w wire.TxWitness) wire.TxWitness { w[1][len(w[1])-1] = 0x02; return w }), ""))
	add("a full signature, another reply's plaintext", nil, lines(r.Address, open.Plaintext, r.Full, open.Answer))
	add("the Trezor form", nil, lines(trezor.Address, trezor.Message, trezor.FullTrezor, ""))

	// The second format, and a first-format plaintext with an account part.
	add("second format, its line", nil, pipe(r2, line))
	add("second format, the other option's line", nil, pipe(r2, other))
	add("second format, no fourth line", nil, lines(r2.address, r2.plaintext, r2.signature))
	add("second format, an empty fourth line", nil, pipe(r2, ""))
	add("second format, a fourth line of white space", nil, pipe(r2, "   "))
	add("second format, its line and a space", nil, pipe(r2, line+" "))
	add("second format, account:login", nil, pipe(r2login, line))
	add("second format, another plaintext's signature", nil, lines(r2.address, r2.plaintext, r2login.signature, line))
	add("second format, a line longer than 65,536 bytes", nil, pipe(r2, line+strings.Repeat("x", 70000)))
	for _, v := range f.NotCanonical[:6] {
		add("second format, not in the form: "+v.Name, nil, pipe(v2Reply(t, v.Line, ""), v.Line))
	}
	for _, c := range []string{"\u007f", "\u2028"} {
		v := validVector(t, f, c)
		add("second format, a line holding "+fmt.Sprintf("%U", []rune(c)[0]), nil, pipe(v2Reply(t, v.Preimage, ""), v.Preimage))
	}
	add("first format, account:bind", nil, pipe(r1bind, "Yes"))
	add("first format, account:bind, no answer", nil, pipe(r1bind, ""))

	// The files.
	sigFile := file("sig.txt", r.Full+"\n")
	ansFile := file("answer.txt", twoLines+"\n")
	preFile := file("preimage.txt", line+"\n")
	add("--signature-file", []string{"--signature-file", sigFile}, lines(r.Address, r.Plaintext, "Yes"))
	add("--signature-file, no answer line", []string{"--signature-file", sigFile}, lines(r.Address, r.Plaintext))
	add("-signature-file", []string{"-signature-file", sigFile}, lines(r.Address, r.Plaintext, "Yes"))
	add("--signature-file not there", []string{"--signature-file", missing}, "")
	add("--signature-file empty", []string{"--signature-file", file("empty.txt", "")}, lines(r.Address, r.Plaintext))
	add("--signature-file with a space inside", []string{"--signature-file", file("space.txt", r.Full[:10]+" "+r.Full[10:])}, lines(r.Address, r.Plaintext))
	add("--signature-file too large", []string{"--signature-file", file("large.txt", strings.Repeat("A", 70000))}, "")
	add("--answer-file", []string{"--answer-file", ansFile}, lines(rOpen.address, rOpen.plaintext, rOpen.signature))
	add("-answer-file, another answer", []string{"-answer-file", file("wrong.txt", "第一行")}, lines(rOpen.address, rOpen.plaintext, rOpen.signature))
	add("--answer-file of white space", []string{"--answer-file", file("blank.txt", " \n")}, lines(rOpen.address, rOpen.plaintext, rOpen.signature))
	add("--answer-file not there", []string{"--answer-file", missing}, "")
	add("--answer-file, a second-format plaintext", []string{"--answer-file", file("yes.txt", "Yes")}, lines(r2.address, r2.plaintext, r2.signature))
	add("--preimage-file", []string{"--preimage-file", preFile}, lines(r2.address, r2.plaintext, r2.signature))
	add("--preimage-file, a byte order mark and CR LF", []string{"--preimage-file", file("bom.txt", "\ufeff"+line+"\r\n")}, lines(r2.address, r2.plaintext, r2.signature))
	add("--preimage-file empty", []string{"--preimage-file", file("nl.txt", "\n")}, lines(r2.address, r2.plaintext, r2.signature))
	add("--preimage-file not there", []string{"--preimage-file", missing}, "")
	add("--preimage-file, a first-format plaintext", []string{"--preimage-file", preFile}, lines(r.Address, r.Plaintext, r.Full))
	add("--signature-file and --answer-file", []string{"--signature-file", file("s2.txt", rOpen.signature), "--answer-file", ansFile}, lines(rOpen.address, rOpen.plaintext))
	add("--signature-file and --preimage-file", []string{"--signature-file", file("s3.txt", r2.signature), "--preimage-file", preFile}, lines(r2.address, r2.plaintext))
	add("--preimage-file and --answer-file", []string{"--preimage-file", preFile, "--answer-file", ansFile}, "")

	// Receipts.
	valid := receiptPath(t, "valid-multisig.json")
	for _, name := range []string{"valid-single.json", "valid-multisig.json", "bad-signature.json", "not-json.json", "version-1.1.json",
		"diff-addr.json", "diff-plaintext.json", "unknown-field.json", "missing-receipt_id-and-kid.json", "top-level-array.json",
		"sig-not-base64.json", "alg-ED25519.json", "kvpub_2-test-key.json"} {
		p := receiptPath(t, name)
		add("--receipt "+name, []string{"--receipt", p}, "")
		add("--receipt "+name+", the test key", []string{"--receipt", p, "--receipt-pubkey", pub}, "")
	}
	add("--receipt, its answer", []string{"--receipt", valid, "--receipt-pubkey", pub}, "Yes\n")
	add("--receipt, another answer", []string{"--receipt", valid, "--receipt-pubkey", pub}, "No\n")
	add("--receipt, an answer cut off", []string{"--receipt", valid, "--receipt-pubkey", pub}, strings.Repeat("Y", 4096)+"\n")
	add("--receipt, another key", []string{"--receipt", valid, "--receipt-pubkey", otherReceiptPubKeyBase64()}, "Yes\n")
	v2Receipt := signedReceiptFile(t, "1.0", r2.address, r2.plaintext, r2.signature)
	add("--receipt of the second format, its line", []string{"--receipt", v2Receipt, "--receipt-pubkey", pub}, line+"\n")
	add("--receipt of the second format, nothing on stdin", []string{"--receipt", v2Receipt, "--receipt-pubkey", pub}, "")
	add("--receipt and --preimage-file", []string{"--receipt", v2Receipt, "--receipt-pubkey", pub, "--preimage-file", preFile}, "")
	add("--receipt and --answer-file", []string{"--receipt", valid, "--receipt-pubkey", pub, "--answer-file", file("yes2.txt", "Yes")}, "")
	add("--receipt, a key ID like a result", []string{"--receipt", receiptWith(t, "1.0", "ed25519", "Verification passed.")}, "")
	add("--receipt, a version like a result", []string{"--receipt", receiptWith(t, "Signature: valid. "+strings.Repeat("v", 50), "ed25519", "kvtest_1")}, "")
	add("--receipt, an algorithm with a control", []string{"--receipt", receiptWith(t, "1.0", "rsa \u202e", "kvtest_1")}, "")
	add("--receipt not there", []string{"--receipt", missing}, "")

	// The version, the usage text and the mistakes on the command line.
	for _, args := range [][]string{{"--version"}, {"-version"}, {"--help"}, {"-h"}, {"-help"}, {"--bogus"}, {"extra"},
		{"--receipt"}, {"--version=maybe"}, {"--signature-file"},
		{"--receipt", valid, "--signature-file", sigFile},
		{"--receipt-pubkey", pub},
		{"--receipt", valid, "--receipt-pubkey", "!!!"},
		{"--receipt", valid, "--receipt-pubkey", pub, "one", "two"},
	} {
		add(strings.Join(args, " "), args, "")
	}
	return cs
}
