//go:build unix

package main

// Spec §7 A-4, A-5, A-6: scripts/sync-from-backend.sh (§4.5), run against
// a backend checkout made here.
//
// The backend is a temporary git repository holding this module's own
// go.mod and copies of internal/pkg/multisig, internal/pkg/signature and
// internal/pkg/replytext (so it matches the tool exactly, which the clean
// --check run confirms). The tool is a temporary copy of this directory
// inside a temporary git repository standing for event-verifier; the script
// runs from that copy, so nothing here is ever written.
//
// The sync mode is only run on inputs it must refuse before it copies
// anything (§4.5 steps 1 and 2); a successful sync would build and test this
// module from inside its own test. A script run sets
// REPLY_VERIFIER_SYNC_TEST_NESTED=1 so that, if a broken script did go on
// to run go test, these tests would skip there instead of recursing.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

const syncNestedEnv = "REPLY_VERIFIER_SYNC_TEST_NESTED"

type syncFixture struct {
	backend string // the backend checkout
	tool    string // .../event-verifier/reply-verifier
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
	}
	return string(out)
}

// copyTree copies src into dst, keeping file modes; skip names a path
// relative to src to leave out.
func copyTree(t *testing.T, src, dst string, skip func(rel string) bool) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if rel != "." && skip != nil && skip(filepath.ToSlash(rel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

func newSyncFixture(t *testing.T) syncFixture {
	t.Helper()
	if os.Getenv(syncNestedEnv) == "1" {
		t.Skip("running inside a sync script run")
	}
	for _, tool := range []string{"git", "rsync", "diff", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed: %v", tool, err)
		}
	}
	src, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()

	backend := filepath.Join(tmp, "backend")
	for _, dir := range []string{"internal/pkg/multisig", "internal/pkg/signature", "internal/pkg/replytext", "internal/config"} {
		copyTree(t, filepath.Join(src, dir), filepath.Join(backend, dir), nil)
	}
	goMod, err := os.ReadFile(filepath.Join(src, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backend, "go.mod"), goMod, 0o644); err != nil {
		t.Fatal(err)
	}
	// Something of the backend's own, which the tool does not copy.
	if err := os.MkdirAll(filepath.Join(backend, "internal/apierror"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backend, "internal/apierror/apierror.go"), []byte("package apierror\n\nconst Code = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, backend, "init", "-q", "-b", "develop")
	gitIn(t, backend, "add", "-A")
	gitIn(t, backend, "commit", "-q", "-m", "backend")

	ev := filepath.Join(tmp, "event-verifier")
	tool := filepath.Join(ev, "reply-verifier")
	copyTree(t, src, tool, func(rel string) bool {
		return rel == "verify-reply" || rel == "verify-reply.exe" || rel == ".git"
	})
	gitIn(t, ev, "init", "-q", "-b", "main")
	gitIn(t, ev, "add", "-A")
	gitIn(t, ev, "commit", "-q", "-m", "tool")

	return syncFixture{backend: backend, tool: tool}
}

// commitTool records a change made to the tool copy, so that the tool side
// is a clean checkout and only the content differs.
func (f syncFixture) commitTool(t *testing.T) {
	t.Helper()
	gitIn(t, filepath.Dir(f.tool), "add", "-A")
	gitIn(t, filepath.Dir(f.tool), "commit", "-q", "-m", "change")
}

func (f syncFixture) commitBackend(t *testing.T) {
	t.Helper()
	gitIn(t, f.backend, "add", "-A")
	gitIn(t, f.backend, "commit", "-q", "-m", "change")
}

// runScript runs the copy's script with args and returns its combined
// output and exit status.
func (f syncFixture) runScript(t *testing.T, args ...string) (string, int) {
	t.Helper()
	script := filepath.Join(f.tool, "scripts", "sync-from-backend.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Errorf("%s is not executable (§4.5 runs it as scripts/sync-from-backend.sh)", script)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		// macOS's own bash is 3.2 (§4.5: no bash 4 syntax).
		cmd = exec.CommandContext(ctx, "/bin/bash", append([]string{script}, args...)...)
	} else {
		cmd = exec.CommandContext(ctx, script, args...)
	}
	cmd.Dir = f.tool
	cmd.Env = append(os.Environ(), syncNestedEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the script did not finish within 3 minutes\n%s", out)
	}
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run script: %v", err)
		}
		code = ee.ExitCode()
	}
	return string(out), code
}

// treeHash fingerprints every file under dir: path, mode and content.
func treeHash(t *testing.T, dir string) string {
	t.Helper()
	var entries []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		sum := sha256.Sum256(b)
		entries = append(entries, rel+" "+info.Mode().String()+" "+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return hex.EncodeToString(sum[:])
}

func (f syncFixture) mustFail(t *testing.T, name string, mentions string, args ...string) {
	t.Helper()
	before := treeHash(t, f.tool)
	out, code := f.runScript(t, append(args, f.backend)...)
	if code == 0 {
		t.Errorf("%s: %v exited 0\n%s", name, args, out)
	}
	if mentions != "" && !strings.Contains(out, mentions) {
		t.Errorf("%s: %v does not mention %q\n%s", name, args, mentions, out)
	}
	if treeHash(t, f.tool) != before {
		t.Errorf("%s: %v changed the tool's files", name, args)
	}
}

// The control for every refusal below: an exact copy passes --check, and
// --check writes nothing.
func TestSyncScriptCheckPassesOnExactCopy(t *testing.T) {
	f := newSyncFixture(t)
	before := treeHash(t, f.tool)
	backendBefore := treeHash(t, f.backend)
	out, code := f.runScript(t, "--check", f.backend)
	if code != 0 {
		t.Fatalf("--check on an exact copy exited %d\n%s", code, out)
	}
	if treeHash(t, f.tool) != before {
		t.Error("--check changed the tool's files")
	}
	if treeHash(t, f.backend) != backendBefore {
		t.Error("--check changed the backend checkout")
	}
}

// Spec §7 A-5.
func TestSyncScriptCheckReportsDifferences(t *testing.T) {
	cases := []struct {
		name     string
		mentions string
		change   func(t *testing.T, f syncFixture)
	}{
		{"a file missing from the tool", "address.go", func(t *testing.T, f syncFixture) {
			if err := os.Remove(filepath.Join(f.tool, "internal/pkg/multisig/address.go")); err != nil {
				t.Fatal(err)
			}
			f.commitTool(t)
		}},
		{"an extra file in the tool", "extra_drift_test.go", func(t *testing.T, f syncFixture) {
			if err := os.WriteFile(filepath.Join(f.tool, "internal/pkg/signature/extra_drift_test.go"), []byte("package signature\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			f.commitTool(t)
		}},
		{"one byte changed in the tool", "full.go", func(t *testing.T, f syncFixture) {
			p := filepath.Join(f.tool, "internal/pkg/multisig/full.go")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			i := strings.Index(string(b), "// VerifyFull")
			if i < 0 {
				t.Fatal("no // VerifyFull comment in full.go")
			}
			b[i+3] = 'v' // "// verifyFull" in a comment
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
			f.commitTool(t)
		}},
		{"one byte changed in the tool's testdata", "qr_wallets.json", func(t *testing.T, f syncFixture) {
			p := filepath.Join(f.tool, "internal/pkg/signature/testdata/qr_wallets.json")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			b[len(b)-2] ^= 0x01
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
			f.commitTool(t)
		}},
		{"a new file in the backend", "zz_new_upstream.go", func(t *testing.T, f syncFixture) {
			if err := os.WriteFile(filepath.Join(f.backend, "internal/pkg/multisig/zz_new_upstream.go"), []byte("package multisig\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			f.commitBackend(t)
		}},
		{"a module version that differs", "github.com/btcsuite/btcd", func(t *testing.T, f syncFixture) {
			p := filepath.Join(f.tool, "go.mod")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			changed := strings.Replace(string(b), "github.com/btcsuite/btcd v0.25.0", "github.com/btcsuite/btcd v0.24.2", 1)
			if changed == string(b) {
				t.Fatal("go.mod does not require github.com/btcsuite/btcd v0.25.0")
			}
			if err := os.WriteFile(p, []byte(changed), 0o644); err != nil {
				t.Fatal(err)
			}
			f.commitTool(t)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSyncFixture(t)
			c.change(t, f)
			f.mustFail(t, c.name, c.mentions, "--check")
		})
	}
}

// Spec §7 A-4, §4.4 and §4.5 step 2: a copied file importing a package of
// the backend that the tool does not have.
func TestSyncScriptRefusesForeignKoinvoteImport(t *testing.T) {
	cases := []struct{ file, content string }{
		{"internal/pkg/multisig/zz_drift_apierror.go", "package multisig\n\nimport (\n\t\"errors\"\n\n\tapierr \"koinvote/internal/apierror\"\n)\n\nvar errDrift = errors.New(\"drift\")\n\nconst codeDrift = apierr.Code\n"},
		{"internal/pkg/signature/zz_drift_service_test.go", "package signature\n\nimport _ \"koinvote/internal/service\"\n"},
	}
	for _, c := range cases {
		t.Run(filepath.Base(c.file), func(t *testing.T) {
			f := newSyncFixture(t)
			if err := os.WriteFile(filepath.Join(f.backend, c.file), []byte(c.content), 0o644); err != nil {
				t.Fatal(err)
			}
			f.commitBackend(t)
			// Sync stops before copying anything (step 2 comes before 3).
			f.mustFail(t, "sync", filepath.Base(c.file))
			f.mustFail(t, "--check", filepath.Base(c.file), "--check")
		})
	}
}

// Spec §7 A-6, §4.5 step 1: the backend checkout must be clean.
func TestSyncScriptRefusesDirtyBackend(t *testing.T) {
	cases := []struct {
		name  string
		dirty func(t *testing.T, f syncFixture)
	}{
		{"an untracked file outside the copied folders", func(t *testing.T, f syncFixture) {
			if err := os.WriteFile(filepath.Join(f.backend, "scratch.txt"), []byte("notes\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"a modified tracked file outside the copied folders", func(t *testing.T, f syncFixture) {
			p := filepath.Join(f.backend, "internal/apierror/apierror.go")
			if err := os.WriteFile(p, []byte("package apierror\n\nconst Code = 2\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"a staged file", func(t *testing.T, f syncFixture) {
			if err := os.WriteFile(filepath.Join(f.backend, "staged.txt"), []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			gitIn(t, f.backend, "add", "staged.txt")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSyncFixture(t)
			c.dirty(t, f)
			f.mustFail(t, "sync", "")
			f.mustFail(t, "--check", "", "--check")
		})
	}
}

// backendCheckoutEnv names a checkout of the Koinvote backend for
// TestSyncScriptCheckAgainstBackend.
const backendCheckoutEnv = "REPLY_VERIFIER_BACKEND"

// Taproot multisig spec §5.3 V-1, spec §7 A-1: --check against a checkout of
// the backend commit BACKEND_COMMIT records finds no difference, says so
// without a note about another commit, and writes nothing. It needs that
// checkout, so it runs only when given one:
//
//	REPLY_VERIFIER_BACKEND=<backend checkout> go test -run TestSyncScriptCheckAgainstBackend .
func TestSyncScriptCheckAgainstBackend(t *testing.T) {
	backend := os.Getenv(backendCheckoutEnv)
	if backend == "" {
		t.Skipf("set %s to a backend checkout to compare the copies with it", backendCheckoutEnv)
	}
	if os.Getenv(syncNestedEnv) == "1" {
		t.Skip("running inside a sync script run")
	}
	tool, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(tool, "BACKEND_COMMIT"))
	if err != nil {
		t.Fatal(err)
	}
	recorded, _, _ := strings.Cut(string(b), "\n")
	head, err := exec.Command("git", "-C", backend, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD in %s: %v", backend, err)
	}
	if got := strings.TrimSpace(string(head)); got != recorded {
		t.Fatalf("%s is at %s; BACKEND_COMMIT records %s. Check out that commit (git worktree add --detach <path> %.12s)", backend, got, recorded, recorded)
	}

	f := syncFixture{backend: backend, tool: tool}
	before := treeHash(t, tool)
	out, code := f.runScript(t, "--check", backend)
	if code != 0 {
		t.Errorf("--check exited %d\n%s", code, out)
	}
	if !strings.Contains(out, "No differences") || strings.Contains(out, "Note:") {
		t.Errorf("--check output:\n%s", out)
	}
	if treeHash(t, tool) != before {
		t.Error("--check changed the tool's files")
	}
}
