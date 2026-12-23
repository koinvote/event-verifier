//go:build unix

package main

// Answer v2 spec 1 item 1 and spec 4 item 8 (I-98 in the numbering of
// reply-verifier spec §7): internal/pkg/replytext is copied from the backend
// like internal/pkg/multisig and internal/pkg/signature, compared by
// --check, allowed as an import, and held by the copied manifest test.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSyncScriptCoversReplytext(t *testing.T) {
	t.Run("an exact copy with replytext passes --check", func(t *testing.T) {
		f := newSyncFixture(t)
		for _, dir := range []string{f.backend, f.tool} {
			if _, err := os.Stat(filepath.Join(dir, "internal/pkg/replytext/replytext.go")); err != nil {
				t.Fatalf("the fixture has no replytext: %v", err)
			}
		}
		out, code := f.runScript(t, "--check", f.backend)
		if code != 0 || !strings.Contains(out, "No differences") {
			t.Errorf("--check exited %d\n%s", code, out)
		}
	})
	t.Run("one byte changed in the tool's replytext", func(t *testing.T) {
		f := newSyncFixture(t)
		p := filepath.Join(f.tool, "internal/pkg/replytext/format.go")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		i := strings.Index(string(b), "// CheckCanonicalLine")
		if i < 0 {
			t.Fatal("no // CheckCanonicalLine comment in format.go")
		}
		b[i+3] = 'c' // "// checkCanonicalLine" in a comment
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		f.commitTool(t)
		f.mustFail(t, "--check", "format.go", "--check")
	})
	t.Run("one byte changed in the tool's replytext testdata", func(t *testing.T) {
		f := newSyncFixture(t)
		p := filepath.Join(f.tool, "internal/pkg/replytext/testdata/answer-v2-vectors.json")
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		b[len(b)-2] ^= 0x01
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		f.commitTool(t)
		f.mustFail(t, "--check", "answer-v2-vectors.json", "--check")
	})
	t.Run("replytext missing from the tool", func(t *testing.T) {
		f := newSyncFixture(t)
		if err := os.RemoveAll(filepath.Join(f.tool, "internal/pkg/replytext")); err != nil {
			t.Fatal(err)
		}
		f.commitTool(t)
		f.mustFail(t, "--check", "replytext", "--check")
	})
	t.Run("a backend without replytext", func(t *testing.T) {
		f := newSyncFixture(t)
		if err := os.RemoveAll(filepath.Join(f.backend, "internal/pkg/replytext")); err != nil {
			t.Fatal(err)
		}
		f.commitBackend(t)
		f.mustFail(t, "sync", "internal/pkg/replytext")
		f.mustFail(t, "--check", "internal/pkg/replytext", "--check")
	})
	t.Run("a copied file may import replytext", func(t *testing.T) {
		f := newSyncFixture(t)
		src := "package multisig\n\nimport \"koinvote/internal/pkg/replytext\"\n\nconst answerVersion = replytext.AnswerVersion\n"
		if err := os.WriteFile(filepath.Join(f.backend, "internal/pkg/multisig/zz_uses_replytext.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		f.commitBackend(t)
		// --check reports the new file as a difference, not as an import
		// reply-verifier cannot carry.
		out, code := f.runScript(t, "--check", f.backend)
		if code == 0 || !strings.Contains(out, "zz_uses_replytext.go") || strings.Contains(out, "cannot copy") {
			t.Errorf("--check exited %d\n%s", code, out)
		}
	})
}

// The copied TestReplyVerifierManifest covers replytext: in a copy of this
// module it passes as it is, and fails, naming the file, once one byte of
// the replytext copy is changed.
func TestManifestCoversReplytextCopy(t *testing.T) {
	if os.Getenv(syncNestedEnv) == "1" {
		t.Skip("running inside a sync script run")
	}
	src, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	mod := filepath.Join(t.TempDir(), "reply-verifier")
	copyTree(t, src, mod, func(rel string) bool {
		return rel == "verify-reply" || rel == "verify-reply.exe" || rel == ".git"
	})
	run := func() (string, error) {
		return goCmd(t, mod, 5*time.Minute, "test", "-count=1", "-run", "^TestReplyVerifierManifest$", "./internal/pkg/multisig")
	}
	if out, err := run(); err != nil {
		t.Fatalf("the manifest test fails on an exact copy: %v\n%s", err, out)
	}

	p := filepath.Join(mod, "internal/pkg/replytext/answer.go")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(b), "// AnswerLine")
	if i < 0 {
		t.Fatal("no // AnswerLine comment in answer.go")
	}
	b[i+3] = 'a' // "// answerLine" in a comment
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := run()
	if err == nil {
		t.Fatalf("the manifest test passes with a changed replytext copy\n%s", out)
	}
	if !strings.Contains(out, "internal/pkg/replytext/answer.go") {
		t.Errorf("the failure does not name internal/pkg/replytext/answer.go:\n%s", out)
	}
}
