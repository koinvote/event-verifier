package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"koinvote/check"
)

func goCmd(t *testing.T, dir string, timeout time.Duration, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// Spec §7 A-9, §5.5: the version the binary prints and the README's.
func TestToolVersionMatchesReadme(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(toolVersion) {
		t.Fatalf("toolVersion %q is not x.y.z", toolVersion)
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^Version: (\S+)\s*$`).FindAllSubmatch(readme, -1)
	if len(m) != 1 {
		t.Fatalf("README has %d 'Version:' lines, want 1", len(m))
	}
	if string(m[0][1]) != toolVersion {
		t.Fatalf("README says %s, toolVersion is %s", m[0][1], toolVersion)
	}
}

// Spec §7 A-10, §3.7: the README's receipt key table is the built-in list.
func TestReadmeReceiptKeysMatchBuiltin(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	// "| kvpub_N | <44-character Base64> |", the cells possibly in backticks.
	row := regexp.MustCompile("(?m)^\\|\\s*`?(kvpub_\\d+)`?\\s*\\|\\s*`?([A-Za-z0-9+/]{43}=)`?\\s*\\|")
	inReadme := map[string]string{}
	for _, m := range row.FindAllSubmatch(readme, -1) {
		kid, key := string(m[1]), string(m[2])
		if prev, dup := inReadme[kid]; dup {
			t.Errorf("README lists %s twice (%s, %s)", kid, prev, key)
		}
		inReadme[kid] = key
	}
	if len(inReadme) == 0 {
		t.Fatal("README has no | kvpub_N | <key> | rows")
	}
	for kid, key := range inReadme {
		want, ok := check.BuiltinReceiptKeys[kid]
		if !ok {
			t.Errorf("README lists %s; the built-in list does not have it", kid)
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(key)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			t.Errorf("README key for %s is not Base64 of 32 bytes", kid)
			continue
		}
		if !bytes.Equal(raw, want) {
			t.Errorf("README key for %s is %s; the built-in one is %s", kid, key, base64.StdEncoding.EncodeToString(want))
		}
	}
	for kid := range check.BuiltinReceiptKeys {
		if _, ok := inReadme[kid]; !ok {
			t.Errorf("the built-in list has %s; the README does not list it", kid)
		}
	}
}

// Spec §7 A-11, §4.5 step 5, §5.5.
func TestBackendCommitAndVersionFlag(t *testing.T) {
	b, err := os.ReadFile("BACKEND_COMMIT")
	if err != nil {
		t.Fatal(err)
	}
	ls := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(ls) != 3 {
		t.Fatalf("BACKEND_COMMIT has %d lines, want 3 (SHA, branch, commit date)", len(ls))
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(ls[0]) {
		t.Errorf("BACKEND_COMMIT line 1 %q is not 40 lower-case hex digits", ls[0])
	}
	if strings.TrimSpace(ls[1]) == "" || ls[1] != strings.TrimSpace(ls[1]) {
		t.Errorf("BACKEND_COMMIT line 2 (branch) %q", ls[1])
	}
	if _, err := time.Parse(time.RFC3339, ls[2]); err != nil {
		t.Errorf("BACKEND_COMMIT line 3 %q is not an ISO 8601 date and time: %v", ls[2], err)
	}

	bin := filepath.Join(t.TempDir(), "verify-reply")
	if out, err := goCmd(t, ".", 5*time.Minute, "build", "-o", bin, "."); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "--version")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("--version: %v (stderr %q)", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("--version wrote to stderr: %q", stderr.String())
	}
	out := stdout.String()
	if !regexp.MustCompile(`^\d+\.\d+\.\d+ \(backend [0-9a-f]{12}\)\n$`).MatchString(out) {
		t.Fatalf("--version printed %q", out)
	}
	if want := toolVersion + " (backend " + ls[0][:12] + ")\n"; out != want {
		t.Errorf("--version printed %q, want %q", out, want)
	}
}

// Spec §7 A-3, §4.2: the config stand-in only declares types.
func TestConfigStubDeclaresOnlyTypes(t *testing.T) {
	files, err := filepath.Glob("internal/config/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files in internal/config (%v)", err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				t.Errorf("%s: func %s; internal/config may declare types and fields only (spec §4.2)", fset.Position(d.Pos()), d.Name.Name)
			case *ast.GenDecl:
				switch d.Tok {
				case token.TYPE:
				case token.IMPORT:
					// SPEC-AMBIGUITY: §4.2 allows "types and fields" only and
					// A-3 forbids FuncDecl. A field's type may need a
					// package, so a named import is allowed; a blank or dot
					// import would bring in behaviour, and var and const
					// declarations are refused.
					for _, spec := range d.Specs {
						if is := spec.(*ast.ImportSpec); is.Name != nil && (is.Name.Name == "_" || is.Name.Name == ".") {
							t.Errorf("%s: import %s %s in internal/config", fset.Position(is.Pos()), is.Name.Name, is.Path.Value)
						}
					}
				default:
					t.Errorf("%s: %s declaration; internal/config may declare types and fields only (spec §4.2)", fset.Position(d.Pos()), d.Tok)
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if fl, ok := n.(*ast.FuncLit); ok {
				t.Errorf("%s: function literal in internal/config", fset.Position(fl.Pos()))
			}
			return true
		})
	}
	if _, err := os.Stat("internal/config/config.go"); err != nil {
		t.Error(err)
	}
}

// Spec §7 A-7, D8: the repository root is untouched and does not see this
// module.
func TestRootModuleUnaffected(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	rootMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(rootMod, []byte("module github.com/koinvote/event-verifier\n")) {
		t.Fatalf("%s/go.mod is not event-verifier's", root)
	}

	git := exec.Command("git", "show", "origin/main:go.mod")
	git.Dir = root
	if mainMod, err := git.Output(); err != nil {
		t.Logf("origin/main:go.mod not available (%v); not compared", err)
	} else if !bytes.Equal(mainMod, rootMod) {
		t.Errorf("root go.mod differs from origin/main:go.mod (D8: the root is not touched)")
	}

	out, err := goCmd(t, root, 2*time.Minute, "list", "./...")
	if err != nil {
		t.Fatalf("go list ./... at the root: %v\n%s", err, out)
	}
	if strings.Contains(out, "reply-verifier") || regexp.MustCompile(`(?m)^koinvote(/|$)`).MatchString(out) {
		t.Errorf("the root module's packages include this module's:\n%s", out)
	}

	bin := filepath.Join(t.TempDir(), "verify-event")
	if out, err := goCmd(t, root, 5*time.Minute, "build", "-o", bin, "main.go"); err != nil {
		t.Errorf("go build -o verify-event main.go at the root: %v\n%s", err, out)
	}
	if out, err := goCmd(t, root, 10*time.Minute, "test", "./..."); err != nil {
		t.Errorf("go test ./... at the root: %v\n%s", err, out)
	}
}

// Spec §7 A-8, §2.11: nothing in the binary can open a network connection.
func TestNoNetworkPackages(t *testing.T) {
	out, err := goCmd(t, ".", 2*time.Minute, "list", "-deps", ".")
	if err != nil {
		t.Fatalf("go list -deps .: %v\n%s", err, out)
	}
	deps := strings.Fields(out)
	if len(deps) < 20 {
		t.Fatalf("go list -deps . listed only %d packages", len(deps))
	}
	for _, d := range deps {
		switch d {
		case "net/http", "crypto/tls", "net/rpc":
			t.Errorf("the binary depends on %s", d)
		}
	}
	for _, want := range []string{"koinvote/cli", "koinvote/check", "koinvote/internal/pkg/multisig", "koinvote/internal/pkg/signature"} {
		found := false
		for _, d := range deps {
			found = found || d == want
		}
		if !found {
			t.Errorf("go list -deps . does not list %s", want)
		}
	}
}
