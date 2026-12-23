package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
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

// releases lists every release, oldest first: the version, the backend
// commit BACKEND_COMMIT records, and the SHA-256 of the manifest copied from
// that commit (internal/pkg/multisig/testdata/reply-verifier-manifest.json,
// which holds the SHA-256 of every other copied file and the module versions;
// the copied TestReplyVerifierManifest checks the copies against it). A sync
// adds a row (spec §5.5: every sync raises the version); a release that took
// no new copies adds one too, with the commit and the manifest of the row
// before it.
var releases = []struct {
	version, backendCommit, manifestSHA256 string
}{
	{"1.0.0", "9a80f1d12684b8b23fdd5e4f675fcaf8a3519bcd", "54f01b3584cc4fc22b2e414811133921d76340c570dc3e2615a4847e331c970c"},
	// bc1p (taproot script-path) multisig is accepted: MINOR (taproot
	// multisig spec §3.11).
	{"1.1.0", "d9b0271430a3a233c1bbe9252aa1ff4c52576414", "488defb658a3ca6dde4cec6fb2f0c2cfaa7792583f98c39e694f485c53448ab0"},
	// The second plaintext format (type:reply) is read and its answer
	// checked through the SHA-256 preimage, and v1 plaintexts with an
	// account part are read: MINOR (spec 5).
	{"1.2.0", "d6580b24729e3045b3bb5fc5283ba397ed249f0e", "0e946ef5756c6fb68ff91f6c72c9e820d245e5b326fae64a1f5861641c520657"},
	// The copies of 1.2.0, not synced again: three questions unless --answer
	// asks the fourth, and the tool's own lines broken at spaces on a
	// terminal: PATCH.
	{"1.2.1", "d6580b24729e3045b3bb5fc5283ba397ed249f0e", "0e946ef5756c6fb68ff91f6c72c9e820d245e5b326fae64a1f5861641c520657"},
}

func parseVersion(t *testing.T, v string) [3]int {
	t.Helper()
	m := regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`).FindStringSubmatch(v)
	if m == nil {
		t.Fatalf("version %q is not x.y.z", v)
	}
	var out [3]int
	for i := range out {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			t.Fatal(err)
		}
		out[i] = n
	}
	return out
}

func versionLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// Taproot multisig spec §5.3 V-1 and V-7, spec §5.5: BACKEND_COMMIT names
// the backend commit the copies were synced from (the manifest copied with
// them is that commit's), and toolVersion is the release made with it, or a
// PATCH release after it.
func TestReleaseMatchesBackendCommit(t *testing.T) {
	hex40 := regexp.MustCompile(`^[0-9a-f]{40}$`)
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for i, r := range releases {
		if !hex40.MatchString(r.backendCommit) || !hex64.MatchString(r.manifestSHA256) {
			t.Fatalf("releases[%d] (%s): commit %q, manifest SHA-256 %q", i, r.version, r.backendCommit, r.manifestSHA256)
		}
		if i > 0 && !versionLess(parseVersion(t, releases[i-1].version), parseVersion(t, r.version)) {
			t.Fatalf("releases[%d]: version %s does not come after %s", i, r.version, releases[i-1].version)
		}
	}
	last := releases[len(releases)-1]

	want, got := parseVersion(t, last.version), parseVersion(t, toolVersion)
	if got[0] != want[0] || got[1] != want[1] || got[2] < want[2] {
		t.Errorf("toolVersion is %s; the newest release is %s (backend %.12s), so it must be %d.%d.x with x >= %d. "+
			"A sync raises the version and adds its row to releases (spec §5.5)", toolVersion, last.version, last.backendCommit, want[0], want[1], want[2])
	}

	b, err := os.ReadFile("BACKEND_COMMIT")
	if err != nil {
		t.Fatal(err)
	}
	commit, _, _ := strings.Cut(string(b), "\n")
	if commit != last.backendCommit {
		t.Errorf("BACKEND_COMMIT records %s; the newest release (%s) was synced from %s", commit, last.version, last.backendCommit)
	}

	manifest, err := os.ReadFile("internal/pkg/multisig/testdata/reply-verifier-manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(manifest)
	if h := hex.EncodeToString(sum[:]); h != last.manifestSHA256 {
		t.Errorf("the copied manifest's SHA-256 is %s; the backend's manifest at %.12s (release %s) is %s. "+
			"The copies are not the ones of the commit BACKEND_COMMIT names", h, last.backendCommit, last.version, last.manifestSHA256)
	}
}

// Taproot multisig spec §3.11: the README tells users to try every example,
// the bc1p multisig one included, and no longer says bc1p multisig is not
// accepted.
func TestReadmeExamplesAndTaproot(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{"multisig-tr-2of3.txt": true}
	entries, err := os.ReadDir("examples")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		names[e.Name()] = true
	}
	for name := range names {
		if !bytes.Contains(readme, []byte("./verify-reply < examples/"+name)) {
			t.Errorf("README does not tell users to run ./verify-reply < examples/%s", name)
		}
	}
	if bytes.Contains(readme, []byte("addresses are not accepted yet")) {
		t.Error("README still says multisig bc1p addresses are not accepted")
	}
}

// Answer v2 spec 2.6: the README's list of flags names --preimage-file with
// the sentence the usage text has (spec 6.3 makes the usage text's an
// imperative; the README's list may keep its own form of the verb).
func TestReadmeNamesPreimageFile(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"`--preimage-file <file>`", "the SHA-256 preimage line from a file, byte for byte"} {
		if !bytes.Contains(readme, []byte(want)) {
			t.Errorf("README does not contain %q", want)
		}
	}
}

// Answer v2 spec 6.1 item 2 and 6.3: the README says the verdict is the
// first and the last line, and its first-format example shows the
// Plaintext line and the verdict again at the end.
func TestReadmeOutputExample(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Signature: valid. This address is a 2-of-3 multisig; the signature contains 2 valid signatures over exactly this plaintext.\n" +
			"Plaintext: a Koinvote reply in the first format: it names the answer by the answer's own SHA-256.\n" +
			"Answer: matches. Its SHA-256 (85a39ab345d672ff8ca9b9c6876f3adcacf45ee7c1e2dbd2408fd338bd55e07e) is the one in the plaintext.\n" +
			"Verification passed.\n",
	} {
		if !bytes.Contains(readme, []byte(want)) {
			t.Errorf("README does not contain %q", want)
		}
	}
	if !bytes.Contains(bytes.ToLower(readme), []byte("last line")) {
		t.Error("README does not say that the last line is the verdict too")
	}
}

// Answer v2 spec 6.5 and 6.6: the README says that with input from a file or
// a pipe only the lines needed are read and the rest is not used, and no
// longer promises a note about the rest.
func TestReadmePipeModeReadsOnlyWhatItNeeds(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"more input followed", "Anything after them is not read"} {
		if bytes.Contains(readme, []byte(gone)) {
			t.Errorf("README still says %q", gone)
		}
	}
	if !bytes.Contains(bytes.ToLower(readme), []byte("not used")) {
		t.Error("README does not say that input after the lines the tool needs is not used")
	}
}

// Answer v2 spec 6.6: the README's changes in 1.2.0 tell that the values a
// receipt names (version, algorithm, key ID) are shown another way.
func TestReadmeChangesNameReceiptValues(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, changes, ok := bytes.Cut(readme, []byte("## Changes in 1.2.0"))
	if !ok {
		t.Fatal("README has no Changes in 1.2.0")
	}
	if i := bytes.Index(changes, []byte("\n## ")); i >= 0 {
		changes = changes[:i]
	}
	lower := bytes.ToLower(changes)
	if !bytes.Contains(lower, []byte("receipt")) || !(bytes.Contains(lower, []byte("version")) || bytes.Contains(lower, []byte("key id"))) {
		t.Errorf("Changes in 1.2.0 do not mention how a receipt's version or key ID is shown:\n%s", changes)
	}
}

// Answer v2 spec 6.7 item 3: the README gives the Note printed on a
// narrow terminal, word for word, tells how long lines typed are shown
// (" … (N characters)"), and its changes in 1.2.0 name the Detail lines and
// the echo.
func TestReadmeNarrowTerminalAndEcho(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	flat := strings.Join(strings.Fields(string(readme)), " ")
	note := "Note: this window is narrower than 80 columns, so long lines wrap. The first and the last line are the result."
	if !strings.Contains(flat, note) {
		t.Errorf("README does not give the Note %q", note)
	}
	if !strings.Contains(flat, " characters)") || !strings.Contains(flat, "… (") {
		t.Error(`README does not show how a long line typed is told (" … (N characters)")`)
	}
	_, changes, ok := strings.Cut(string(readme), "## Changes in 1.2.0")
	if !ok {
		t.Fatal("README has no Changes in 1.2.0")
	}
	if i := strings.Index(changes, "\n## "); i >= 0 {
		changes = changes[:i]
	}
	if !strings.Contains(changes, "Detail:") || !strings.Contains(strings.ToLower(changes), "echo") {
		t.Errorf("Changes in 1.2.0 do not name the Detail line and the echo:\n%s", changes)
	}
}

// Answer v2 spec 6.8 item 3: where the README says a value's text cannot
// start a row (or be folded to the start of one), it says so for windows
// of 20 columns or more.
func TestReadmeNamesTheTwentyColumns(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	flat := strings.Join(strings.Fields(string(readme)), " ")
	found := false
	for _, s := range strings.Split(flat, ". ") {
		claim := strings.Contains(s, "start a row") || strings.Contains(s, "start of a row")
		negated := strings.Contains(s, "cannot") || strings.Contains(s, "never") || strings.Contains(s, "not ")
		if claim && negated && strings.Contains(s, "20") {
			found = true
		}
	}
	if !found {
		t.Error("README says a value's text cannot start a row without saying the window must be 20 columns or more")
	}
}
