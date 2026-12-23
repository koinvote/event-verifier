package multisig

// The drift alarm for reply-verifier (reply-verifier spec §4.4).
//
// github.com/koinvote/event-verifier carries, under reply-verifier/,
// byte-for-byte copies of every file under internal/pkg/multisig,
// internal/pkg/signature and internal/pkg/replytext - code, tests and
// testdata - so that a reply's signature, its plaintext and the answer hash
// in it can be checked by the same code that accepted them. Copies
// maintained by hand drift, and nothing else in either repository would
// notice.
//
// This does not prevent drift. It makes it loud: the manifest records the
// SHA-256 of each copied file and the version of each third-party module they
// import, and this test fails when either no longer matches.
//
//   - go test ./internal/pkg/multisig -run TestReplyVerifierManifest
//     recomputes the manifest in memory and fails if the file differs.
//   - UPDATE_GOLDEN=1 go test ./internal/pkg/multisig -run TestReplyVerifierManifest
//     rewrites it. Only in the backend: reply-verifier must never regenerate
//     its copy.
//
// The same file runs unchanged in event-verifier/reply-verifier, whose go.mod
// is also "module koinvote" and whose copies sit at the same paths. There it
// fails when someone edits a copy, or when its module versions differ from
// the backend's.
//
// Every identifier here starts with rvm so nothing collides with the package
// or its other tests.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	// rvmRoot is the module root, seen from this package's directory (where
	// go test runs). Every other path below is relative to it and written
	// with forward slashes.
	rvmRoot = "../../.."

	// rvmManifestPath is the only file under the copied directories that the
	// manifest leaves out: it cannot contain its own hash.
	rvmManifestPath = "internal/pkg/multisig/testdata/reply-verifier-manifest.json"

	rvmModulePath = "koinvote"
	rvmSchema     = "koinvote/reply-verifier-manifest/v1"
	rvmNote       = "github.com/koinvote/event-verifier/reply-verifier carries byte-for-byte copies of these files. After an intended change: UPDATE_GOLDEN=1 go test ./internal/pkg/multisig -run TestReplyVerifierManifest, then sync that repository with reply-verifier/scripts/sync-from-backend.sh."
	rvmRegenerate = "UPDATE_GOLDEN=1 go test ./internal/pkg/multisig -run TestReplyVerifierManifest"
)

// rvmCopiedDirs are copied whole, recursively.
var rvmCopiedDirs = []string{"internal/pkg/multisig", "internal/pkg/signature", "internal/pkg/replytext"}

// rvmAllowedKoinvoteImports are the packages of this module that exist in
// reply-verifier: the copied ones, and internal/config, which there is a
// stub declaring only the types the copies read.
var rvmAllowedKoinvoteImports = map[string]bool{
	"koinvote/internal/config":        true,
	"koinvote/internal/pkg/multisig":  true,
	"koinvote/internal/pkg/replytext": true,
	"koinvote/internal/pkg/signature": true,
}

// rvmPinnedModules are recorded although no copied file imports them, because
// their code runs inside the checks: btcec does its curve arithmetic in
// secp256k1, and btcutil's Hash160 (P2SH and P2WPKH addresses) is
// golang.org/x/crypto's RIPEMD-160. Without the pin, go mod tidy in
// reply-verifier may pick a different x/crypto than the backend's and the
// manifest would not notice.
var rvmPinnedModules = map[string]string{
	"github.com/decred/dcrd/dcrec/secp256k1/v4": "btcec does its curve arithmetic there",
	"golang.org/x/crypto":                       "btcutil's Hash160 uses its RIPEMD-160",
}

type rvmFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type rvmManifest struct {
	Schema  string            `json:"schema"`
	Note    string            `json:"note"`
	Files   []rvmFile         `json:"files"`
	Modules map[string]string `json:"modules"`
}

func TestReplyVerifierManifest(t *testing.T) {
	got := rvmBuild(t)
	// Built twice: nothing in it may depend on map order or walk order.
	if again := rvmBuild(t); !bytes.Equal(got, again) {
		t.Fatalf("two builds of the manifest differ")
	}

	manifestFile := filepath.Join(rvmRoot, filepath.FromSlash(rvmManifestPath))
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll(filepath.Dir(manifestFile), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(manifestFile, got, 0o644); err != nil {
			t.Fatalf("write manifest: %v", err)
		}
		t.Logf("%s rewritten: commit it with the change, then sync event-verifier with its reply-verifier/scripts/sync-from-backend.sh (ask the event-verifier owner before opening that pull request)", rvmManifestPath)
		return
	}

	want, err := os.ReadFile(manifestFile)
	if err != nil {
		t.Fatalf("read manifest: %v (in the backend, regenerate with %s; in reply-verifier, re-run scripts/sync-from-backend.sh)", err, rvmRegenerate)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf(`the files reply-verifier copies no longer match %s.

github.com/koinvote/event-verifier carries byte-for-byte copies of every file
under internal/pkg/multisig, internal/pkg/signature and internal/pkg/replytext
(tests and testdata included) in reply-verifier/, and builds them against the
module versions recorded in this manifest. What differs from the manifest:

%s
In the Koinvote backend - a change here is fine on purpose and a problem by
accident, so:

  1. Confirm the change is the one you meant.
  2. Regenerate:  %s
     and commit the new manifest with the change.
  3. Bring reply-verifier up to date: in event-verifier, run
     reply-verifier/scripts/sync-from-backend.sh <backend checkout>, bump
     reply-verifier's version and open a pull request there - ask the
     event-verifier owner before opening it. Until then, once this change
     is deployed, the published tool checks replies with different code
     than the backend that accepts them.

In event-verifier/reply-verifier, never regenerate the manifest: the copies
must be the backend's. Undo the local edit, or re-run
scripts/sync-from-backend.sh against the backend commit you mean to carry.`,
			rvmManifestPath, rvmDescribe(got, want), rvmRegenerate)
	}
}

// rvmBuild computes the manifest from the files on disk and ../../../go.mod.
func rvmBuild(t *testing.T) []byte {
	t.Helper()
	root := os.DirFS(rvmRoot)

	goModBytes, err := fs.ReadFile(root, "go.mod")
	if err != nil {
		t.Fatalf("read %s/go.mod: %v", rvmRoot, err)
	}
	goMod, err := rvmParseGoMod(goModBytes)
	if err != nil {
		t.Fatalf("parse %s/go.mod: %v", rvmRoot, err)
	}
	if goMod.module != rvmModulePath {
		t.Fatalf("%s/go.mod declares module %q, not %q: this test must run in the backend or in event-verifier/reply-verifier, with this package at internal/pkg/multisig", rvmRoot, goMod.module, rvmModulePath)
	}

	files, importers := rvmScan(t, root)

	var forbidden, unresolved []string
	modules := map[string]string{}
	for _, imp := range rvmSortedKeys(importers) {
		switch {
		case imp == rvmModulePath || strings.HasPrefix(imp, rvmModulePath+"/"):
			if !rvmAllowedKoinvoteImports[imp] {
				for _, f := range importers[imp] {
					forbidden = append(forbidden, fmt.Sprintf("  %s imports %s", f, imp))
				}
			}
		case rvmIsStandardLibrary(imp):
		default:
			mod := goMod.moduleFor(imp)
			if mod == "" {
				unresolved = append(unresolved, fmt.Sprintf("  %s (imported by %s)", imp, strings.Join(importers[imp], ", ")))
				continue
			}
			modules[mod] = goMod.require[mod]
		}
	}
	if len(forbidden) > 0 {
		sort.Strings(forbidden)
		t.Fatalf(`reply-verifier cannot carry these imports:

%s

github.com/koinvote/event-verifier copies internal/pkg/multisig,
internal/pkg/signature and internal/pkg/replytext byte for byte and nothing
else from this module, apart from a stub of internal/config that declares only
the types the copies read. So a copied file may import only these koinvote
packages:

  koinvote/internal/config
  koinvote/internal/pkg/multisig
  koinvote/internal/pkg/replytext
  koinvote/internal/pkg/signature

reply-verifier cannot copy any other, and its copies would stop compiling.
Remove the dependency, or discuss it before adding it.`, strings.Join(forbidden, "\n"))
	}
	if len(unresolved) > 0 {
		t.Fatalf(`no require line in %s/go.mod provides these imports of the copied files:

%s

The manifest records the version of each third-party module the copies import,
read from go.mod. Run go mod tidy.`, rvmRoot, strings.Join(unresolved, "\n"))
	}
	for _, mod := range rvmSortedKeys(rvmPinnedModules) {
		version, ok := goMod.require[mod]
		if !ok {
			t.Fatalf("%s/go.mod does not require %s. The manifest pins it because %s; run go mod tidy.", rvmRoot, mod, rvmPinnedModules[mod])
		}
		modules[mod] = version
	}
	for _, mod := range rvmSortedKeys(modules) {
		if goMod.replaced[mod] {
			t.Fatalf(`%s/go.mod has a replace directive for %s.

The manifest records a version for each module the copies build against, and a
replace makes that version say nothing about the code that is built: the
backend and reply-verifier could compile different code under the same
manifest. Remove the replace, or change this test and
reply-verifier/scripts/sync-from-backend.sh to carry it.`, rvmRoot, mod)
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rvmManifest{
		Schema:  rvmSchema,
		Note:    rvmNote,
		Files:   files,
		Modules: modules,
	}); err != nil {
		t.Fatalf("encode: %v", err)
	}
	return buf.Bytes()
}

// rvmScan hashes every file under the copied directories except the manifest,
// sorted by path, and collects the imports of the .go files among them
// (testdata included), read with go/parser: the packages hold strings such as
// "koinvote/multisig-lookup/v1" that are not imports. importers maps each
// import path to the files that import it.
func rvmScan(t *testing.T, root fs.FS) (files []rvmFile, importers map[string][]string) {
	t.Helper()
	importers = map[string][]string{}
	fset := token.NewFileSet()
	for _, dir := range rvmCopiedDirs {
		err := fs.WalkDir(root, dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || path == rvmManifestPath {
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("%s is not a regular file (%v): the copies are plain files", path, d.Type())
			}
			data, err := fs.ReadFile(root, path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			files = append(files, rvmFile{Path: path, SHA256: hex.EncodeToString(sum[:])})

			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, data, parser.ImportsOnly)
			if err != nil {
				return fmt.Errorf("read the imports of %s: %v", path, err)
			}
			for _, spec := range f.Imports {
				imp, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return fmt.Errorf("%s: import %s: %v", path, spec.Path.Value, err)
				}
				importers[imp] = append(importers[imp], path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	for imp := range importers {
		sort.Strings(importers[imp])
	}
	return files, importers
}

// rvmIsStandardLibrary follows the go command's rule: a path whose first
// element has no dot is the standard library (or this module, checked first).
func rvmIsStandardLibrary(importPath string) bool {
	first, _, _ := strings.Cut(importPath, "/")
	return !strings.Contains(first, ".")
}

// rvmGoMod is the part of a go.mod this test reads.
type rvmGoMod struct {
	module   string
	require  map[string]string // module path -> version, from every require
	replaced map[string]bool   // module paths on the left of a replace
}

// moduleFor returns the longest required module path that is importPath or a
// prefix of it at a path boundary, or "" when none is.
func (m rvmGoMod) moduleFor(importPath string) string {
	best := ""
	for mod := range m.require {
		if (importPath == mod || strings.HasPrefix(importPath, mod+"/")) && len(mod) > len(best) {
			best = mod
		}
	}
	return best
}

// rvmParseGoMod reads go.mod line by line: the module line, require and
// replace in both the single-line and the ( ... ) block form, with //
// comments (// indirect among them) dropped. Other directives are skipped. A
// require or replace line it cannot read is an error rather than a guess.
func rvmParseGoMod(data []byte) (rvmGoMod, error) {
	m := rvmGoMod{require: map[string]string{}, replaced: map[string]bool{}}
	block := "" // the directive of the ( ... ) block being read, if any
	for i, line := range strings.Split(string(data), "\n") {
		if c := strings.Index(line, "//"); c >= 0 {
			line = line[:c]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var err error
		switch {
		case block != "" && line == ")":
			block = ""
		case block != "":
			err = m.directive(block, strings.Fields(line))
		case strings.HasSuffix(line, "("):
			block = strings.TrimSpace(strings.TrimSuffix(line, "("))
		default:
			fields := strings.Fields(line)
			err = m.directive(fields[0], fields[1:])
		}
		if err != nil {
			return m, fmt.Errorf("line %d: %v", i+1, err)
		}
	}
	if block != "" {
		return m, fmt.Errorf("the %s ( block is not closed", block)
	}
	if m.module == "" {
		return m, fmt.Errorf("no module line")
	}
	return m, nil
}

func (m *rvmGoMod) directive(verb string, args []string) error {
	switch verb {
	case "module":
		if len(args) != 1 {
			return fmt.Errorf("module: want one path, got %q", args)
		}
		path, err := rvmUnquote(args[0])
		if err != nil {
			return err
		}
		m.module = path
	case "require":
		if len(args) != 2 {
			return fmt.Errorf("require: want a module path and a version, got %q", args)
		}
		path, err := rvmUnquote(args[0])
		if err != nil {
			return err
		}
		version, err := rvmUnquote(args[1])
		if err != nil {
			return err
		}
		if old, dup := m.require[path]; dup && old != version {
			return fmt.Errorf("%s is required at both %s and %s", path, old, version)
		}
		m.require[path] = version
	case "replace":
		if len(args) == 0 {
			return fmt.Errorf("replace: no module path")
		}
		path, err := rvmUnquote(args[0])
		if err != nil {
			return err
		}
		m.replaced[path] = true
	}
	return nil
}

// rvmUnquote accepts a go.mod token written bare or as a Go string literal.
func rvmUnquote(s string) (string, error) {
	if strings.HasPrefix(s, `"`) || strings.HasPrefix(s, "`") {
		return strconv.Unquote(s)
	}
	return s, nil
}

// rvmDescribe lists what differs between the computed manifest and the file,
// for the failure message.
func rvmDescribe(got, want []byte) string {
	var g, w rvmManifest
	if err := json.Unmarshal(got, &g); err != nil {
		return fmt.Sprintf("  (cannot describe: %v)\n", err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		return fmt.Sprintf("  the manifest file is not valid JSON (%v)\n", err)
	}

	var b strings.Builder
	if g.Schema != w.Schema {
		fmt.Fprintf(&b, "  schema:   %q in the file, %q now\n", w.Schema, g.Schema)
	}
	if g.Note != w.Note {
		fmt.Fprintf(&b, "  note:     the file's note differs from this test's\n")
	}

	gotFiles, wantFiles := map[string]string{}, map[string]string{}
	for _, f := range g.Files {
		gotFiles[f.Path] = f.SHA256
	}
	for _, f := range w.Files {
		wantFiles[f.Path] = f.SHA256
	}
	for _, path := range rvmSortedKeys(rvmUnion(gotFiles, wantFiles)) {
		now, inGot := gotFiles[path]
		was, inWant := wantFiles[path]
		switch {
		case inGot && !inWant:
			fmt.Fprintf(&b, "  added:    %s\n", path)
		case !inGot && inWant:
			fmt.Fprintf(&b, "  removed:  %s\n", path)
		case now != was:
			fmt.Fprintf(&b, "  changed:  %s\n", path)
		}
	}

	for _, mod := range rvmSortedKeys(rvmUnion(g.Modules, w.Modules)) {
		now, inGot := g.Modules[mod]
		was, inWant := w.Modules[mod]
		switch {
		case inGot && !inWant:
			fmt.Fprintf(&b, "  module:   %s %s is now used\n", mod, now)
		case !inGot && inWant:
			fmt.Fprintf(&b, "  module:   %s (%s in the file) is no longer used\n", mod, was)
		case now != was:
			fmt.Fprintf(&b, "  module:   %s %s in the file, %s in go.mod now\n", mod, was, now)
		}
	}

	if b.Len() == 0 {
		return "  no file or module differs, only the manifest's layout (edited by hand?)\n"
	}
	return b.String()
}

func rvmUnion(a, b map[string]string) map[string]string {
	u := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		u[k] = v
	}
	for k, v := range b {
		u[k] = v
	}
	return u
}

func rvmSortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
