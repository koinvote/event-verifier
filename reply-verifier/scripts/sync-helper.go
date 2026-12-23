//go:build ignore

// Command sync-helper is the part of sync-from-backend.sh that reads Go
// source, go.mod and JSON, which a shell script cannot do reliably. It uses
// the standard library only and is run with go run; the build tag keeps it
// out of the module's packages.
//
//	go run scripts/sync-helper.go imports <backend checkout> <dir>...
//	go run scripts/sync-helper.go modules <manifest.json> <go.mod>
//	go run scripts/sync-helper.go require-args <manifest.json>
//
// imports applies the rule of the backend's TestReplyVerifierManifest
// (internal/pkg/multisig/reply_verifier_manifest_test.go): every .go file
// under the copied directories, testdata included, read with go/parser, may
// import no koinvote package other than the four reply-verifier has. It also
// refuses anything that is not a directory or a regular file, as that test
// does. It prints one line per offending import or file.
//
// modules compares the versions the backend's manifest records with the
// require lines of reply-verifier's go.mod, read with go mod edit -json, and
// refuses a replace directive for any of them (the manifest test does too).
// It prints one line per difference.
//
// require-args prints path@version for each module of the manifest, one per
// line, for go mod edit -require.
//
// Exit status: 0 nothing found, 1 differences printed, 2 the helper could not
// do its job (message on stderr).
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// allowedKoinvoteImports is rvmAllowedKoinvoteImports of the manifest test.
var allowedKoinvoteImports = map[string]bool{
	"koinvote/internal/config":        true,
	"koinvote/internal/pkg/multisig":  true,
	"koinvote/internal/pkg/signature": true,
	"koinvote/internal/pkg/replytext": true,
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: sync-helper imports|modules|require-args ...")
	}
	var found []string
	var err error
	switch args := os.Args[2:]; os.Args[1] {
	case "imports":
		if len(args) < 2 {
			fail("usage: sync-helper imports <backend checkout> <dir>...")
		}
		found, err = foreignImports(args[0], args[1:])
	case "modules":
		if len(args) != 2 {
			fail("usage: sync-helper modules <manifest.json> <go.mod>")
		}
		found, err = moduleDifferences(args[0], args[1])
	case "require-args":
		if len(args) != 1 {
			fail("usage: sync-helper require-args <manifest.json>")
		}
		var modules map[string]string
		if modules, err = manifestModules(args[0]); err == nil {
			for _, path := range sortedKeys(modules) {
				fmt.Printf("%s@%s\n", path, modules[path])
			}
		}
	default:
		fail("unknown command " + strconv.Quote(os.Args[1]))
	}
	if err != nil {
		fail(err.Error())
	}
	for _, line := range found {
		fmt.Println(line)
	}
	if len(found) > 0 {
		os.Exit(1)
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "sync-helper: "+msg)
	os.Exit(2)
}

// foreignImports walks each dir (relative to root) and returns a line for
// every import of a koinvote package reply-verifier does not carry, and for
// every entry that is neither a directory nor a regular file.
func foreignImports(root string, dirs []string) ([]string, error) {
	var found []string
	fset := token.NewFileSet()
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				found = append(found, fmt.Sprintf("  %s is not a regular file (%v); the copies are plain files", rel, d.Type()))
				return nil
			}
			if !strings.HasSuffix(rel, ".go") {
				return nil
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			f, err := parser.ParseFile(fset, rel, src, parser.ImportsOnly)
			if err != nil {
				return fmt.Errorf("read the imports of %s: %v", rel, err)
			}
			for _, spec := range f.Imports {
				imp, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return fmt.Errorf("%s: import %s: %v", rel, spec.Path.Value, err)
				}
				if (imp == "koinvote" || strings.HasPrefix(imp, "koinvote/")) && !allowedKoinvoteImports[imp] {
					found = append(found, fmt.Sprintf("  %s imports %s", rel, imp))
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(found)
	return found, nil
}

// manifestModules reads the "modules" object of the backend's
// reply-verifier-manifest.json.
func manifestModules(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m struct {
		Schema  string            `json:"schema"`
		Modules map[string]string `json:"modules"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if m.Schema != "koinvote/reply-verifier-manifest/v1" {
		return nil, fmt.Errorf("%s: schema %q; this script reads koinvote/reply-verifier-manifest/v1", path, m.Schema)
	}
	if len(m.Modules) == 0 {
		return nil, fmt.Errorf("%s records no modules", path)
	}
	return m.Modules, nil
}

// moduleDifferences compares the manifest's module versions with the
// require lines of goMod.
func moduleDifferences(manifestPath, goMod string) ([]string, error) {
	want, err := manifestModules(manifestPath)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("go", "mod", "edit", "-json", goMod)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go mod edit -json %s: %v\n%s", goMod, err, stderr.String())
	}
	var mod struct {
		Require []struct{ Path, Version string }
		Replace []struct{ Old struct{ Path string } }
	}
	if err := json.Unmarshal(out, &mod); err != nil {
		return nil, fmt.Errorf("go mod edit -json %s: %v", goMod, err)
	}
	have := map[string]string{}
	for _, r := range mod.Require {
		have[r.Path] = r.Version
	}
	replaced := map[string]bool{}
	for _, r := range mod.Replace {
		replaced[r.Old.Path] = true
	}

	var found []string
	for _, path := range sortedKeys(want) {
		got, ok := have[path]
		switch {
		case !ok:
			found = append(found, fmt.Sprintf("  %s: %s in the backend manifest, not required in %s", path, want[path], goMod))
		case got != want[path]:
			found = append(found, fmt.Sprintf("  %s: %s in the backend manifest, %s in %s", path, want[path], got, goMod))
		}
		if replaced[path] {
			found = append(found, fmt.Sprintf("  %s: %s has a replace directive for it", path, goMod))
		}
	}
	return found, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
