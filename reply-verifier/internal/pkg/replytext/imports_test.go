package replytext_test

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The public verifier takes a byte-for-byte copy of this package, tests
// included, and has none of this module's other packages and none of its
// dependencies. So every file here, _test.go files too, imports the
// standard library only: a path whose first element has no dot.
func TestThePackageImportsTheStandardLibraryOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files: %v", err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: import %s: %v", name, imp.Path.Value, err)
			}
			if path == "koinvote/internal/pkg/replytext" {
				continue // the package itself, from its external tests
			}
			first, _, _ := strings.Cut(path, "/")
			if strings.Contains(first, ".") || strings.HasPrefix(path, "koinvote/") {
				t.Errorf("%s imports %s, which is not the standard library", name, path)
			}
		}
	}
}
