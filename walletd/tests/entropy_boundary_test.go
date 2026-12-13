package tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// This guards first-party source policy, not arbitrary in-process tampering.
// No production file may select a predictable RNG or touch the mutable global
// crypto/rand.Reader; the production adapter calls crypto/rand.Read directly.
func entropyBoundaryViolations(file *ast.File) []string {
	var violations []string
	cryptoAliases := map[string]bool{}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if path == "math/rand" || strings.HasPrefix(path, "math/rand/") || path == "testing" || strings.HasPrefix(path, "testing/") {
			violations = append(violations, "test or predictable randomness import")
		}
		if path == "crypto/rand" {
			alias := "rand"
			if imp.Name != nil {
				alias = imp.Name.Name
			}
			if alias == "." {
				violations = append(violations, "dot-imported crypto/rand")
			}
			cryptoAliases[alias] = true
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if s, ok := node.(*ast.SelectorExpr); ok && s.Sel.Name == "Reader" {
			if id, ok := s.X.(*ast.Ident); ok && cryptoAliases[id.Name] {
				violations = append(violations, "mutable crypto/rand.Reader access")
			}
		}
		return true
	})
	return violations
}

func TestProductionEntropyBoundary(t *testing.T) {
	for _, root := range []string{"../internal", "../cmd"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			for _, v := range entropyBoundaryViolations(file) {
				t.Errorf("%s: %s", path, v)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestEntropyBoundaryDetectsOverrides(t *testing.T) {
	for _, tc := range []struct {
		source string
		bad    bool
	}{
		{`package p; import r "crypto/rand"; func f(){r.Reader = nil}`, true},
		{`package p; import "crypto/rand"; var r = rand.Reader`, true},
		{`package p; import . "crypto/rand"; var r = Reader`, true},
		{`package p; import "math/rand"; var r = rand.NewSource(1)`, true},
		{`package p; import "math/rand/v2"; var r = rand.NewPCG(1,2)`, true},
		{`package p; import _ "testing/cryptotest"`, true},
		{`package p; import r "crypto/rand"; func f(p []byte){_,_ = r.Read(p)}`, false},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", tc.source, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(entropyBoundaryViolations(file)) > 0; got != tc.bad {
			t.Fatalf("boundary verdict=%t want=%t", got, tc.bad)
		}
	}
}
