package tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// GO-2024-3288 concerns DKLS/OT. Check transitive production imports too,
// since an adapter could pull in another protocol through a helper package.
func TestWalletdTaurusDependencyGraphExcludesOT(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-deps", "./cmd/walletd")
	cmd.Dir = ".."
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("list walletd dependencies: %v\n%s", err, output)
	}
	for _, name := range strings.Fields(string(output)) {
		_, pkg, ok := strings.Cut(name, "/multi-party-sig/")
		if ok && (strings.HasPrefix(pkg+"/", "protocols/doerner/") || strings.HasPrefix(pkg+"/", "internal/ot/")) {
			t.Errorf("unexpected OT dependency in walletd: %s", name)
		}
	}
}

func TestTaurusImportsStayInCMPAdapter(t *testing.T) {
	root := ".."
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "vendor" || entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		inside := strings.HasPrefix(filepath.ToSlash(rel), "internal/adapters/mpc/tauruscmp/")
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		vendor := map[string]bool{}
		for _, imp := range file.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(name, "github.com/taurusgroup/multi-party-sig/") && !strings.HasPrefix(name, "github.com/taurushq-io/multi-party-sig/") {
				continue
			}
			if !inside {
				t.Errorf("Taurus import outside adapter: %s", rel)
				continue
			}
			alias := filepath.Base(name)
			if imp.Name != nil {
				alias = imp.Name.Name
			}
			vendor[alias] = true
			if alias == "." {
				t.Errorf("unqualified Taurus import: %s", rel)
			}
		}
		if !inside || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		check := func(n ast.Node) {
			ast.Inspect(n, func(n ast.Node) bool {
				s, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := s.X.(*ast.Ident)
				if ok && vendor[id.Name] {
					t.Errorf("Taurus type in public adapter signature: %s (%s.%s)", rel, id.Name, s.Sel.Name)
				}
				return true
			})
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() {
					check(d.Type)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name.IsExported() {
						check(ts.Type)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
