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

// First-party source policy only. It does not protect a process from arbitrary
// hostile code, indirect aliases or concurrent writes to upstream globals.
func mnemonicUsageViolations(file *ast.File, adapter bool) []string {
	var violations []string
	aliases := map[string]bool{}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if path != "github.com/cosmos/go-bip39" {
			continue
		}
		if !adapter {
			violations = append(violations, "BIP-39 dependency escaped adapter")
		}
		alias := "bip39"
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias == "." {
			violations = append(violations, "dot-imported BIP-39 dependency")
		}
		aliases[alias] = true
	}
	var upstream func(ast.Expr) bool
	upstream = func(expr ast.Expr) bool {
		switch node := expr.(type) {
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok && aliases[id.Name] {
				return true
			}
			return upstream(node.X)
		case *ast.IndexExpr:
			return upstream(node.X)
		case *ast.StarExpr:
			return upstream(node.X)
		case *ast.ParenExpr:
			return upstream(node.X)
		}
		return false
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.AssignStmt:
			for _, left := range node.Lhs {
				if upstream(left) {
					violations = append(violations, "upstream global write")
				}
			}
		case *ast.IncDecStmt:
			if upstream(node.X) {
				violations = append(violations, "upstream global write")
			}
		case *ast.CallExpr:
			if selector, ok := node.Fun.(*ast.SelectorExpr); ok {
				if id, ok := selector.X.(*ast.Ident); ok && aliases[id.Name] {
					if selector.Sel.Name == "NewEntropy" || selector.Sel.Name == "NewSeed" || selector.Sel.Name == "IsMnemonicValid" {
						violations = append(violations, "randomness or validation bypass")
					}
				} else if upstream(selector.X) {
					violations = append(violations, "upstream global mutator")
				}
			}
			if builtin, ok := node.Fun.(*ast.Ident); ok && len(node.Args) > 0 && upstream(node.Args[0]) {
				if builtin.Name == "clear" || builtin.Name == "copy" || builtin.Name == "delete" {
					violations = append(violations, "upstream global mutation")
				}
			}
		}
		return true
	})
	return violations
}

func TestProductionMnemonicDependencyBoundary(t *testing.T) {
	err := filepath.WalkDir("../internal", func(path string, entry fs.DirEntry, err error) error {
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
		adapter := strings.HasPrefix(filepath.ToSlash(path), "../internal/adapters/bip39mnemonic/")
		for _, violation := range mnemonicUsageViolations(file, adapter) {
			t.Errorf("%s: %s", path, violation)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMnemonicBoundaryDetectsBypassesAndWrites(t *testing.T) {
	for _, tc := range []struct {
		source string
		bad    bool
	}{
		{`package p; import b "github.com/cosmos/go-bip39"; func f(){ b.NewEntropy(256) }`, true},
		{`package p; import b "github.com/cosmos/go-bip39"; func f(){ b.NewSeed("words", "") }`, true},
		{`package p; import b "github.com/cosmos/go-bip39"; func f(){ b.IsMnemonicValid("words") }`, true},
		{`package p; import b "github.com/cosmos/go-bip39"; func f(){ b.WordList[0] = "canary" }`, true},
		{`package p; import b "github.com/cosmos/go-bip39"; func f(){ b.BigTwo.SetInt64(3) }`, true},
		{`package p; import b "github.com/cosmos/go-bip39"; func f(){ delete(b.ReverseWordMap, "abandon") }`, true},
		{`package p; import b "github.com/cosmos/go-bip39"; func f(){ b.NewSeedWithErrorChecking("words", "") }`, false},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", tc.source, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(mnemonicUsageViolations(file, true)) > 0; got != tc.bad {
			t.Fatal("mnemonic boundary verdict differs")
		}
	}
}
