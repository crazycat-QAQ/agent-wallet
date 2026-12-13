package tests

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func localAPIImportAllowed(name string) bool {
	if name == "unsafe" || name == "database/sql" || strings.HasPrefix(name, "database/sql/") {
		return false
	}
	if strings.HasPrefix(name, modulePath+"/") {
		switch name {
		case modulePath + "/internal/ports/operations", modulePath + "/internal/domain/recovery", modulePath + "/internal/domain/peering", modulePath + "/internal/domain/pairing", modulePath + "/internal/domain/replacement", modulePath + "/internal/ports/evm", modulePath + "/internal/domain/address", modulePath + "/internal/domain/management", modulePath + "/internal/domain/identity", modulePath + "/internal/domain/secret", modulePath + "/internal/domain/wallet", modulePath + "/internal/domain/policy", modulePath + "/internal/ports/protocol", modulePath + "/internal/domain/core", modulePath + "/internal/domain/evm", modulePath + "/internal/domain/quota", modulePath + "/internal/adapters/storage/localfs":
			return true
		default:
			return false
		}
	}
	return !strings.Contains(strings.Split(name, "/")[0], ".") || name == "golang.org/x/sys/unix"
}

func TestLocalAPIRejectsPrivateRuntimeAndStorageDependencies(t *testing.T) {
	for _, name := range []string{modulePath + "/internal/application/operations", modulePath + "/internal/application/keyruntime", modulePath + "/internal/bootstrap/composition", modulePath + "/internal/adapters/storage/sqlite", modulePath + "/internal/ports/storage", "unsafe", "database/sql"} {
		if localAPIImportAllowed(name) {
			t.Fatal("private dependency admitted", name)
		}
	}
	err := filepath.WalkDir(filepath.Join("..", "internal", "adapters", "api", "local"), func(path string, entry fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, e := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if e != nil {
			return e
		}
		for _, imp := range f.Imports {
			name, e := strconv.Unquote(imp.Path.Value)
			if e != nil {
				return e
			}
			if !localAPIImportAllowed(name) {
				t.Errorf("local API imports private dependency %s", name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
