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

func reviewedGethImport(source, name string) bool {
	const geth = "github.com/ethereum/go-ethereum"
	if strings.HasPrefix(source, "adapters/localhd/") {
		return name == geth+"/crypto"
	}
	if !strings.HasPrefix(source, "adapters/chain/evm/") {
		return false
	}
	if name == geth+"/rlp" {
		return source == "adapters/chain/evm/fee_quote.go"
	}
	switch name {
	case geth, geth + "/common", geth + "/common/hexutil", geth + "/crypto", geth + "/core/types", geth + "/accounts/abi", geth + "/rpc", geth + "/ethclient":
		return true
	}
	return false
}

func TestGethImportsStayInsideReviewedAdapters(t *testing.T) {
	root := filepath.Join("..", "internal")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, imp := range file.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if (name == "github.com/ethereum/go-ethereum" || strings.HasPrefix(name, "github.com/ethereum/go-ethereum/")) && !reviewedGethImport(filepath.ToSlash(rel), name) {
				t.Errorf("unreviewed Geth import %s in %s", name, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestGethBoundaryRejectsSDKLeakageAndNodePackages(t *testing.T) {
	const geth = "github.com/ethereum/go-ethereum"
	for _, pair := range [][2]string{
		{"domain/chain/plan.go", geth + "/core/types"},
		{"ports/chain/chain.go", geth + "/common"},
		{"application/transaction/prepare.go", geth + "/ethclient"},
		{"bootstrap/composition/chain.go", geth + "/rpc"},
		{"adapters/api/handler.go", geth + "/common"},
		{"adapters/localhd/keys.go", geth + "/core/types"},
		{"adapters/chain/other/adapter.go", geth + "/core/types"},
		{"adapters/chain/evm/adapter.go", geth + "/node"},
		{"adapters/chain/evm/adapter.go", geth + "/eth"},
	} {
		if reviewedGethImport(pair[0], pair[1]) {
			t.Fatal("chain SDK escaped its reviewed boundary", pair)
		}
	}
	if !reviewedGethImport("adapters/localhd/signing.go", geth+"/crypto") || !reviewedGethImport("adapters/chain/evm/adapter.go", geth+"/core/types") {
		t.Fatal("reviewed library boundary was rejected")
	}
}
