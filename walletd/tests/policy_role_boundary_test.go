package tests

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPolicyCompositionRejectsLocalBusinessDependencies(t *testing.T) {
	for _, name := range []string{"policy_node.go", "policy_api.go"} {
		path := filepath.Join("..", "internal", "bootstrap", "composition", name)
		f, e := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if e != nil {
			t.Fatal(e)
		}
		for _, i := range f.Imports {
			name, _ := strconv.Unquote(i.Path.Value)
			for _, forbidden := range []string{"/application/wallet", "/application/address", "/application/transaction", "/application/quota", "/application/signing", "/application/replacement", "/adapters/localhd", "/adapters/chain/evm"} {
				if strings.HasSuffix(name, forbidden) {
					t.Fatal("Policy installed Local business service", name)
				}
			}
		}
		data, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		for _, symbol := range []string{"NewLocalNode(", "NewLocalAPI(", "NewManagementRoutes(", "NewTransactionRoutes(", "newEVMNonceCoordinator("} {
			if strings.Contains(string(data), symbol) {
				t.Fatal("Policy installed Local routes", symbol)
			}
		}
	}
}
