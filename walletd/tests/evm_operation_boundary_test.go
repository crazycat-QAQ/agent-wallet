package tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Supplement import/owned-type checks with reviewed role boundaries. The EVM
// adapter consumes public signatures; private signing stays in the key backend,
// and no walletd EVM component performs transaction broadcast.
func forbiddenEVMOperations(source []byte) ([]string, error) {
	file, e := parser.ParseFile(token.NewFileSet(), "adapter.go", source, 0)
	if e != nil {
		return nil, e
	}
	imports := map[string]string{}
	var failures []string
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		name := filepath.Base(path)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		imports[name] = path
		if name == "." && strings.HasPrefix(path, "github.com/ethereum/go-ethereum") {
			failures = append(failures, "dot SDK import")
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			switch selector.Sel.Name {
			case "SendTransaction", "SendRawTransaction", "SendTransactionSync", "SendRawTransactionSync":
				failures = append(failures, "broadcast method")
			}
			if owner, ok := selector.X.(*ast.Ident); ok {
				path := imports[owner.Name]
				if path == "github.com/ethereum/go-ethereum/crypto" {
					switch selector.Sel.Name {
					case "Sign", "ToECDSA", "ToECDSAUnsafe", "HexToECDSA", "GenerateKey", "LoadECDSA", "SaveECDSA":
						failures = append(failures, "private-key operation")
					}
				}
				if path == "github.com/ethereum/go-ethereum/core/types" {
					switch selector.Sel.Name {
					case "SignTx", "SignNewTx", "MustSignNewTx":
						failures = append(failures, "transaction private signing")
					}
				}
				if path == "crypto/ecdsa" || path == "crypto/ed25519" {
					if selector.Sel.Name == "Sign" || selector.Sel.Name == "SignASN1" || selector.Sel.Name == "GenerateKey" {
						failures = append(failures, "standard-library private signing")
					}
				}
			}
		}
		if literal, ok := node.(*ast.BasicLit); ok && literal.Kind == token.STRING {
			value, _ := strconv.Unquote(literal.Value)
			if strings.HasPrefix(value, "eth_send") || strings.HasPrefix(value, "personal_") || value == "eth_sign" || value == "eth_signTransaction" || value == "wallet_sendCalls" {
				failures = append(failures, "write/sign RPC")
			}
		}
		return true
	})
	return failures, nil
}
func TestEVMAdaptersDoNotAcquirePrivateSigningOrBroadcastOperations(t *testing.T) {
	err := filepath.WalkDir(filepath.Join("..", "internal", "adapters", "chain", "evm"), func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		failures, e := forbiddenEVMOperations(source)
		if e != nil {
			return e
		}
		if len(failures) != 0 {
			t.Errorf("%s: forbidden EVM role operations: %v", path, failures)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
func TestEVMOperationGuardHandlesAliasedImportsReferencesAndRawRPC(t *testing.T) {
	for _, source := range []string{
		`package p; import c "github.com/ethereum/go-ethereum/crypto"; var sign = c.Sign`,
		`package p; import c "github.com/ethereum/go-ethereum/crypto"; var key = c.HexToECDSA`,
		`package p; import sdk "github.com/ethereum/go-ethereum/core/types"; var sign = sdk.SignTx`,
		`package p; import . "github.com/ethereum/go-ethereum/crypto"; var sign = Sign`,
		`package p; import c "crypto/ecdsa"; var sign = c.SignASN1`,
		`package p; func f(){ client.SendTransaction(ctx, tx) }`,
		`package p; func f(){ client.CallContext(ctx, nil, "eth_sendRawTransaction", raw) }`,
		`package p; const method = "eth_send" + "RawTransaction"`,
	} {
		failures, e := forbiddenEVMOperations([]byte(source))
		if e != nil || len(failures) == 0 {
			t.Fatal("guard accepted private signing/broadcast escape", e)
		}
	}
	good := `package p; import c "github.com/ethereum/go-ethereum/crypto"; import sdk "github.com/ethereum/go-ethereum/core/types"; func f(){ c.SigToPub(d,s); sdk.Sender(signer,tx); tx.WithSignature(signer,s); tx.Hash(); client.CallContext(ctx,nil,"eth_getTransactionReceipt",hash) }`
	if failures, e := forbiddenEVMOperations([]byte(good)); e != nil || len(failures) != 0 {
		t.Fatal("guard rejected public verification/read-only RPC", failures, e)
	}
}
