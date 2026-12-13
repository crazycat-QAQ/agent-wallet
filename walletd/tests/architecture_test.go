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

const modulePath = "github.com/crazycat-QAQ/agent-wallet/walletd"

// Deliberate directed edges. Auth and wallet cannot reach private runtime
// implementation. Keyruntime implements wallet's consumer-owned capability.
func applicationImportAllowed(source, target string) bool {
	return moduleImportAllowed("application", source, target)
}

var moduleDependencies = map[string]map[string]map[string]bool{
	"application": {"operations": {}, "recovery": {}, "mpcsession": {}, "pairing": {"auth": true, "outbox": true, "quota": true}, "management": {"recovery": true, "pairing": true, "replacement": true, "reconciliation": true, "signing": true, "transaction": true, "quota": true, "address": true, "auth": true, "wallet": true, "policy": true, "audit": true, "journal": true}, "reconciliation": {"audit": true, "journal": true}, "replacement": {"audit": true, "journal": true}, "quota": {"audit": true, "journal": true, "transaction": true}, "journal": {}, "outbox": {}, "audit": {}, "transaction": {}, "auth": {}, "wallet": {}, "signing": {}, "policy": {}, "keyruntime": {"quota": true, "journal": true, "audit": true, "auth": true, "wallet": true, "signing": true, "address": true, "policy": true}, "chain": {}, "address": {}},
	"domain":      {"recovery": {"evm": true, "quota": true, "chain": true, "pairing": true, "core": true, "identity": true, "wallet": true}, "mpcsession": {"core": true, "identity": true, "signing": true, "pairing": true}, "peering": {"core": true, "identity": true, "pairing": true, "secret": true}, "pairing": {"core": true, "identity": true, "wallet": true}, "management": {"core": true, "identity": true, "secret": true, "wallet": true}, "reconciliation": {"core": true, "evm": true, "journal": true, "quota": true, "transaction": true}, "replacement": {"core": true, "chain": true, "evm": true, "identity": true, "journal": true, "policy": true, "quota": true, "transaction": true}, "quota": {"audit": true, "wallet": true, "mpcsession": true, "chain": true, "core": true, "evm": true, "policy": true, "transaction": true, "identity": true}, "journal": {"core": true, "audit": true, "identity": true}, "outbox": {"core": true, "audit": true, "identity": true}, "audit": {"core": true, "identity": true}, "core": {}, "storage": {"core": true}, "secret": {"core": true, "storage": true}, "identity": {"core": true, "storage": true, "secret": true}, "wallet": {"core": true, "storage": true, "secret": true}, "signing": {"core": true, "storage": true, "secret": true, "wallet": true}, "chain": {"core": true}, "address": {"core": true, "chain": true, "wallet": true}, "evm": {"core": true, "chain": true, "address": true, "wallet": true, "transaction": true, "identity": true}, "policy": {"core": true, "identity": true, "evm": true, "transaction": true}, "transaction": {"core": true, "chain": true, "identity": true}},
	"ports":       {"operations": {}, "recovery": {}, "mpc": {"crypto": true}, "peering": {}, "storage": {}, "crypto": {}, "protocol": {}, "auth": {"storage": true}, "keys": {}, "wallet": {}, "signing": {}, "chain": {}, "evm": {}},
	"bootstrap":   {"config": {}, "buildinfo": {}, "composition": {"config": true, "buildinfo": true}, "command": {"config": true, "buildinfo": true, "composition": true}},
}

func moduleImportAllowed(layer, source, target string) bool {
	edges, known := moduleDependencies[layer][source]
	if !known {
		return false
	}
	return edges[target]
}

func TestLayerImports(t *testing.T) {
	root := filepath.Join("..", "internal")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		layer := strings.Split(filepath.ToSlash(rel), "/")[0]
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if modules, ok := moduleDependencies[layer]; ok {
			if len(parts) != 3 {
				t.Errorf("unowned flat/nested source %s; define its module first", rel)
			} else if _, ok := modules[parts[1]]; !ok {
				t.Errorf("unowned module %s", rel)
			}
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range file.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if strings.HasPrefix(name, modulePath+"/tests") {
				t.Errorf("production layer %s imports test helpers", layer)
			}
			if name == modulePath+"/internal/application" || name == modulePath+"/internal/domain" || name == modulePath+"/internal/ports" || name == modulePath+"/internal/bootstrap" {
				t.Errorf("source %s imports an obsolete root facade", rel)
			}
			if layer == "bootstrap" && len(parts) == 3 {
				if !bootstrapImportAllowed(parts[1], name) {
					t.Errorf("bootstrap module %s has forbidden import %s", parts[1], name)
				}
				continue
			}
			if layer != "domain" && layer != "application" && layer != "ports" {
				continue
			}
			infra := name == "net/http" || strings.HasPrefix(name, "net/http/") || name == "database/sql" || strings.HasPrefix(name, "database/sql/")
			local := strings.HasPrefix(name, modulePath+"/")
			external := strings.Contains(strings.Split(name, "/")[0], ".") && !local
			within := func(prefix string) bool { return name == prefix || strings.HasPrefix(name, prefix+"/") }
			allowedLocal := within(modulePath+"/internal/domain") || (layer != "domain" && within(modulePath+"/internal/ports"))
			if len(parts) == 3 && strings.HasPrefix(name, modulePath+"/internal/"+layer+"/") {
				target := strings.TrimPrefix(name, modulePath+"/internal/"+layer+"/")
				allowedLocal = moduleImportAllowed(layer, parts[1], target)
			}
			if name == modulePath+"/internal/application" || name == modulePath+"/internal/domain" || name == modulePath+"/internal/ports" || name == "unsafe" {
				t.Errorf("layer %s imports an obsolete facade or unsafe escape", layer)
			}
			if infra || external || (local && !allowedLocal) {
				t.Errorf("layer %s has forbidden import %s", layer, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Configuration/build metadata are independent of process and composition.
// Only command owns OS descriptors; composition selects concrete adapters.
func bootstrapImportAllowed(source, name string) bool {
	if _, ok := moduleDependencies["bootstrap"][source]; !ok || name == "unsafe" {
		return false
	}
	prefix := modulePath + "/internal/"
	if name == prefix+"workers" {
		return source == "composition"
	}
	if strings.HasPrefix(name, prefix+"bootstrap/") {
		return moduleImportAllowed("bootstrap", source, strings.TrimPrefix(name, prefix+"bootstrap/"))
	}
	if strings.HasPrefix(name, modulePath+"/") {
		if source == "buildinfo" {
			return false
		}
		for _, layer := range []string{"domain", "ports", "application", "adapters"} {
			if strings.HasPrefix(name, prefix+layer+"/") {
				return source != "config" || layer == "domain"
			}
		}
		return false
	}
	if strings.Contains(strings.Split(name, "/")[0], ".") {
		return source == "command" && name == "golang.org/x/sys/unix"
	}
	return true
}

func TestBootstrapDependenciesRejectLifecycleCoupling(t *testing.T) {
	for _, item := range [][2]string{
		{"config", modulePath + "/internal/bootstrap/composition"},
		{"composition", modulePath + "/internal/bootstrap/command"},
		{"buildinfo", modulePath + "/internal/domain/core"},
		{"config", modulePath + "/internal/adapters/storage/sqlite"},
		{"composition", "golang.org/x/sys/unix"},
	} {
		if bootstrapImportAllowed(item[0], item[1]) {
			t.Fatal("reverse/unowned bootstrap dependency accepted", item)
		}
	}
	if !bootstrapImportAllowed("command", modulePath+"/internal/bootstrap/composition") || !bootstrapImportAllowed("composition", modulePath+"/internal/bootstrap/config") {
		t.Fatal("reviewed bootstrap dependency rejected")
	}
}

func TestModelAndPortModulesRejectReverseDependencies(t *testing.T) {
	for _, item := range [][3]string{{"domain", "core", "mpcsession"}, {"domain", "pairing", "mpcsession"}, {"domain", "signing", "mpcsession"}, {"domain", "mpcsession", "quota"}, {"domain", "core", "secret"}, {"domain", "storage", "identity"}, {"domain", "secret", "wallet"}, {"domain", "wallet", "identity"}, {"domain", "wallet", "signing"}, {"domain", "chain", "evm"}, {"domain", "chain", "wallet"}, {"domain", "address", "evm"}, {"domain", "core", "chain"}, {"domain", "chain", "transaction"}, {"domain", "transaction", "evm"}, {"domain", "transaction", "signing"}, {"domain", "identity", "transaction"}, {"ports", "chain", "evm"}, {"ports", "evm", "chain"}, {"ports", "storage", "auth"}, {"ports", "protocol", "keys"}, {"ports", "signing", "wallet"}, {"ports", "unknown", "storage"}} {
		if moduleImportAllowed(item[0], item[1], item[2]) {
			t.Fatal("reverse/unowned dependency accepted", item)
		}
	}
	if !moduleImportAllowed("domain", "secret", "storage") || !moduleImportAllowed("ports", "auth", "storage") {
		t.Fatal("reviewed dependencies rejected")
	}
}

func TestApplicationDependencyRulesRejectReverseCoupling(t *testing.T) {
	for _, pair := range [][2]string{{"auth", "keyruntime"}, {"auth", "wallet"}, {"wallet", "keyruntime"}, {"wallet", "auth"}, {"signing", "keyruntime"}, {"signing", "wallet"}, {"auth", "signing"}, {"chain", "keyruntime"}, {"chain", "wallet"}, {"chain", "signing"}, {"wallet", "chain"}, {"keyruntime", "common"}, {"unknown", "auth"}} {
		if applicationImportAllowed(pair[0], pair[1]) {
			t.Fatal("unreviewed reverse/shared dependency accepted", pair)
		}
	}
	if !applicationImportAllowed("keyruntime", "auth") || !applicationImportAllowed("keyruntime", "wallet") {
		t.Fatal("reviewed module contracts rejected")
	}
}
