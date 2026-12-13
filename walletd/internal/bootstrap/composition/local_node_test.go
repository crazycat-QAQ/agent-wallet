//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	config "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type keyRuntimeFixtureConfig struct {
	ownerSeed byte
	cfg       config.Config
	keys      *keyruntime.KeyRuntime
}

func localNodeFixture(t *testing.T) (*sqlite.Store, *keyRuntimeFixtureConfig) {
	return nodeFixture(t, core.RoleLocal)
}
func nodeFixture(t *testing.T, role core.NodeRole) (*sqlite.Store, *keyRuntimeFixtureConfig) {
	return namedNodeFixture(t, role, "local-node")
}
func namedNodeFixture(t *testing.T, role core.NodeRole, id core.InstanceID) (*sqlite.Store, *keyRuntimeFixtureConfig) {
	t.Helper()
	return namedNodeWithOwner(t, role, id, 43)
}
func namedNodeWithOwner(t *testing.T, role core.NodeRole, id core.InstanceID, ownerSeed byte) (*sqlite.Store, *keyRuntimeFixtureConfig) {
	t.Helper()
	fixtureRoot := t.TempDir()
	if custom := os.Getenv("AW_CH8_CRASH_ROOT"); custom != "" {
		if os.Getenv("AW_CH8_CRASH_HELPER") != "1" {
			t.Fatal("unexpected crash fixture root")
		}
		fixtureRoot = custom
	}
	if custom := os.Getenv("AW_CH9_CRASH_ROOT"); custom != "" {
		if os.Getenv("AW_CH9_CRASH_HELPER") != "1" {
			t.Fatal("unexpected peer crash fixture root")
		}
		fixtureRoot = filepath.Join(custom, string(id))
		if e := os.MkdirAll(fixtureRoot, 0700); e != nil {
			t.Fatal(e)
		}
	}
	root, e := filepath.EvalSymlinks(fixtureRoot)
	if e != nil {
		t.Fatal(e)
	}
	open := sqlite.Open
	if role == core.RoleBackup {
		open = sqlite.OpenBackup
	}
	s, e := open(context.Background(), sqlite.Options{BackupDirectory: filepath.Join(root, "snapshots"), Directory: localfs.Options{Path: filepath.Join(root, "data"), DevelopmentMode: true}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	cfg := config.Config{NodeRole: role, InstanceID: id, DataDirectory: filepath.Join(root, "data"), Environment: "test", MinimumOwnerVersion: 1, InstanceLeaseLimits: secret.DefaultLeaseLimits(), WalletLeaseLimits: secret.DefaultLeaseLimits()}
	pwd, e := secret.NewSecretBytes([]byte("CANARY-local-node-password"))
	if e != nil {
		t.Fatal(e)
	}
	defer pwd.Destroy()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{ownerSeed}, 32))
	defer clear(key)
	codec, e := canonical.New()
	if e != nil {
		t.Fatal(e)
	}
	i := identity.InstanceInitIntent{InstanceInitParameters: identity.InstanceInitParameters{InstanceID: cfg.InstanceID, NodeRole: cfg.NodeRole, Environment: cfg.Environment}, OperationID: "local-init", OwnerPublicKey: identity.IdentityPublicKey(key[32:])}
	h, e := codec.HashInstanceInitIntent(i)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	m := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: cfg.Environment, Resource: identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: cfg.InstanceID}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(i.OwnerPublicKey), CredentialVersion: 1, BodyType: identity.BodyInstanceInit, BodyHash: h}, MessageID: "local-init-proof", Request: identity.RequestBinding{RequestID: string(i.OperationID), IdempotencyKey: identity.InstanceInitIdentityKey}, CommandSequence: 1, IssuedAt: identity.MessageTime(now.UnixMilli()), Expiry: identity.MessageTime(now.Add(10 * time.Minute).UnixMilli())}
	h, e = codec.HashOwnerCommand(m)
	if e != nil {
		t.Fatal(e)
	}
	init, e := NewInstanceIdentityInitializer(s)
	if e != nil {
		t.Fatal(e)
	}
	_, e = init.Initialize(context.Background(), identity.InstanceIdentityInitRequest{Intent: i, Authorization: identity.SignedOwnerCommand{Message: m, Signature: identity.MessageSignature(ed25519.Sign(key, h[:]))}, Password: pwd})
	if e != nil {
		t.Fatal(e)
	}
	r, e := NewKeyRuntime(s, cfg.InstanceID, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	return s, &keyRuntimeFixtureConfig{cfg: cfg, keys: r, ownerSeed: ownerSeed}
}

func TestLocalNodeComposesRealSealedServices(t *testing.T) {
	s, f := localNodeFixture(t)
	n, e := NewLocalNode(context.Background(), s, f.keys, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	if n.keys != f.keys || n.candidates == nil || n.backups == nil || n.readiness == nil || n.addresses == nil || n.activation == nil || n.policy == nil || n.quota == nil || n.confirm == nil || n.abort == nil || n.broadcast == nil {
		t.Fatal("incomplete composition")
	}
	if ready, e := n.IdentityReady(context.Background()); e != nil || ready {
		t.Fatal("assembly unsealed runtime", e)
	}
	if text := fmt.Sprintf("%#v", n); text != "[REDACTED LOCAL NODE]" {
		t.Fatal("node formatted private dependencies")
	}
	if _, e = json.Marshal(n); e == nil {
		t.Fatal("node serialized")
	}
	bad := f.cfg
	bad.NodeRole = core.RolePolicy
	if _, e = NewLocalNode(context.Background(), s, f.keys, bad); e == nil {
		t.Fatal("policy role installed local services")
	}
	bad = f.cfg
	bad.Environment = "other"
	if _, e = NewLocalNode(context.Background(), s, f.keys, bad); e == nil {
		t.Fatal("scope mismatch accepted")
	}
	n.Close()
	n.Close()
	if _, e = n.IdentityReady(context.Background()); e == nil {
		t.Fatal("closed node used")
	}
	if _, e = f.keys.InstanceLocker().Status(context.Background(), f.cfg.InstanceID); e != nil {
		t.Fatal("borrowed runtime was closed")
	}
}

func TestLocalNodeConfiguredRPCAndFeesAreOffline(t *testing.T) {
	s, f := localNodeFixture(t)
	p := evm.RPCSettings{Selection: chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}, Endpoint: "http://127.0.0.1:1", AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 5 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 32, MaxBlockTransactions: 128, Finality: evm.FinalityConfirmations, Confirmations: 3}
	f.cfg.EVMRPCProfiles = []evm.RPCSettings{p}
	g, _ := evm.NewGasLimit(21000)
	fee, _ := evm.ParseUint256("20")
	tip, _ := evm.ParseUint256("2")
	bounds := evm.EIP1559FeeBounds{MaxGasLimit: g, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	f.cfg.EVMPreparation = &config.EVMPreparation{Fees: evm.PrepareFeeSchedule{Native: bounds, ERC20: bounds, Contract: bounds}, MaxOutstanding: 8}
	n, e := NewLocalNode(context.Background(), s, f.keys, f.cfg)
	if e != nil {
		t.Fatal("construction performed network or failed", e)
	}
	defer n.Close()
	c := n.evm[p.Selection]
	if c == nil || c.prepare == nil || c.replace == nil || c.reconcile == nil {
		t.Fatal("configured chain missing")
	}
	bad := f.cfg
	bad.EVMRPCProfiles = append(bad.EVMRPCProfiles, p)
	if _, e = NewLocalNode(context.Background(), s, f.keys, bad); e == nil {
		t.Fatal("duplicate RPC replaced owned reader")
	}
}
