//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type managementFixture struct {
	n                  *LocalNode
	s                  *sqlite.Store
	cfg                *keyRuntimeFixtureConfig
	c                  *canonical.ManagementCodec
	id                 *canonical.Codec
	owner              ed25519.PrivateKey
	agentSeed          byte
	password, recovery secret.SecretBytes
}

func (f *managementFixture) agentKey() ed25519.PrivateKey {
	seed := f.agentSeed
	if seed == 0 {
		seed = 44
	}
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func managementTestSecret(t *testing.T, s string) secret.SecretBytes {
	t.Helper()
	v, e := secret.NewSecretBytes([]byte(s))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { v.Destroy(); <-v.Cleared() })
	return v
}
func newManagementFixture(t *testing.T, configs ...func(*keyRuntimeFixtureConfig)) *managementFixture {
	t.Helper()
	s, f := localNodeFixture(t)
	for _, apply := range configs {
		apply(f)
	}
	n, e := NewLocalNode(context.Background(), s, f.keys, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(n.Close)
	c, e := canonical.NewManagementCodec()
	if e != nil {
		t.Fatal(e)
	}
	id, e := canonical.New()
	if e != nil {
		t.Fatal(e)
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	t.Cleanup(func() { clear(owner) })
	recovery, e := secret.NewSecretBytes(bytes.Repeat([]byte{93}, 32))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { recovery.Destroy() })
	fm := &managementFixture{n: n, s: s, c: c, id: id, cfg: f, owner: owner, password: managementTestSecret(t, "CANARY-management-wallet-password"), recovery: recovery}
	b := model.Body{Action: identity.ActionInstanceUnseal, Environment: f.cfg.Environment, Instance: f.cfg.InstanceID, Operation: "mgmt-unseal", InputID: "management-input-000000000000000001"}
	q := fm.request(t, b)
	if _, e = n.management.Unseal(context.Background(), q, model.Input{Password: managementTestSecret(t, "CANARY-local-node-password")}); e != nil {
		t.Fatal(e)
	}
	return fm
}
func (f *managementFixture) proof(t *testing.T, op core.OperationID, resource identity.MessageResource, bodyType identity.BodyType, hash identity.MessageDigest) identity.SignedOwnerCommand {
	t.Helper()
	var head identity.CommandChainHead
	if e := f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		head, e = tx.Replay().GetOwnerHead(tx.Context(), f.cfg.cfg.InstanceID)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	m := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: f.cfg.cfg.Environment, Resource: resource, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(f.owner[32:])), CredentialVersion: 1, BodyType: bodyType, BodyHash: hash}, MessageID: "proof-" + string(op), Request: identity.RequestBinding{RequestID: string(op), IdempotencyKey: string(op)}, CommandSequence: head.Sequence + 1, PreviousCommandHash: head.CommandHash, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(10 * time.Minute).UnixMilli())}
	h, e := f.id.HashOwnerCommand(m)
	if e != nil {
		t.Fatal(e)
	}
	return identity.SignedOwnerCommand{Message: m, Signature: identity.MessageSignature(ed25519.Sign(f.owner, h[:]))}
}
func (f *managementFixture) request(t *testing.T, b model.Body) model.Request {
	t.Helper()
	hash, e := f.c.HashManagement(b)
	if e != nil {
		t.Fatal("management fixture body", b.Action, e)
	}
	rule, _ := b.Action.Permission()
	return model.Request{Body: b, Proof: f.proof(t, b.Operation, b.Resource(), rule.BodyType, hash)}
}
func (f *managementFixture) body(action identity.APIAction, op string, v *model.WalletView) model.Body {
	b := model.Body{Action: action, Environment: f.cfg.cfg.Environment, Instance: f.cfg.cfg.InstanceID, Operation: core.OperationID(op)}
	if v != nil {
		b.Wallet = v.WalletID
		b.ExpectedVersion = v.Version
	}
	return b
}
func (f *managementFixture) stage(t *testing.T, creation string) model.Result {
	return f.stagePhrase(t, creation, nil)
}
func (f *managementFixture) stagePhrase(t *testing.T, creation string, phrase *secret.SecretBytes) model.Result {
	t.Helper()
	words := managementTestSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
	m, e := (bip39mnemonic.Importer{}).Import(context.Background(), words, phrase)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { m.Seed.Destroy(); m.Entropy.Destroy(); m.Mnemonic.Destroy() }()
	root, e := (localhd.RootDeriver{}).RootIdentity(context.Background(), m.Seed)
	if e != nil {
		t.Fatal(e)
	}
	b := f.body(identity.ActionWalletImport, "owner-"+creation, nil)
	b.Creation = core.OperationID(creation)
	b.InputID = "management-input-000000000000000002"
	b.Root = root
	q := f.request(t, b)
	input := model.Input{Password: f.password, Mnemonic: words}
	if phrase != nil {
		input.Passphrase = *phrase
	}
	out, e := f.n.management.Create(context.Background(), q, input)
	if e != nil {
		t.Fatal("stage", e)
	}
	return out
}
func (f *managementFixture) ready(t *testing.T, staged model.Result) (model.Result, wallet.LocalHDRecoveryPackage) {
	t.Helper()
	b := f.body(model.Backup, "initial-backup", staged.Wallet)
	b.InputID = "management-input-000000000000000003"
	backup, e := f.n.management.Backup(context.Background(), f.request(t, b), model.Input{Password: f.password, RecoveryKey: f.recovery})
	if e != nil {
		t.Fatal("backup", e)
	}
	pkg, e := wallet.NewLocalHDRecoveryPackage(backup.Package)
	if e != nil {
		t.Fatal(e)
	}
	b = f.body(model.VerifyBackup, "initial-verify", staged.Wallet)
	b.InputID = "management-input-000000000000000004"
	b.Creation = staged.Wallet.CreationID
	b.PackageHash = pkg.Hash()
	b.VerificationID = "backup-verification"
	out, e := f.n.management.VerifyBackup(context.Background(), f.request(t, b), model.Input{Password: f.password, RecoveryKey: f.recovery, Package: pkg})
	if e != nil {
		t.Fatal("verify", e)
	}
	return out, pkg
}
func (f *managementFixture) activation(t *testing.T, ready model.Result, pkg wallet.LocalHDRecoveryPackage) policy.ActivationRequest {
	t.Helper()
	fields := policyvectors.Load(t)[0].Fields(t)
	fields.Scope = policy.Scope{Environment: f.cfg.cfg.Environment, Wallet: core.WalletRef{InstanceID: f.cfg.cfg.InstanceID, WalletID: ready.Wallet.WalletID}, KeyRef: ready.Wallet.KeyRef}
	fields.OwnerCredentialVersion = 1
	fields.OwnerKeyID = identity.IdentityKeyID(identity.IdentityPublicKey(f.owner[32:]))
	fields.PolicyVersion = 1
	fields.PreviousPolicyHash = policy.ManifestHash{}
	fields.NotBefore = identity.MessageTime(time.Now().Add(-time.Minute).UnixMilli())
	fields.ExpiresAt = identity.MessageTime(time.Now().Add(time.Hour).UnixMilli())
	agent := f.agentKey()
	defer clear(agent)
	pub := identity.IdentityPublicKey(agent[32:])
	fields.Agent = policy.AgentBinding{AgentID: "management-agent", Key: identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}, CredentialVersion: 1, BindingVersion: 1, Status: identity.CredentialActive, Scopes: []string{"address.derive", "events.read", "transaction.cancel", "transaction.confirm", "transaction.nonce-repair.prepare", "transaction.prepare", "transaction.read", "transaction.reconcile", "transaction.report-broadcast", "transaction.signed-payload", "transaction.speedup", "transaction.wait", "wallet.read"}}
	manifest, e := policy.NewManifest(fields)
	if e != nil {
		t.Fatal(e)
	}
	codec, e := canonical.NewPolicyManifestCodec()
	if e != nil {
		t.Fatal(e)
	}
	hash, e := codec.HashManifest(manifest)
	if e != nil {
		t.Fatal(e)
	}
	signed := policy.SignedManifest{Manifest: manifest, Signature: identity.MessageSignature(ed25519.Sign(f.owner, hash[:]))}
	b := f.body(model.Activate, "prepare-wallet-activation", ready.Wallet)
	b.Creation = ready.Wallet.CreationID
	b.PolicyHash = [32]byte(hash)
	b.PackageHash = pkg.Hash()
	b.VerificationID = "backup-verification"
	if out, e := f.n.management.PrepareActivation(context.Background(), f.request(t, b)); e != nil || out.Wallet.State != core.WalletCommitting {
		t.Fatal("prepare activation", e)
	}
	now := time.Now().UTC()
	msg, e := policy.AgentBindingProofMessage(manifest, hash, identity.MessageTime(now.Add(-time.Second).UnixMilli()), identity.MessageTime(now.Add(10*time.Minute).UnixMilli()))
	if e != nil {
		t.Fatal(e)
	}
	sh, e := f.id.HashAgentRequest(msg)
	if e != nil {
		t.Fatal(e)
	}
	proof := identity.SignedAgentRequest{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(agent, sh[:]))}
	ac, e := canonical.NewPolicyActivationCodec()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := f.id.EncodeSignedAgentRequest(proof)
	if e != nil {
		t.Fatal(e)
	}
	body := policy.ActivationBody{Scope: fields.Scope, OperationID: "initial-policy", ManifestHash: hash, PossessionHash: identity.MessageDigest(sha256.Sum256(append([]byte(policy.DomainAgentPossessionHash), raw...)))}
	bodyHash, e := ac.HashPolicyActivationBody(body)
	if e != nil {
		t.Fatal(e)
	}
	return policy.ActivationRequest{OperationID: "initial-policy", Signed: signed, Possession: proof, Authorization: f.proof(t, "initial-policy", identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: fields.Scope.Wallet.InstanceID, WalletID: fields.Scope.Wallet.WalletID}, "policy.write.v1", bodyHash)}
}

func TestManagementCreateBackupAndAtomicInitialActivation(t *testing.T) {
	f := newManagementFixture(t)
	staged := f.stage(t, "creation-one")
	if staged.Wallet.State != core.WalletMaterialStaged {
		t.Fatal("not staged")
	}
	ready, pkg := f.ready(t, staged)
	if ready.Wallet.State != core.WalletBackupReady {
		t.Fatal("not ready")
	}
	q := f.activation(t, ready, pkg)
	out, e := f.n.management.ActivateInitial(context.Background(), q)
	if e != nil || out.Wallet.State != core.WalletActive || out.Wallet.Unlocked {
		t.Fatal("activation", e, out)
	}
	again, e := f.n.management.ActivateInitial(context.Background(), q)
	if e != nil || again.Wallet.Version != out.Wallet.Version {
		t.Fatal("activation retry changed state", e)
	}
	if e = f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		op, e := tx.Operations().Get(tx.Context(), core.OperationRef{Scope: core.OperationScope{InstanceID: f.cfg.cfg.InstanceID}, OperationID: staged.Wallet.CreationID})
		if e != nil {
			return e
		}
		if op.State != core.OperationSucceeded {
			t.Fatal("creation not successful")
		}
		p, e := tx.Policies().GetCurrent(tx.Context(), core.WalletRef{InstanceID: f.cfg.cfg.InstanceID, WalletID: out.Wallet.WalletID})
		_ = p
		return e
	}); e != nil {
		t.Fatal(e)
	}
	data, e := json.Marshal(out)
	if e != nil || bytes.Contains(data, []byte("CANARY")) {
		t.Fatal("secret output")
	}
}

func TestManagementRejectsDuplicateRootAndBadActivationProof(t *testing.T) {
	f := newManagementFixture(t)
	staged := f.stage(t, "creation-one")
	words := managementTestSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
	b := f.body(identity.ActionWalletImport, "duplicate-import", nil)
	b.Creation = "creation-two"
	b.InputID = "management-input-000000000000000005"
	b.Root = *staged.Wallet.Root
	if _, e := f.n.management.Create(context.Background(), f.request(t, b), model.Input{Password: f.password, Mnemonic: words}); e == nil {
		t.Fatal("duplicate root accepted")
	}
	ready, pkg := f.ready(t, staged)
	q := f.activation(t, ready, pkg)
	q.Possession.Signature[0] ^= 1
	ac, _ := canonical.NewPolicyActivationCodec()
	pc, _ := canonical.NewPolicyManifestCodec()
	mh, _ := pc.HashManifest(q.Signed.Manifest)
	raw, _ := f.id.EncodeSignedAgentRequest(q.Possession)
	hash, _ := ac.HashPolicyActivationBody(policy.ActivationBody{Scope: q.Signed.Manifest.Fields().Scope, OperationID: q.OperationID, ManifestHash: mh, PossessionHash: identity.MessageDigest(sha256.Sum256(append([]byte(policy.DomainAgentPossessionHash), raw...)))})
	q.Authorization = f.proof(t, q.OperationID, q.Authorization.Message.Header.Resource, "policy.write.v1", hash)
	if _, e := f.n.management.ActivateInitial(context.Background(), q); e == nil {
		t.Fatal("bad possession accepted")
	}
	if e := f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		ref := core.WalletRef{InstanceID: f.cfg.cfg.InstanceID, WalletID: ready.Wallet.WalletID}
		w, e := tx.Wallets().Get(tx.Context(), ref)
		if e != nil {
			return e
		}
		if w.State != core.WalletCommitting {
			t.Fatal("activation did not roll back")
		}
		if _, e = tx.Policies().GetCurrent(tx.Context(), ref); e == nil {
			t.Fatal("partial policy")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestActivationRetryPreservesLaterUnlock(t *testing.T) {
	f := newManagementFixture(t)
	ctx := context.Background()
	ready, pkg := f.ready(t, f.stage(t, "creation-one"))
	activation := f.activation(t, ready, pkg)
	ref := activation.Signed.Manifest.Fields().Scope.Wallet
	var prepare model.Record
	if e := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		prepare, e = tx.Management().Activation(tx.Context(), ref)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	active, e := f.n.management.ActivateInitial(ctx, activation)
	if e != nil {
		t.Fatal(e)
	}
	b := f.body(identity.ActionWalletUnlock, "unlock-after-activation", active.Wallet)
	b.InputID = "management-input-000000000000000006"
	if out, e := f.n.management.Unlock(ctx, f.request(t, b), model.Input{Password: f.password}); e != nil || !out.Wallet.Unlocked {
		t.Fatal("unlock", e)
	}
	wrong := prepare.Request.Body
	wrong.Operation = "prepare-already-active"
	if _, e = f.n.management.PrepareActivation(ctx, f.request(t, wrong)); e == nil {
		t.Fatal("prepared an active wallet")
	}
	if out, e := f.n.management.PrepareActivation(ctx, prepare.Request); e != nil || !out.Wallet.Unlocked {
		t.Fatal("prepare retry revoked a later unlock", e)
	}
	if out, e := f.n.management.ActivateInitial(ctx, activation); e != nil || !out.Wallet.Unlocked {
		t.Fatal("activation retry revoked a later unlock", e)
	}
}

func TestDiscoveryWaitsForConcurrentOwnerTransaction(t *testing.T) {
	f := newManagementFixture(t)
	active := f.active(t)
	key := f.agentKey()
	defer clear(key)
	pub := identity.IdentityPublicKey(key[32:])
	held, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- f.s.WithinTransaction(context.Background(), func(storage.TxPorts) error {
			close(held)
			<-release
			return nil
		})
	}()
	select {
	case <-held:
	case err := <-finished:
		t.Fatalf("could not hold the Owner transaction: %v", err)
	}
	for _, read := range []func(context.Context) error{
		func(c context.Context) error {
			_, e := f.n.management.DiscoveryKey(c, identity.IdentityKeyID(pub))
			return e
		},
		func(c context.Context) error { _, e := f.n.management.Discover(c, pub); return e },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		err := read(ctx)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("discovery returned before its storage admission deadline: %v", err)
		}
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	wallets, err := f.n.management.Discover(context.Background(), pub)
	if err != nil || len(wallets) != 1 || wallets[0].ID != string(active.Wallet.WalletID) {
		t.Fatalf("discovery after Owner commit: %v %v", wallets, err)
	}
}

func (f *managementFixture) active(t *testing.T) model.Result {
	t.Helper()
	ready, pkg := f.ready(t, f.stage(t, "creation-one"))
	out, e := f.n.management.ActivateInitial(context.Background(), f.activation(t, ready, pkg))
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func (f *managementFixture) agentRead(t *testing.T, b model.Body) identity.SignedAgentRequest {
	t.Helper()
	key := f.agentKey()
	defer clear(key)
	hash, e := f.c.HashManagement(b)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	m := identity.AgentRequest{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainAgentRequest, Environment: b.Environment, Resource: b.Resource(), Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: "wallet.read.v1", BodyHash: hash}, AgentID: "management-agent", Replay: identity.SessionReplay{MessageID: "proof-" + string(b.Operation), SessionID: "management-reads", Sequence: 1, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(10 * time.Minute).UnixMilli())}, Request: identity.RequestBinding{RequestID: string(b.Operation), IdempotencyKey: string(b.Operation)}}
	h, e := f.id.HashAgentRequest(m)
	if e != nil {
		t.Fatal(e)
	}
	return identity.SignedAgentRequest{Message: m, Signature: identity.MessageSignature(ed25519.Sign(key, h[:]))}
}
func TestInvalidUnlockDurationDoesNotConsumeOwnerCommand(t *testing.T) {
	f := newManagementFixture(t)
	ctx := context.Background()
	unseal := f.body(identity.ActionInstanceUnseal, "duration-unseal", nil)
	unseal.InputID = "management-input-000000000000000001"
	unseal.DurationSeconds = 12 * 3600
	rejected := f.request(t, unseal)
	if _, err := f.n.management.Unseal(ctx, rejected, model.Input{Password: managementTestSecret(t, "CANARY-local-node-password")}); !errors.Is(err, core.ErrInvalidArgument) {
		t.Fatal("unexpected unseal result", err)
	}
	if f.request(t, unseal).Proof.Message.CommandSequence != rejected.Proof.Message.CommandSequence {
		t.Fatal("rejected unseal consumed Owner sequence")
	}
	active := f.active(t)
	lock := f.request(t, f.body(identity.ActionWalletLock, "duration-lock", active.Wallet))
	locked, err := f.n.management.Lock(ctx, lock)
	if err != nil {
		t.Fatal(err)
	}
	b := f.body(identity.ActionWalletUnlock, "duration-unlock", locked.Wallet)
	b.InputID = "management-input-000000000000000006"
	b.DurationSeconds = 12 * 3600
	invalid := f.request(t, b)
	if _, err := f.n.management.Unlock(ctx, invalid, model.Input{Password: f.password}); err == nil {
		t.Fatal("unlocked beyond configured maximum")
	}
	b.DurationSeconds = 30
	valid := f.request(t, b)
	if invalid.Proof.Message.CommandSequence != valid.Proof.Message.CommandSequence {
		t.Fatal("rejected duration consumed Owner sequence")
	}
	if out, err := f.n.management.Unlock(ctx, valid, model.Input{Password: f.password}); err != nil || !out.Wallet.Unlocked {
		t.Fatal("corrected duration failed", err)
	}
}

func TestLocalUnlockReplayCannotRenewOrRestoreLease(t *testing.T) {
	f := newManagementFixture(t)
	ctx := context.Background()
	active := f.active(t)
	b := f.body(identity.ActionWalletUnlock, "unlock-once", active.Wallet)
	b.DurationSeconds = 30
	b.InputID = "management-input-000000000000000006"
	q := f.request(t, b)
	unlock := func(want bool) {
		t.Helper()
		out, err := f.n.management.Unlock(ctx, q, model.Input{Password: f.password})
		if err != nil || out.Wallet == nil || out.Wallet.Unlocked != want {
			t.Fatalf("unlock should report unlocked=%t, err=%v", want, err)
		}
	}
	locker := f.cfg.keys.WalletLocker()
	unlock(true)
	before, err := locker.Status(ctx, b.WalletRef())
	if err != nil || before.ExpiresAt.IsZero() {
		t.Fatal("missing active lease", err)
	}
	unlock(true)
	if after, err := locker.Status(ctx, b.WalletRef()); err != nil || !after.ExpiresAt.Equal(before.ExpiresAt) {
		t.Error("retry changed lease expiry", err)
	}
	// Drop only the runtime lease, as happens on expiry. The wallet version
	// stays ACTIVE, so a version check alone cannot fence the old command.
	if err := locker.Lock(ctx, b.WalletRef()); err != nil {
		t.Fatal(err)
	}
	unlock(false)
	b.Operation = "unlock-fresh"
	b.InputID = "management-input-000000000000000007"
	q = f.request(t, b)
	unlock(true)
}

func TestStaleLockDoesNotRevokeCurrentLease(t *testing.T) {
	f := newManagementFixture(t)
	ctx := context.Background()
	active := f.active(t)
	stale := f.request(t, f.body(identity.ActionWalletLock, "stale-head", active.Wallet))
	b := f.body(identity.ActionWalletUnlock, "unlock-current", active.Wallet)
	b.InputID = "management-input-000000000000000006"
	if _, err := f.n.management.Unlock(ctx, f.request(t, b), model.Input{Password: f.password}); err != nil {
		t.Fatal(err)
	}
	version := f.body(identity.ActionWalletLock, "stale-version", active.Wallet)
	version.ExpectedVersion--
	for _, tc := range []struct {
		request model.Request
		want    error
	}{{stale, core.ErrReplayDetected}, {f.request(t, version), core.ErrVersionConflict}} {
		if _, err := f.n.management.Lock(ctx, tc.request); !errors.Is(err, tc.want) {
			t.Errorf("expected %v, got %v", tc.want, err)
		}
		if status, err := f.cfg.keys.WalletLocker().Status(ctx, b.WalletRef()); err != nil || !status.Unlocked {
			t.Errorf("rejected lock %s revoked the current lease: %v", tc.request.Body.Operation, err)
		}
	}
	current := f.request(t, f.body(identity.ActionWalletLock, "current-lock", active.Wallet))
	if out, err := f.n.management.Lock(ctx, current); err != nil || out.Wallet.Unlocked {
		t.Fatal("current lock failed", err)
	}
}

func TestConflictingLockPreservesCurrentLease(t *testing.T) {
	f := newManagementFixture(t)
	ctx := context.Background()
	active := f.active(t)
	b := f.body(identity.ActionWalletUnlock, "unlock-current", active.Wallet)
	b.InputID = "management-input-000000000000000006"
	if _, err := f.n.management.Unlock(ctx, f.request(t, b), model.Input{Password: f.password}); err != nil {
		t.Fatal(err)
	}
	locker := f.cfg.keys.WalletLocker()
	before, err := locker.Status(ctx, b.WalletRef())
	if err != nil || !before.Unlocked {
		t.Fatal("missing active lease", err)
	}

	// Policy activation uses the same Owner command chain, but has no local
	// management record. Each request below has the correct head and version.
	current := f.request(t, f.body(identity.ActionWalletLock, "lock-new", active.Wallet))
	for _, tc := range []struct {
		operation, message, key string
		want                    error
	}{
		{"lock-new", "proof-initial-policy", "lock-new", core.ErrReplayDetected},
		{"lock-new", "proof-lock-new", "initial-policy", core.ErrIdempotencyConflict},
		{"initial-policy", "proof-lock-new", "lock-new", core.ErrAlreadyExists},
	} {
		q := f.request(t, f.body(identity.ActionWalletLock, tc.operation, active.Wallet))
		q.Proof.Message.MessageID = tc.message
		q.Proof.Message.Request.IdempotencyKey = tc.key
		h, err := f.id.HashOwnerCommand(q.Proof.Message)
		if err != nil {
			t.Fatal(err)
		}
		q.Proof.Signature = identity.MessageSignature(ed25519.Sign(f.owner, h[:]))
		if _, err = f.n.management.Lock(ctx, q); !errors.Is(err, tc.want) {
			t.Errorf("expected %v, got %v", tc.want, err)
		}
		after, err := locker.Status(ctx, b.WalletRef())
		if err != nil || !after.Unlocked || !after.ExpiresAt.Equal(before.ExpiresAt) {
			t.Fatalf("lock rejected with %v changed the lease: unlocked=%t err=%v", tc.want, after.Unlocked, err)
		}
	}
	if out, err := f.n.management.Lock(ctx, current); err != nil || out.Wallet.Unlocked {
		t.Fatal("fresh lock failed", err)
	}
}

func TestManagementWalletLockUnlockReplayAndAgentProjection(t *testing.T) {
	f := newManagementFixture(t)
	active := f.active(t)
	b := f.body(identity.ActionWalletUnlock, "unlock-one", active.Wallet)
	b.InputID = "management-input-000000000000000006"
	q := f.request(t, b)
	unlocked, e := f.n.management.Unlock(context.Background(), q, model.Input{Password: f.password})
	if e != nil || !unlocked.Wallet.Unlocked {
		t.Fatal("unlock", e)
	}
	b = f.body(identity.ActionWalletLock, "lock-one", unlocked.Wallet)
	lock := f.request(t, b)
	locked, e := f.n.management.Lock(context.Background(), lock)
	if e != nil || locked.Wallet.Unlocked || locked.Wallet.State != core.WalletLocked {
		t.Fatal("lock", e)
	}
	if _, e = f.n.management.Unlock(context.Background(), q, model.Input{Password: f.password}); e == nil {
		t.Fatal("old unlock revived lease")
	}
	b = f.body(identity.ActionWalletUnlock, "unlock-two", locked.Wallet)
	b.InputID = "management-input-000000000000000007"
	q = f.request(t, b)
	if _, e = f.n.management.Unlock(context.Background(), q, model.Input{Password: managementTestSecret(t, "wrong-password")}); e == nil {
		t.Fatal("bad password accepted")
	}
	again, e := f.n.management.Unlock(context.Background(), q, model.Input{Password: f.password})
	if e != nil || !again.Wallet.Unlocked {
		t.Fatal("unlock locked", e)
	}
	replay, e := f.n.management.Lock(context.Background(), lock)
	if e != nil || !replay.Wallet.Unlocked {
		t.Fatal("historical lock revoked later unlock", e)
	}
	b = f.body(identity.ActionWalletRead, "agent-read", nil)
	b.Wallet = active.Wallet.WalletID
	proof := f.agentRead(t, b)
	out, e := f.n.management.AgentRead(context.Background(), b, proof)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(out)
	if e != nil || out.Wallet.Root != nil || out.Wallet.KeyRef != "" || out.Wallet.CreationID != "" || bytes.Contains(raw, []byte("ChainCode")) {
		t.Fatal("Agent learned Owner root")
	}
	b.Wallet = "another-wallet"
	if _, e = f.n.management.AgentRead(context.Background(), b, proof); e == nil {
		t.Fatal("cross wallet proof accepted")
	}
	b = f.body(model.AdminList, "owner-list", nil)
	b.Limit = 100
	out, e = f.n.management.OwnerRead(context.Background(), f.request(t, b))
	if e != nil || len(out.Wallets) != 1 || out.Wallets[0].Root == nil {
		t.Fatal("owner list", e)
	}
}

func TestManagementRealSocketsEnforceAdminAndSignedAgentReads(t *testing.T) {
	f := newManagementFixture(t)
	active := f.active(t)
	root, e := os.MkdirTemp("/tmp", "aw-management-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	cfg := f.cfg.cfg
	cfg.DevelopmentMode = true
	cfg.ListenAddress = filepath.Join(root, "run", "agent.sock")
	server, e := NewLocalAPI(context.Background(), f.n, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = server.Close(context.Background()) })
	call := func(socket, path string, b model.Body, proof []byte) (int, []byte) {
		t.Helper()
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
		defer tr.CloseIdleConnections()
		client := http.Client{Transport: tr, Timeout: time.Second * 10}
		r, e := http.NewRequest("GET", "http://unix"+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		body, e := f.c.EncodeManagement(b)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("X-Wallet-Body", base64.StdEncoding.EncodeToString(body))
		r.Header.Set("X-Wallet-Proof", base64.StdEncoding.EncodeToString(proof))
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		raw, e := io.ReadAll(res.Body)
		if e != nil {
			t.Fatal(e)
		}
		return res.StatusCode, raw
	}
	b := f.body(identity.ActionWalletRead, "socket-agent-read", nil)
	b.Wallet = active.Wallet.WalletID
	p := f.agentRead(t, b)
	proof, e := f.id.EncodeSignedAgentRequest(p)
	if e != nil {
		t.Fatal(e)
	}
	status, raw := call(cfg.ListenAddress, "/v1/wallets", b, proof)
	if status != 200 || bytes.Contains(raw, []byte("root")) || bytes.Contains(raw, []byte("key_ref")) {
		t.Fatal("agent socket", status, string(raw))
	}
	b = f.body(model.AdminList, "socket-owner-list", nil)
	b.Limit = 100
	q := f.request(t, b)
	proof, e = f.id.EncodeSignedOwnerCommand(q.Proof)
	if e != nil {
		t.Fatal(e)
	}
	if status, _ = call(cfg.ListenAddress, "/v1/admin/wallets", b, proof); status != 404 {
		t.Fatal("Admin route on Agent socket", status)
	}
	if status, raw = call(filepath.Join(root, "run", "admin.sock"), "/v1/admin/wallets", b, proof); status != 200 || !bytes.Contains(raw, []byte("root")) {
		t.Fatal("owner socket", status, string(raw))
	}
}
