//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strings"
	"testing"
	"time"
)

func (f *managementFixture) nextPolicy(t *testing.T, ref core.WalletRef) policy.ManifestFields {
	t.Helper()
	var r policy.Record
	if e := f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		r, e = tx.Policies().GetCurrent(tx.Context(), ref)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	fields := r.Signed.Manifest.Fields()
	fields.PolicyVersion++
	fields.PreviousPolicyHash = r.Hash
	return fields
}
func (f *managementFixture) policyRequest(t *testing.T, fields policy.ManifestFields, op core.OperationID, agentSeed byte) policy.ActivationRequest {
	t.Helper()
	m, e := policy.NewManifest(fields)
	if e != nil {
		t.Fatal(e)
	}
	pc, _ := canonical.NewPolicyManifestCodec()
	mh, e := pc.HashManifest(m)
	if e != nil {
		t.Fatal(e)
	}
	q := policy.ActivationRequest{OperationID: op, Signed: policy.SignedManifest{Manifest: m, Signature: identity.MessageSignature(ed25519.Sign(f.owner, mh[:]))}}
	var ph identity.MessageDigest
	if agentSeed != 0 {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{agentSeed}, 32))
		defer clear(key)
		now := time.Now()
		msg, e := policy.AgentBindingProofMessage(m, mh, identity.MessageTime(now.Add(-time.Second).UnixMilli()), identity.MessageTime(now.Add(10*time.Minute).UnixMilli()))
		if e != nil {
			t.Fatal(e)
		}
		h, e := f.id.HashAgentRequest(msg)
		if e != nil {
			t.Fatal(e)
		}
		q.Possession = identity.SignedAgentRequest{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(key, h[:]))}
		raw, e := f.id.EncodeSignedAgentRequest(q.Possession)
		if e != nil {
			t.Fatal(e)
		}
		ph = identity.MessageDigest(sha256.Sum256(append([]byte(policy.DomainAgentPossessionHash), raw...)))
	}
	ac, _ := canonical.NewPolicyActivationCodec()
	h, e := ac.HashPolicyActivationBody(policy.ActivationBody{Scope: fields.Scope, OperationID: op, ManifestHash: mh, PossessionHash: ph})
	if e != nil {
		t.Fatal(e)
	}
	q.Authorization = f.proof(t, op, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: fields.Scope.Wallet.InstanceID, WalletID: fields.Scope.Wallet.WalletID}, "policy.write.v1", h)
	return q
}

type rejectActivationRecord struct{}

func (rejectActivationRecord) RecordPolicyActivation(context.Context, storage.TxPorts, policy.ActivationRecord) error {
	return core.ErrStorageFailure
}
func (rejectActivationRecord) CheckPolicyActivation(context.Context, storage.TxPorts, policy.ActivationRecord) error {
	return core.ErrStorageFailure
}
func TestExpiredLocalPolicyDeniesFreshAndReplayedAgentReads(t *testing.T) {
	f := newManagementFixture(t)
	ctx := context.Background()
	active := f.active(t)
	ref := core.WalletRef{InstanceID: f.cfg.cfg.InstanceID, WalletID: active.Wallet.WalletID}
	body := f.body(identity.ActionWalletRead, "read-before-expiry", nil)
	body.Wallet = ref.WalletID
	proof := f.agentRead(t, body)
	if _, err := f.n.management.AgentRead(ctx, body, proof); err != nil {
		t.Fatal(err)
	}
	fields := f.nextPolicy(t, ref)
	expiry := time.Now().Add(3 * time.Second)
	fields.ExpiresAt = identity.MessageTime(expiry.UnixMilli())
	if _, err := f.n.management.WritePolicy(ctx, f.policyRequest(t, fields, "short-policy", 0), identity.ActionPolicyWrite); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(expiry))
	if _, err := f.n.management.AgentRead(ctx, body, proof); !errors.Is(err, core.ErrAuthorizationDenied) {
		t.Errorf("expired policy allowed replay or returned unexpected error: %v", err)
	}
	body.Operation = "read-after-expiry"
	h, err := f.c.HashManagement(body)
	if err != nil {
		t.Fatal(err)
	}
	fresh := f.agentProof(t, body.Action, string(body.Operation), ref, h)
	if _, err := f.n.management.AgentRead(ctx, body, fresh); !errors.Is(err, core.ErrAuthorizationDenied) {
		t.Errorf("expired policy allowed new read or returned unexpected error: %v", err)
	}
}

func TestManagementPolicyUpdatesRevokeEnrollAndAtomicAudit(t *testing.T) {
	f := newManagementFixture(t)
	active := f.active(t)
	ref := core.WalletRef{InstanceID: f.cfg.cfg.InstanceID, WalletID: active.Wallet.WalletID}
	fields := f.nextPolicy(t, ref)
	fields.Rules.TransactionCount++
	q := f.policyRequest(t, fields, "policy-update", 0)
	if _, e := f.n.activation.ActivateRecorded(context.Background(), q, rejectActivationRecord{}); e == nil {
		t.Fatal("failed audit committed policy")
	}
	if got := f.nextPolicy(t, ref); got.PolicyVersion != 2 {
		t.Fatal("partial policy persisted")
	}
	if _, e := f.n.management.WritePolicy(context.Background(), q, identity.ActionAgentRevoke); e == nil {
		t.Fatal("revoke route accepted rules-only change")
	}
	result, e := f.n.management.WritePolicy(context.Background(), q, identity.ActionPolicyWrite)
	if e != nil || result.PolicyVersion != 2 {
		t.Fatal("policy update", e)
	}
	again, e := f.n.management.WritePolicy(context.Background(), q, identity.ActionPolicyWrite)
	if e != nil || again != result {
		t.Fatal("policy retry", e)
	}
	b := f.body(identity.ActionWalletRead, "agent-before-revoke", nil)
	b.Wallet = ref.WalletID
	proof := f.agentRead(t, b)
	if _, e = f.n.management.AgentRead(context.Background(), b, proof); e != nil {
		t.Fatal(e)
	}
	fields = f.nextPolicy(t, ref)
	fields.Agent.Status = identity.CredentialRevoked
	q = f.policyRequest(t, fields, "agent-revoke", 0)
	result, e = f.n.management.WritePolicy(context.Background(), q, identity.ActionAgentRevoke)
	if e != nil || result.BindingChange != policy.BindingRevoke || result.WalletState != core.WalletLocked {
		t.Fatal("revoke", e)
	}
	if _, e = f.n.management.AgentRead(context.Background(), b, proof); e == nil {
		t.Fatal("revoked Agent retained read access")
	}
	fields = f.nextPolicy(t, ref)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{55}, 32))
	defer clear(key)
	pub := identity.IdentityPublicKey(key[32:])
	fields.Agent = policy.AgentBinding{AgentID: "new-management-agent", Key: identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}, CredentialVersion: 1, BindingVersion: 2, Status: identity.CredentialActive, Scopes: []string{"wallet.read"}}
	q = f.policyRequest(t, fields, "agent-enroll", 55)
	result, e = f.n.management.WritePolicy(context.Background(), q, identity.ActionAgentEnroll)
	if e != nil || result.AgentID != "new-management-agent" {
		t.Fatal("enroll", e)
	}
	if e = f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		c := audit.Chain{Environment: f.cfg.cfg.Environment, Wallet: ref, Actor: core.RoleLocal}
		for _, id := range []string{"policy-update", "agent-revoke", "agent-enroll"} {
			if _, e := tx.Audits().Get(tx.Context(), c, model.Event("mgmt-policy-", core.OperationID(id)).ID(c.Wallet)); e != nil {
				return e
			}
			if _, e := tx.Journal().Get(tx.Context(), c, model.Event("mgmt-policy-", core.OperationID(id)).ID(c.Wallet)); e != nil {
				return e
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
func TestManagementActiveBackupAndControlledMnemonicExport(t *testing.T) {
	f := newManagementFixture(t)
	active := f.active(t)
	b := f.body(model.Backup, "runtime-backup", active.Wallet)
	b.InputID = "management-input-000000000000000008"
	backup, e := f.n.management.Backup(context.Background(), f.request(t, b), model.Input{Password: f.password, RecoveryKey: f.recovery})
	if e != nil {
		t.Fatal(e)
	}
	pkg, e := wallet.NewLocalHDRecoveryPackage(backup.Package)
	if e != nil {
		t.Fatal(e)
	}
	b = f.body(model.VerifyBackup, "runtime-verify", active.Wallet)
	b.InputID = "management-input-000000000000000009"
	b.Creation = active.Wallet.CreationID
	b.VerificationID = "runtime-verification"
	b.PackageHash = pkg.Hash()
	verified, e := f.n.management.VerifyBackup(context.Background(), f.request(t, b), model.Input{Password: f.password, RecoveryKey: f.recovery, Package: pkg})
	if e != nil || verified.Wallet.Version != active.Wallet.Version {
		t.Fatal("runtime verify altered lifecycle", e)
	}
	b = f.body(model.ExportMnemonic, "export-mnemonic", active.Wallet)
	b.InputID = "management-input-000000000000000010"
	q := f.request(t, b)
	calls := 0
	var borrowed secret.SecretBytes
	use := func(_ context.Context, words secret.SecretBytes, phrase bool) error {
		calls++
		borrowed = words
		if phrase {
			t.Fatal("unexpected passphrase")
		}
		return words.Use(func(raw []byte) error {
			if string(raw) != "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" {
				t.Fatal("wrong mnemonic")
			}
			return nil
		})
	}
	if e = f.n.management.WithMnemonic(context.Background(), q, model.Input{Password: managementTestSecret(t, "bad-password")}, use); e == nil || calls != 0 {
		t.Fatal("wrong password leaked mnemonic")
	}
	if e = f.n.management.WithMnemonic(context.Background(), q, model.Input{Password: f.password}, use); e != nil || calls != 1 {
		t.Fatal("export", e)
	}
	select {
	case <-borrowed.Cleared():
	default:
		t.Fatal("export retained plaintext")
	}
	if e = f.n.management.WithMnemonic(context.Background(), q, model.Input{Password: managementTestSecret(t, "bad-password")}, use); e == nil || calls != 1 {
		t.Fatal("export replay bypassed password")
	}
	if e = f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		op, e := tx.Operations().Get(tx.Context(), b.Ref())
		if e != nil {
			return e
		}
		raw, e := json.Marshal(op)
		if e != nil {
			return e
		}
		if bytes.Contains(raw, []byte("abandon")) || bytes.Contains(raw, []byte("CANARY")) {
			t.Fatal("plaintext persisted in operation")
		}
		v, e := tx.LocalHD().GetBackupVerification(tx.Context(), b.WalletRef())
		if e != nil {
			return e
		}
		if v.VerificationID != "backup-verification" {
			t.Fatal("runtime verify overwrote initial checkpoint")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestManagementRestartRequiresUnsealAndPreservesPassphraseRoot(t *testing.T) {
	f := newManagementFixture(t)
	phrase := managementTestSecret(t, "  TREZOR  ")
	ready, pkg := f.ready(t, f.stagePhrase(t, "creation-one", &phrase))
	active, e := f.n.management.ActivateInitial(context.Background(), f.activation(t, ready, pkg))
	if e != nil {
		t.Fatal(e)
	}
	f.n.Close()
	if e = f.cfg.keys.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	runtime, e := NewKeyRuntime(f.s, f.cfg.cfg.InstanceID, f.cfg.cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	node, e := NewLocalNode(context.Background(), f.s, runtime, f.cfg.cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(node.Close)
	f.n = node
	b := f.body(model.ExportMnemonic, "restart-export-sealed", active.Wallet)
	b.InputID = "management-input-000000000000000012"
	q := f.request(t, b)
	called := false
	use := func(ctx context.Context, words secret.SecretBytes, hasPhrase bool) error {
		called = true
		if !hasPhrase {
			t.Fatal("passphrase marker lost")
		}
		material, e := (bip39mnemonic.Importer{}).Import(ctx, words, &phrase)
		if e != nil {
			return e
		}
		defer material.Destroy()
		root, e := (localhd.RootDeriver{}).RootIdentity(ctx, material.Seed)
		if e != nil {
			return e
		}
		if root != *active.Wallet.Root {
			t.Fatal("restored root changed")
		}
		return nil
	}
	if e = node.management.WithMnemonic(context.Background(), q, model.Input{Password: f.password}, use); e == nil || called {
		t.Fatal("restart recovered a lease")
	}
	b = f.body(identity.ActionInstanceUnseal, "restart-unseal", nil)
	b.InputID = "management-input-000000000000000013"
	if _, e = node.management.Unseal(context.Background(), f.request(t, b), model.Input{Password: managementTestSecret(t, "CANARY-local-node-password")}); e != nil {
		t.Fatal(e)
	}
	b = f.body(model.ExportMnemonic, "restart-export", active.Wallet)
	b.InputID = "management-input-000000000000000014"
	if e = node.management.WithMnemonic(context.Background(), f.request(t, b), model.Input{Password: f.password}, use); e != nil || !called {
		t.Fatal("restart export", e)
	}
}

func TestManagementOwnerPaginationAndAgentCannotReadOtherWallet(t *testing.T) {
	f := newManagementFixture(t)
	active := f.active(t)
	b := f.body(identity.ActionWalletCreate, "create-second-wallet", nil)
	b.Creation = "creation-two"
	b.InputID = "management-input-000000000000000015"
	second, e := f.n.management.Create(context.Background(), f.request(t, b), model.Input{Password: f.password})
	if e != nil {
		t.Fatal(e)
	}
	b = f.body(model.AdminList, "page-one", nil)
	b.Limit = 1
	first, e := f.n.management.OwnerRead(context.Background(), f.request(t, b))
	if e != nil || len(first.Wallets) != 1 || first.NextCursor == "" {
		t.Fatal("page one", e)
	}
	b = f.body(model.AdminList, "page-two", nil)
	b.Limit = 1
	b.AfterID = first.NextCursor
	next, e := f.n.management.OwnerRead(context.Background(), f.request(t, b))
	if e != nil || len(next.Wallets) != 1 || first.Wallets[0].WalletID == next.Wallets[0].WalletID {
		t.Fatal("page two", e)
	}
	b = f.body(identity.ActionWalletRead, "other-wallet-read", nil)
	b.Wallet = second.Wallet.WalletID
	if _, e = f.n.management.AgentRead(context.Background(), b, f.agentRead(t, b)); e == nil {
		t.Fatal("Agent accessed existing other wallet")
	}
	b = f.body(identity.ActionWalletRead, "own-wallet-read", nil)
	b.Wallet = active.Wallet.WalletID
	if out, e := f.n.management.AgentRead(context.Background(), b, f.agentRead(t, b)); e != nil || out.Wallet.WalletID != active.Wallet.WalletID {
		t.Fatal("own wallet read", e)
	}
}

func TestManagementMaximumCreationIDStillCommitsAudit(t *testing.T) {
	f := newManagementFixture(t)
	b := f.body(identity.ActionWalletCreate, "maximum-id-create", nil)
	b.Creation = core.OperationID(strings.Repeat("c", core.MaxIdentifierBytes))
	b.InputID = "management-input-000000000000000016"
	out, e := f.n.management.Create(context.Background(), f.request(t, b), model.Input{Password: f.password})
	if e != nil {
		t.Fatal(e)
	}
	id := model.Event("mgmt-stage-", b.Creation).ID(core.WalletRef{InstanceID: b.Instance, WalletID: out.Wallet.WalletID})
	if !core.ValidToken(id, core.MaxIdentifierBytes) {
		t.Fatal("oversized event")
	}
	if e = f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		_, e := tx.Audits().Get(tx.Context(), audit.Chain{Environment: b.Environment, Wallet: core.WalletRef{InstanceID: b.Instance, WalletID: out.Wallet.WalletID}, Actor: core.RoleLocal}, id)
		return e
	}); e != nil {
		t.Fatal(e)
	}
}

func TestManagementCrossWalletOperationReuseCannotExposeAnotherBackup(t *testing.T) {
	f := newManagementFixture(t)
	first := f.stage(t, "creation-one")
	b := f.body(identity.ActionWalletCreate, "create-other-wallet", nil)
	b.Creation = "creation-two"
	b.InputID = "management-input-000000000000000017"
	second, e := f.n.management.Create(context.Background(), f.request(t, b), model.Input{Password: f.password})
	if e != nil {
		t.Fatal(e)
	}
	var packages [][]byte
	for i, v := range []*model.WalletView{first.Wallet, second.Wallet} {
		b = f.body(model.Backup, "shared-backup-operation", v)
		b.InputID = "management-input-000000000000000018"
		q := f.request(t, b)
		// Both MessageID and OperationID are instance-wide; a new wallet must use a new operation.
		if i == 1 {
			q.Proof.Message.MessageID = "proof-second-wallet-backup"
			h, e := f.id.HashOwnerCommand(q.Proof.Message)
			if e != nil {
				t.Fatal(e)
			}
			q.Proof.Signature = identity.MessageSignature(ed25519.Sign(f.owner, h[:]))
		}
		out, e := f.n.management.Backup(context.Background(), q, model.Input{Password: f.password, RecoveryKey: f.recovery})
		if i == 1 {
			if e == nil || len(out.Package) != 0 {
				t.Fatal("cross-wallet operation reuse leaked backup")
			}
			b.Operation = "second-backup-operation"
			q = f.request(t, b)
			out, e = f.n.management.Backup(context.Background(), q, model.Input{Password: f.password, RecoveryKey: f.recovery})
		}
		if e != nil {
			t.Fatal("wallet backup", i, e)
		}
		again, e := f.n.management.Backup(context.Background(), q, model.Input{Password: f.password, RecoveryKey: f.recovery})
		if e != nil || !bytes.Equal(again.Package, out.Package) {
			t.Fatal("backup retry", i, e)
		}
		packages = append(packages, out.Package)
	}
	if bytes.Equal(packages[0], packages[1]) {
		t.Fatal("wallet backup collision")
	}
}
