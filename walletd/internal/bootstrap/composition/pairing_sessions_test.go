//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	pairapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func pairingDevice(t *testing.T, f *keyRuntimeFixtureConfig) model.Device {
	t.Helper()
	v, e := f.keys.InspectIdentity(storage.PeerAdmission(context.Background()))
	if e != nil {
		t.Fatal(e)
	}
	i := v.Device
	return model.Device{Instance: i.InstanceID, DeviceID: i.DeviceID(), Role: i.NodeRole, Key: identity.CredentialKey{PublicKey: i.PublicKey, KeyID: i.KeyID}, CredentialVersion: identity.CredentialVersion(i.CredentialVersion)}
}
func pairingProof(t *testing.T, s storage.UnitOfWork, f *keyRuntimeFixtureConfig, action identity.APIAction, op string, hash identity.MessageDigest) identity.SignedOwnerCommand {
	t.Helper()
	return pairingProofIssued(t, s, f, action, op, hash, time.Now().Add(-time.Second))
}

func pairingProofIssued(t *testing.T, s storage.UnitOfWork, f *keyRuntimeFixtureConfig, action identity.APIAction, op string, hash identity.MessageDigest, issued time.Time, target ...identity.MessageResource) identity.SignedOwnerCommand {
	t.Helper()
	var head identity.CommandChainHead
	if e := s.WithinTransaction(storage.PeerAdmission(context.Background()), func(tx storage.TxPorts) error {
		var e error
		head, e = tx.Replay().GetOwnerHead(tx.Context(), f.cfg.InstanceID)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	c, _ := canonical.New()
	seed := f.ownerSeed
	if seed == 0 {
		seed = 43
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	defer clear(key)
	r, ok := action.Permission()
	if !ok {
		t.Fatal("missing action", action)
	}
	resource := identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: f.cfg.InstanceID}
	if len(target) == 1 {
		resource = target[0]
	}
	now := time.Now()
	m := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: f.cfg.Environment, Resource: resource, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: r.BodyType, BodyHash: hash}, MessageID: "pair-proof-" + op, Request: identity.RequestBinding{RequestID: op, IdempotencyKey: op}, CommandSequence: head.Sequence + 1, PreviousCommandHash: head.CommandHash, IssuedAt: identity.MessageTime(issued.UnixMilli()), Expiry: identity.MessageTime(now.Add(10 * time.Minute).UnixMilli())}
	h, e := c.HashOwnerCommand(m)
	if e != nil {
		t.Fatal(e)
	}
	return identity.SignedOwnerCommand{Message: m, Signature: identity.MessageSignature(ed25519.Sign(key, h[:]))}
}
func pairingUnlock(t *testing.T, f *keyRuntimeFixtureConfig) secret.InstanceUnlockLease {
	t.Helper()
	pwd := managementTestSecret(t, "CANARY-local-node-password")
	l, e := f.keys.InstanceLocker().Unseal(context.Background(), f.cfg.InstanceID, secret.UnlockRequest{Password: pwd, Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeDeviceAudit, secret.PurposeMTLS}}})
	if e != nil {
		t.Fatal(e)
	}
	return l
}
func TestPairingDraftDurableReplayAndRoleScope(t *testing.T) {
	for _, role := range []core.NodeRole{core.RoleLocal, core.RolePolicy} {
		t.Run(string(role), func(t *testing.T) {
			ctx := context.Background()
			a, af := namedNodeFixture(t, core.RoleLocal, "pair-local")
			b, bf := namedNodeFixture(t, core.RolePolicy, "pair-policy")
			s, f := storage.UnitOfWork(a), af
			if role == core.RolePolicy {
				s, f = b, bf
			}
			engine, e := newPairingSessions(s, f.keys, f.cfg)
			if e != nil {
				t.Fatal(e)
			}
			c, _ := canonical.NewPairingCodec()
			d := model.DraftBody{Environment: f.cfg.Environment, Instance: f.cfg.InstanceID, OperationID: "draft-once", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 30}
			h, _ := c.HashPairingDraft(d)
			q := model.DraftRequest{Body: d, Proof: pairingProof(t, s, f, identity.ActionPairingDraft, string(d.OperationID), h)}
			if _, e = engine.Prepare(ctx, secret.InstanceUnlockLease{}, q); !errors.Is(e, core.ErrInstanceSealed) {
				t.Fatal("sealed session allowed", e)
			}
			lease := pairingUnlock(t, f)
			first, e := engine.Prepare(ctx, lease, q)
			if e != nil {
				t.Fatal("draft", e)
			}
			if len(first.PairingID) != 64 || first.State != model.Created || first.Version != 1 || first.OwnerAuthorized || first.Expired {
				t.Fatal("bad draft", first)
			}
			var wg sync.WaitGroup
			var failures atomic.Int64
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					v, e := engine.Prepare(ctx, lease, q)
					if e != nil || v.PairingID != first.PairingID || v.Version != 1 || !bytes.Equal(v.Authorization, first.Authorization) {
						failures.Add(1)
					}
				}()
			}
			wg.Wait()
			if failures.Load() != 0 {
				t.Fatal("retry changed draft")
			}
			var saved model.Record
			if e = s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				var e error
				saved, e = tx.Pairings().Get(tx.Context(), f.cfg.InstanceID, first.PairingID)
				return e
			}); e != nil {
				t.Fatal(e)
			}
			if saved.Event.Checkpoint.Kind != model.DraftCreated || saved.Event.Checkpoint.Session.Attempts != 0 || saved.Creation != d.OperationID || saved.Event.OwnerProof != q.Proof {
				t.Fatal("missing original signed evidence")
			}
			engine, e = newPairingSessions(s, f.keys, f.cfg)
			if e != nil {
				t.Fatal(e)
			}
			read := model.ReadBody{Environment: f.cfg.Environment, Instance: f.cfg.InstanceID, PairingID: first.PairingID, OperationID: "read-after-recompose"}
			rh, _ := c.HashPairingRead(read)
			rq := model.ReadRequest{Body: read, Proof: pairingProof(t, s, f, identity.ActionPairingRead, string(read.OperationID), rh)}
			if v, e := engine.Read(ctx, lease, rq); e != nil || v.PairingID != first.PairingID || v.Version != 1 {
				t.Fatal("lost durable session", e)
			}
			if e = f.keys.InstanceLocker().Seal(ctx, f.cfg.InstanceID); e != nil {
				t.Fatal(e)
			}
			if _, e = engine.Read(ctx, lease, rq); e == nil {
				t.Fatal("old lease survived seal")
			}
			lease = pairingUnlock(t, f)
			if v, e := engine.Prepare(ctx, lease, q); e != nil || v.PairingID != first.PairingID {
				t.Fatal("original request did not recover", e)
			}
		})
	}
}

type pairingFaultStore struct {
	base     storage.UnitOfWork
	mode     string
	injected atomic.Bool
	appends  atomic.Int64
}
type pairingFaultTx struct {
	storage.TxPorts
	owner   *pairingFaultStore
	written *bool
}
type pairingFaultRepository struct {
	storage.PairingRepository
	owner   *pairingFaultStore
	written *bool
}

func (s *pairingFaultStore) WithinTransaction(ctx context.Context, fn func(storage.TxPorts) error) error {
	written := false
	e := s.base.WithinTransaction(ctx, func(tx storage.TxPorts) error { return fn(pairingFaultTx{tx, s, &written}) })
	if e == nil && written && s.mode == "unknown" && s.injected.CompareAndSwap(false, true) {
		return core.ErrCommitUnknown
	}
	return e
}
func (t pairingFaultTx) Pairings() storage.PairingRepository {
	return pairingFaultRepository{t.TxPorts.Pairings(), t.owner, t.written}
}
func (r pairingFaultRepository) Append(ctx context.Context, h model.Head, event model.Event) error {
	if e := r.PairingRepository.Append(ctx, h, event); e != nil {
		return e
	}
	r.owner.appends.Add(1)
	*r.written = true
	if r.owner.mode == "rollback" && r.owner.injected.CompareAndSwap(false, true) {
		return core.ErrStorageFailure
	}
	return nil
}
func TestPairingDraftUnknownAndRollback(t *testing.T) {
	for _, mode := range []string{"unknown", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			a, af := namedNodeFixture(t, core.RoleLocal, "fault-local")
			_, bf := namedNodeFixture(t, core.RolePolicy, "fault-policy")
			wrapped := &pairingFaultStore{base: a, mode: mode}
			engine, e := newPairingSessions(wrapped, af.keys, af.cfg)
			if e != nil {
				t.Fatal(e)
			}
			c, _ := canonical.NewPairingCodec()
			d := model.DraftBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, OperationID: "fault-draft", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 30}
			h, _ := c.HashPairingDraft(d)
			q := model.DraftRequest{Body: d, Proof: pairingProof(t, a, af, identity.ActionPairingDraft, string(d.OperationID), h)}
			lease := pairingUnlock(t, af)
			if out, e := engine.Prepare(ctx, lease, q); e == nil || out.PairingID != "" {
				t.Fatal("unknown/failure advertised success", e)
			}
			var prior model.Record
			e = a.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				var e error
				prior, e = tx.Pairings().ByOperation(tx.Context(), core.OperationRef{Scope: core.OperationScope{InstanceID: af.cfg.InstanceID}, OperationID: d.OperationID})
				return e
			})
			if mode == "rollback" && !errors.Is(e, core.ErrNotFound) {
				t.Fatal("partial rollback", e)
			}
			if mode == "unknown" && e != nil {
				t.Fatal("committed session lost", e)
			}
			out, e := engine.Prepare(ctx, lease, q)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "unknown" && (out.PairingID != prior.Event.Checkpoint.Session.Authorization.PairingID || wrapped.appends.Load() != 1) {
				t.Fatal("unknown retry created second session")
			}
		})
	}
}
func TestPairingDraftDetectsTamperedHead(t *testing.T) {
	ctx := context.Background()
	a, af := namedNodeFixture(t, core.RoleLocal, "tamper-local")
	_, bf := namedNodeFixture(t, core.RolePolicy, "tamper-policy")
	engine, e := newPairingSessions(a, af.keys, af.cfg)
	if e != nil {
		t.Fatal(e)
	}
	c, _ := canonical.NewPairingCodec()
	d := model.DraftBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, OperationID: "tamper-draft", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 30}
	h, _ := c.HashPairingDraft(d)
	lease := pairingUnlock(t, af)
	out, e := engine.Prepare(ctx, lease, model.DraftRequest{Body: d, Proof: pairingProof(t, a, af, identity.ActionPairingDraft, string(d.OperationID), h)})
	if e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", filepath.Join(af.cfg.DataDirectory, "walletd.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if _, e = db.Exec("UPDATE pairing_sessions SET state='AUTHORIZED' WHERE pairing_id=?", out.PairingID); e != nil {
		t.Fatal(e)
	}
	r := model.ReadBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, PairingID: out.PairingID, OperationID: "read-tampered"}
	rh, _ := c.HashPairingRead(r)
	if _, e = engine.Read(ctx, lease, model.ReadRequest{Body: r, Proof: pairingProof(t, a, af, identity.ActionPairingRead, string(r.OperationID), rh)}); !errors.Is(e, core.ErrStorageFailure) {
		t.Fatal("unsigned head trusted", e)
	}
}

type brokenPairingEntropy struct{ calls int }

func (s *brokenPairingEntropy) Read(p []byte) (int, error) {
	s.calls++
	clear(p)
	return len(p) - 1, nil
}
func controlledPairingSessions(t *testing.T, s storage.UnitOfWork, f *keyRuntimeFixtureConfig, source cryptoport.EntropySource, now func() time.Time) *pairapp.Sessions {
	t.Helper()
	return controlledKeygenRecovery(t, s, f, source, now, nil)
}

func controlledKeygenRecovery(t *testing.T, s storage.UnitOfWork, f *keyRuntimeFixtureConfig, source cryptoport.EntropySource, now func() time.Time, recovery pairapp.KeygenRecovery) *pairapp.Sessions {
	t.Helper()
	a, e := NewAuthenticators(s, f.cfg.InstanceID, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	az, e := NewAPIAuthorizer(s, f.cfg.InstanceID, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	r, e := NewReplayGuard(s, f.cfg.InstanceID, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	c, _ := canonical.NewPairingCodec()
	id, _ := canonical.New()
	sig, _ := crypt.New(id)
	pc, _ := canonical.NewPeeringCodec()
	engine, e := pairapp.NewSessions(pairapp.SessionDependencies{KeygenRecovery: recovery, PeerCodec: pc, Instance: f.cfg.InstanceID, Environment: f.cfg.Environment, Role: f.cfg.NodeRole, Store: s, Authenticate: a, Authorize: az, Replay: r, Codec: c, Control: c, Identity: id, Signatures: sig, LiveDeviceIdentity: f.keys.LiveDeviceIdentity, Devices: f.keys.Devices(), Entropy: source, Now: now})
	if e != nil {
		t.Fatal(e)
	}
	return engine
}
func TestPairingDraftExpiryAndEntropyFailure(t *testing.T) {
	ctx := context.Background()
	a, af := namedNodeFixture(t, core.RoleLocal, "clock-local")
	_, bf := namedNodeFixture(t, core.RolePolicy, "clock-policy")
	c, _ := canonical.NewPairingCodec()
	d := model.DraftBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, OperationID: "clock-draft", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 1}
	h, _ := c.HashPairingDraft(d)
	proof := pairingProof(t, a, af, identity.ActionPairingDraft, string(d.OperationID), h)
	q := model.DraftRequest{Body: d, Proof: proof}
	lease := pairingUnlock(t, af)
	broken := &brokenPairingEntropy{}
	now := time.Now().UTC()
	badEngine := controlledPairingSessions(t, a, af, broken, func() time.Time { return now })
	if v, e := badEngine.Prepare(ctx, lease, q); !errors.Is(e, core.ErrEntropyFailure) || v.PairingID != "" || broken.calls != 1 {
		t.Fatal("partial entropy published", e)
	}
	engine := controlledPairingSessions(t, a, af, newEntropySource(), func() time.Time { return now })
	first, e := engine.Prepare(ctx, lease, q)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(2 * time.Second)
	read := model.ReadBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, PairingID: first.PairingID, OperationID: "expired-read"}
	rh, _ := c.HashPairingRead(read)
	v, e := engine.Read(ctx, lease, model.ReadRequest{Body: read, Proof: pairingProof(t, a, af, identity.ActionPairingRead, string(read.OperationID), rh)})
	if e != nil || !v.Expired || v.OwnerAuthorized {
		t.Fatal("expired proposal advertised authority", e)
	}
	v, e = engine.Prepare(ctx, lease, q)
	if e != nil || !v.Expired || v.PairingID != first.PairingID || !bytes.Equal(v.Authorization, first.Authorization) {
		t.Fatal("old retry renewed authorization", e)
	}
}
