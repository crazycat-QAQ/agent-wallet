//go:build linux || darwin

package composition

import (
	"context"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func TestPairingOwnerAuthorizesBothWithoutGrantingPeerTrust(t *testing.T) {
	ctx := context.Background()
	a, af := namedNodeFixture(t, core.RoleLocal, "approve-local")
	b, bf := namedNodeFixture(t, core.RolePolicy, "approve-policy")
	ac, e := newPairingSessions(a, af.keys, af.cfg)
	if e != nil {
		t.Fatal(e)
	}
	bc, e := newPairingSessions(b, bf.keys, bf.cfg)
	if e != nil {
		t.Fatal(e)
	}
	la, lb := pairingUnlock(t, af), pairingUnlock(t, bf)
	c, _ := canonical.NewPairingCodec()
	d := model.DraftBody{Environment: bf.cfg.Environment, Instance: bf.cfg.InstanceID, OperationID: "prepare-at-policy", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 300}
	dh, _ := c.HashPairingDraft(d)
	draft, e := bc.Prepare(ctx, lb, model.DraftRequest{Body: d, Proof: pairingProof(t, b, bf, identity.ActionPairingDraft, string(d.OperationID), dh)})
	if e != nil {
		t.Fatal(e)
	}
	grant, e := c.DecodePairingAuthorization(draft.Authorization)
	if e != nil {
		t.Fatal(e)
	}
	gh, _ := c.HashPairingAuthorization(grant)
	qb := model.AuthorizationRequest{Body: grant, Proof: pairingProof(t, b, bf, identity.ActionPairingAuthorize, "approve-b", gh)}
	if _, e = ac.Authorize(ctx, la, qb); !errors.Is(e, core.ErrAuthenticationFailed) {
		t.Fatal("B command accepted by A", e)
	}
	wrong := qb
	wrong.Proof.Signature[0] ^= 1
	if _, e = bc.Authorize(ctx, lb, wrong); e == nil {
		t.Fatal("forged Owner allowed")
	}
	var before model.Record
	if e = b.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		before, e = tx.Pairings().Get(tx.Context(), bf.cfg.InstanceID, grant.PairingID)
		return e
	}); e != nil || before.Event.Checkpoint.Session.Attempts != 0 {
		t.Fatal("unauthenticated caller burned failures", e)
	}
	bout, e := bc.Authorize(ctx, lb, qb)
	if e != nil || bout.Rejection != model.NoRejection || bout.View.State != model.Authorized || !bout.View.OwnerAuthorized || bout.View.PeerBound || bout.View.Version != 2 {
		t.Fatal("B not authorized correctly", e, bout)
	}
	qa := model.AuthorizationRequest{Body: grant, Proof: pairingProof(t, a, af, identity.ActionPairingAuthorize, "approve-a", gh)}
	aout, e := ac.Authorize(ctx, la, qa)
	if e != nil || aout.View.State != model.Authorized || !aout.View.OwnerAuthorized || aout.View.Version != 1 || aout.View.PeerBound || aout.View.PairingID != bout.View.PairingID || aout.View.AuthorizationHash != bout.View.AuthorizationHash {
		t.Fatal("A import changed original authorization", e, aout)
	}
	for i := 0; i < 2; i++ {
		v, e := bc.Authorize(ctx, lb, qb)
		if e != nil || v.View.Version != 2 || v.Rejection != model.NoRejection {
			t.Fatal("original approval replay repeated effect", e)
		}
	}
	second := model.AuthorizationRequest{Body: grant, Proof: pairingProof(t, b, bf, identity.ActionPairingAuthorize, "second-approval", gh)}
	if _, e = bc.Authorize(ctx, lb, second); !errors.Is(e, core.ErrAlreadyExists) {
		t.Fatal("authorization consumed twice", e)
	}
	if e = b.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, e := tx.Identity().GetDevice(tx.Context(), identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: bf.cfg.InstanceID, DeviceID: grant.Devices.Local.DeviceID}, CredentialVersion: 1})
		if !errors.Is(e, core.ErrNotFound) {
			t.Fatal("Owner approval registered trusted remote device", e)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestPairingOwnerMismatchCountsExactlyOnceAndStops(t *testing.T) {
	ctx := context.Background()
	a, af := namedNodeFixture(t, core.RoleLocal, "failure-local")
	_, bf := namedNodeFixture(t, core.RolePolicy, "failure-policy")
	engine, e := newPairingSessions(a, af.keys, af.cfg)
	if e != nil {
		t.Fatal(e)
	}
	lease := pairingUnlock(t, af)
	c, _ := canonical.NewPairingCodec()
	d := model.DraftBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, OperationID: "mismatch-prepare", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 300}
	dh, _ := c.HashPairingDraft(d)
	v, e := engine.Prepare(ctx, lease, model.DraftRequest{Body: d, Proof: pairingProof(t, a, af, identity.ActionPairingDraft, string(d.OperationID), dh)})
	if e != nil {
		t.Fatal(e)
	}
	original, e := c.DecodePairingAuthorization(v.Authorization)
	if e != nil {
		t.Fatal(e)
	}
	for i := uint64(1); i <= model.MaxPairingAttempts; i++ {
		wrong := original
		wrong.Devices.Policy.DeviceID = "wrong-device"
		h, _ := c.HashPairingAuthorization(wrong)
		op := []string{"one", "two", "three", "four", "five"}[i-1]
		q := model.AuthorizationRequest{Body: wrong, Proof: pairingProof(t, a, af, identity.ActionPairingAuthorize, op, h)}
		out, e := engine.Authorize(ctx, lease, q)
		if e != nil || out.Rejection != model.AuthorizationMismatch || out.View.Attempts != i || out.View.OwnerAuthorized {
			t.Fatal("mismatch not counted", e, out)
		}
		if i == model.MaxPairingAttempts && out.View.State != model.Failed {
			t.Fatal("failed budget did not close session")
		}
		retry, e := engine.Authorize(ctx, lease, q)
		if e != nil || retry.View.Attempts != i || retry.Rejection != model.AuthorizationMismatch {
			t.Fatal("replay consumed failure twice", e, retry)
		}
	}
	h, _ := c.HashPairingAuthorization(original)
	q := model.AuthorizationRequest{Body: original, Proof: pairingProof(t, a, af, identity.ActionPairingAuthorize, "late-valid-approval", h)}
	if _, e = engine.Authorize(ctx, lease, q); !errors.Is(e, core.ErrInvalidTransition) {
		t.Fatal("failed session revived", e)
	}
}

func TestPairingOwnerExpiryIsPersistedAndCannotBeExtended(t *testing.T) {
	ctx := context.Background()
	a, af := namedNodeFixture(t, core.RoleLocal, "expiry-local")
	_, bf := namedNodeFixture(t, core.RolePolicy, "expiry-policy")
	now := time.Now().UTC()
	engine := controlledPairingSessions(t, a, af, newEntropySource(), func() time.Time { return now })
	lease := pairingUnlock(t, af)
	c, _ := canonical.NewPairingCodec()
	d := model.DraftBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, OperationID: "expiry-prepare", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 1}
	h, _ := c.HashPairingDraft(d)
	v, e := engine.Prepare(ctx, lease, model.DraftRequest{Body: d, Proof: pairingProof(t, a, af, identity.ActionPairingDraft, string(d.OperationID), h)})
	if e != nil {
		t.Fatal(e)
	}
	grant, e := c.DecodePairingAuthorization(v.Authorization)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(2 * time.Second)
	gh, _ := c.HashPairingAuthorization(grant)
	q := model.AuthorizationRequest{Body: grant, Proof: pairingProof(t, a, af, identity.ActionPairingAuthorize, "expired-approval", gh)}
	out, e := engine.Authorize(ctx, lease, q)
	if e != nil || out.Rejection != model.AuthorizationExpired || out.View.State != model.Expired || !out.View.Expired || out.View.OwnerAuthorized || out.View.Attempts != 0 {
		t.Fatal("expired approval granted authority", e, out)
	}
	if again, e := engine.Authorize(ctx, lease, q); e != nil || again.View.Version != out.View.Version || again.Rejection != model.AuthorizationExpired {
		t.Fatal("expiry replay changed", e)
	}
}

func TestPairingAuthorizationCommitUnknownResumesOriginal(t *testing.T) {
	ctx := context.Background()
	a, af := namedNodeFixture(t, core.RoleLocal, "unknown-local")
	_, bf := namedNodeFixture(t, core.RolePolicy, "unknown-policy")
	c, _ := canonical.NewPairingCodec()
	engine, e := newPairingSessions(a, af.keys, af.cfg)
	if e != nil {
		t.Fatal(e)
	}
	lease := pairingUnlock(t, af)
	d := model.DraftBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, OperationID: "unknown-prepare", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 300}
	dh, _ := c.HashPairingDraft(d)
	v, e := engine.Prepare(ctx, lease, model.DraftRequest{Body: d, Proof: pairingProof(t, a, af, identity.ActionPairingDraft, string(d.OperationID), dh)})
	if e != nil {
		t.Fatal(e)
	}
	grant, e := c.DecodePairingAuthorization(v.Authorization)
	if e != nil {
		t.Fatal(e)
	}
	gh, _ := c.HashPairingAuthorization(grant)
	q := model.AuthorizationRequest{Body: grant, Proof: pairingProof(t, a, af, identity.ActionPairingAuthorize, "unknown-approve", gh)}
	fault := &pairingFaultStore{base: a, mode: "unknown"}
	engine, e = newPairingSessions(fault, af.keys, af.cfg)
	if e != nil {
		t.Fatal(e)
	}
	if out, e := engine.Authorize(ctx, lease, q); !errors.Is(e, core.ErrCommitUnknown) || out.View.PairingID != "" {
		t.Fatal("unknown approval advertised success", e)
	}
	out, e := engine.Authorize(ctx, lease, q)
	if e != nil || out.View.PairingID != grant.PairingID || out.View.Version != 2 || out.Rejection != model.NoRejection || fault.appends.Load() != 1 {
		t.Fatal("unknown approval re-executed", e, out)
	}
}

func TestPairingRestartKeepsAuthorizationAndLosesLease(t *testing.T) {
	ctx := context.Background()
	a, af := namedNodeFixture(t, core.RoleLocal, "restart-local")
	_, bf := namedNodeFixture(t, core.RolePolicy, "restart-policy")
	c, _ := canonical.NewPairingCodec()
	engine, e := newPairingSessions(a, af.keys, af.cfg)
	if e != nil {
		t.Fatal(e)
	}
	lease := pairingUnlock(t, af)
	d := model.DraftBody{Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, OperationID: "restart-prepare", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 300}
	dh, _ := c.HashPairingDraft(d)
	v, e := engine.Prepare(ctx, lease, model.DraftRequest{Body: d, Proof: pairingProof(t, a, af, identity.ActionPairingDraft, string(d.OperationID), dh)})
	if e != nil {
		t.Fatal(e)
	}
	grant, e := c.DecodePairingAuthorization(v.Authorization)
	if e != nil {
		t.Fatal(e)
	}
	gh, _ := c.HashPairingAuthorization(grant)
	q := model.AuthorizationRequest{Body: grant, Proof: pairingProof(t, a, af, identity.ActionPairingAuthorize, "restart-approve", gh)}
	first, e := engine.Authorize(ctx, lease, q)
	if e != nil {
		t.Fatal(e)
	}
	if e = af.keys.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e = a.Close(ctx); e != nil {
		t.Fatal(e)
	}
	reopened, e := sqlite.Open(ctx, sqlite.Options{Directory: localfs.Options{Path: af.cfg.DataDirectory, DevelopmentMode: true, ExistingOnly: true}})
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close(context.Background())
	runtime, e := NewKeyRuntime(reopened, af.cfg.InstanceID, af.cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer runtime.Close(context.Background())
	fresh := &keyRuntimeFixtureConfig{cfg: af.cfg, keys: runtime}
	engine, e = newPairingSessions(reopened, runtime, af.cfg)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = engine.Authorize(ctx, lease, q); e == nil {
		t.Fatal("restart restored old instance lease")
	}
	newLease := pairingUnlock(t, fresh)
	out, e := engine.Authorize(ctx, newLease, q)
	if e != nil || out.View.PairingID != first.View.PairingID || out.View.Version != first.View.Version || out.Rejection != model.NoRejection || !out.View.OwnerAuthorized {
		t.Fatal("restart replay changed authorization", e, out)
	}
}
