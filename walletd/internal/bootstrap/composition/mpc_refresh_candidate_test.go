//go:build linux || darwin

package composition

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	session "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	appwallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func unlockActiveTestWallet(t *testing.T, h *pairingHTTP, q p.OwnerTask, id identity.MessageDigest, op string) {
	t.Helper()
	cmd, proof := makeUnlock(t, h, q, id, 240, op, testWalletPassword(h))
	pc, _ := canonical.NewPeeringCodec()
	body, e := pc.EncodePeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	if code, raw := h.call(t, h.client, "POST", "/v1/admin/peer-control", body, proof, ""); code != 200 {
		t.Fatal("unlock", code, string(raw))
	}
}
func testConfigReader(h *pairingHTTP) mpc.ConfigSource {
	return func(c context.Context, ref core.WalletRef, id identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
		return h.f.keys.WithActiveMPCConfig(c, ref, id, newEnvelopeCipher(), use)
	}
}
func isolatedRefresh(t *testing.T, h *pairingHTTP, op *testMPCOperation) mpc.Protocol {
	t.Helper()
	stage := func(c context.Context, d m.Descriptor, info mpc.ConfigInfo, blob secret.SecretBytes) error {
		return h.f.keys.StageMPCRefresh(storage.PeerAdmission(c), d, info, blob, newEnvelopeCipher(), tauruscmp.InspectActiveConfig, op.AuthorizeMPC)
	}
	return isolatedRefreshUsing(t, h, op, stage)
}
func isolatedRefreshUsing(t *testing.T, h *pairingHTTP, op *testMPCOperation, stage mpc.StageCandidate) mpc.Protocol {
	t.Helper()
	authorize := func(c context.Context, d m.Descriptor) error {
		return h.s.WithinTransaction(storage.PeerAdmission(c), func(tx storage.TxPorts) error { return op.AuthorizeMPC(tx.Context(), tx, d) })
	}
	v, e := tauruscmp.NewRefresh(h.f.cfg.NodeRole, testConfigReader(h), authorize, stage)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func newTestOperation(t *testing.T, root m.Descriptor, bindingExpiry identity.MessageTime, op m.OperationContext) m.Descriptor {
	t.Helper()
	id, e := session.NewSessionID(newEntropySource())
	if e != nil {
		t.Fatal(e)
	}
	d := root
	d.Scope.SessionID = id
	d.Scope.Operation = op
	d.CreatedAt = identity.MessageTime(time.Now().UnixMilli())
	d.ExpiresAt = d.CreatedAt + identity.MessageTime((3 * time.Minute).Milliseconds())
	// The test owner binding's lifetime bounds every new operation.
	if d.ExpiresAt > bindingExpiry {
		d.ExpiresAt = bindingExpiry
	}
	if e = d.Validate(); e != nil {
		t.Fatal(e)
	}
	return d
}
func TestRefreshCandidatePersistsWithoutSwitchingW1(t *testing.T) {
	f, q := protectedTask(t)
	c := storage.PeerAdmission(context.Background())
	a, b := nodesFor(f)
	if e := creationEndpoint(t, f, a, b, nil).Run(c, q.ID); e != nil {
		t.Fatal(e)
	}
	old, _, keygen := storedCandidate(t, f.a, q)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		unlockActiveTestWallet(t, h, q, old.ConfigID, "unlock-for-refresh")
	}
	refreshID, e := session.NewSessionID(newEntropySource())
	if e != nil {
		t.Fatal(e)
	}
	d := newTestOperation(t, keygen.Descriptor, q.Wallet.ExpiresAt, m.OperationContext{Kind: m.Refresh, RefreshSessionID: refreshID, OldActiveConfigID: hex.EncodeToString(old.ConfigID[:]), OwnerCommandHash: identity.MessageDigest{19}})
	auth := &testMPCOperation{approved: d}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if _, e := mpcGate(t, h, auth).Stage(c, f.pair, d, d.ExpiresAt); e != nil {
			t.Fatal(e)
		}
	}
	localFinished := make(chan struct{})
	peer := isolatedRefreshUsing(t, f.b, auth, func(c context.Context, d m.Descriptor, info mpc.ConfigInfo, plain secret.SecretBytes) error {
		stage := func(v mpc.ConfigInfo) error {
			return f.b.f.keys.StageMPCRefresh(storage.PeerAdmission(c), d, v, plain, newEnvelopeCipher(), tauruscmp.InspectActiveConfig, auth.AuthorizeMPC)
		}
		bad := info
		bad.OwnPublicShare[1] ^= 1
		if e := stage(bad); !errors.Is(e, core.ErrScopeMismatch) {
			return core.ErrStorageFailure
		}
		if e := f.b.s.WithinTransaction(storage.PeerAdmission(c), func(tx storage.TxPorts) error {
			_, e := tx.MPCConfigs().RefreshCandidate(tx.Context(), d.Scope.SessionID)
			return e
		}); !errors.Is(e, core.ErrNotFound) {
			return core.ErrStorageFailure
		}
		// A can close normally after its own verified result, while B is
		// still checking and recording its candidate. Exercise a finalization
		// longer than the legacy five-second frame drain without extending the session.
		select {
		case <-localFinished:
		case <-c.Done():
			return c.Err()
		}
		timer := time.NewTimer(6 * time.Second)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-c.Done():
			return c.Err()
		}
		if e := stage(info); e != nil {
			return e
		}
		return stage(info)
	})
	type runObservation struct{ protocol, transport, cause error }
	done := make(chan runObservation, 1)
	observe := func(op mpc.Protocol, o *runObservation) mpc.Protocol {
		return protocolFunc(func(c context.Context, d m.Descriptor, w mpc.MessageIO) (mpc.Result, error) {
			v, e := op.Execute(c, d, w)
			o.protocol = e
			o.cause = context.Cause(c)
			return v, e
		})
	}
	server := serveMPC(t, f, mpcGate(t, f.b, auth), func(c context.Context, _ m.Record, conn *transport.Connection) {
		var o runObservation
		_, o.transport = conn.Run(c, observe(peer, &o))
		done <- o
	})
	conn, e := directMPC(t, f, auth, "https://"+server.Address()).Open(c, d)
	if e != nil {
		t.Fatal(e)
	}
	var local runObservation
	result, e := conn.Run(c, observe(isolatedRefresh(t, f.a, auth), &local))
	local.transport = e
	close(localFinished)
	conn.Close()
	remote := <-done
	if e != nil || remote.transport != nil {
		t.Fatalf("refresh failed: A %v, B %v", local, remote)
	}
	creators := [2]*protectedKeygen{a, b}
	for i, h := range []*pairingHTTP{f.a, f.b} {
		ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
		checkRetainedRefreshSource(t, c, h, creators[i], ref, old.ConfigID)
		var candidate storage.ConfigCandidate
		var enc secret.EncryptedSecretEnvelope
		aad := appwallet.MPCConfigAAD(d, h.f.cfg.NodeRole, result.Evidence)
		e = h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			active, e := tx.MPCConfigs().Active(tx.Context(), ref)
			if e != nil || active.Config != old.ConfigID {
				return core.ErrScopeMismatch
			}
			candidate, e = tx.MPCConfigs().RefreshCandidate(tx.Context(), d.Scope.SessionID)
			if e != nil {
				return e
			}
			enc, _, e = tx.Secrets().Get(tx.Context(), aad.Secret)
			return e
		})
		if e != nil || candidate.ConfigID != result.Evidence || candidate.ConfigID == old.ConfigID || appwallet.MPCConfigEnvelopeHash(enc) != candidate.EnvelopeHash {
			t.Fatal("stage", e)
		}
		k, e := h.f.keys.OpenMPCConfigKey(c, ref, old.ConfigID)
		if e != nil {
			t.Fatal(e)
		}
		plain, e := newEnvelopeCipher().Decrypt(c, enc, aad, k)
		k.Destroy()
		if e != nil {
			t.Fatal(e)
		}
		scope, _ := mpc.ConfigScopeFor(d, h.f.cfg.NodeRole)
		info, e := tauruscmp.InspectActiveConfig(c, scope, plain, result.Evidence)
		plain.Destroy()
		if e != nil || info.RootPublicKey != old.RootPublic || info.ChainKeyHash != old.ChainHash {
			t.Fatal("candidate readback", e)
		}
		if _, e = h.f.keys.OpenMPCConfigKey(c, ref, result.Evidence); e == nil {
			t.Fatal("candidate became operational")
		}
		next := newTestOperation(t, keygen.Descriptor, q.Wallet.ExpiresAt, d.Scope.Operation)
		auth.additional = next
		if _, e = mpcGate(t, h, auth).Stage(c, f.pair, next, next.ExpiresAt); e == nil {
			t.Fatal("started another operation while candidate pending")
		}
	}
}

// Check each party separately. A C1 active pointer alone does not establish
// that the original ciphertext and its signed, independently recoverable backup survived.
func checkRetainedRefreshSource(t *testing.T, ctx context.Context, h *pairingHTTP, creator *protectedKeygen, ref core.WalletRef, expected identity.MessageDigest) {
	t.Helper()
	var id mpc.BackupIdentity
	var pkg wallet.ConfigBackup
	err := h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		source, material, err := tx.MPCConfigs().ActiveSource(c, ref)
		if err != nil {
			return err
		}
		id, pkg, err = creator.VerifiedBackup(c, tx, source)
		if err != nil {
			return err
		}
		if id.ConfigID != expected || material.Config != expected || pkg.Hash() != material.Backup {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if err != nil {
		t.Fatal("retained creation receipt and backup", err)
	}
	raw := testRecovery(h)
	credential, err := secret.NewSecretBytes(raw)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer credential.Destroy()
	protector, err := (backupkey.Local{}).Open(ctx, id.Protection, credential)
	if err != nil {
		t.Fatal(err)
	}
	defer protector.Close()
	restored, err := (tauruscmp.RecoveryCodec{}).Restore(ctx, id, pkg, protector)
	if err != nil {
		t.Fatal("restore C1 after staging C2", err)
	}
	defer restored.Destroy()
	err = testConfigReader(h)(ctx, ref, expected, func(_ context.Context, scope mpc.ConfigScope, configID identity.MessageDigest, online secret.SecretBytes) error {
		if scope != id.Scope || configID != expected {
			return core.ErrScopeMismatch
		}
		return restored.Use(func(fromBackup []byte) error {
			return online.Use(func(fromSQLite []byte) error {
				if subtle.ConstantTimeCompare(fromBackup, fromSQLite) != 1 {
					return core.ErrScopeMismatch
				}
				return nil
			})
		})
	})
	if err != nil {
		t.Fatal("retained Config differs from its verified creation backup", err)
	}
}
