package keyruntime

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	sm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"time"
)

type mpcProtection struct {
	r       *KeyRuntime
	borrow  *cacheBorrow
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	wrapped secret.WalletKeyEnvelope
	binding secret.DataKeyContext
	wdk     secret.SecretBytes
	backup  crypto.BackupKeyProtector
}

func (r *KeyRuntime) OpenMPCProtection(ctx context.Context, l secret.InstanceUnlockLease, row p.TaskRecord, pwd secret.SecretBytes, backup crypto.BackupKeyProtector) (wallet.MPCProtectionLease, error) {
	if !row.Task.Protected() || backup == nil || l.InstanceID != r.opts.InstanceID {
		return nil, core.ErrScopeMismatch
	}
	return r.openBoundProtection(ctx, l, row.Task.Wallet.WalletID, pwd, backup, true, func(c context.Context, tx storage.TxPorts, parent sm.InstanceMetadata) error {
		saved, e := tx.OwnerTasks().Get(c, l.InstanceID, row.Task.ID)
		if e != nil || saved.SignedTask != row.SignedTask || backup.Ref() != row.Task.BackupFor(parent.NodeRole) {
			return core.ErrAuthorizationDenied
		}
		return nil
	})
}
func (r *KeyRuntime) OpenReplacementProtection(ctx context.Context, l secret.InstanceUnlockLease, ref core.WalletRef, sid string, pwd secret.SecretBytes, backup crypto.BackupKeyProtector) (wallet.MPCProtectionLease, error) {
	if l.InstanceID != ref.InstanceID || ref.InstanceID != r.opts.InstanceID || backup == nil {
		return nil, core.ErrScopeMismatch
	}
	return r.openBoundProtection(ctx, l, ref.WalletID, pwd, backup, r.identity.role == core.RoleLocal, func(c context.Context, tx storage.TxPorts, parent sm.InstanceMetadata) error {
		v, e := tx.DeviceRecovery().Replacement(c, ref)
		if e != nil {
			return e
		}
		if v.Session != sid || v.Confirmed {
			return core.ErrInvalidTransition
		}
		want := v.Intent.Source.Protection
		if parent.NodeRole == core.RolePolicy {
			want = v.Intent.PolicyProtection
		}
		if want != backup.Ref() {
			return core.ErrScopeMismatch
		}
		return nil
	})
}
func (r *KeyRuntime) openBoundProtection(ctx context.Context, l secret.InstanceUnlockLease, wid core.WalletID, pwd secret.SecretBytes, backup crypto.BackupKeyProtector, allowCreate bool, check func(context.Context, storage.TxPorts, sm.InstanceMetadata) error) (wallet.MPCProtectionLease, error) {
	if e := r.checkRoot(ctx); e != nil {
		return nil, e
	}
	b, e := r.cache.borrow(ctx, instanceScope(l.InstanceID), l.Token)
	if e != nil {
		return nil, e
	}
	// The lifetime is tied to sealing, runtime shutdown, lease expiry and a
	// bounded delivery window. The request's password is never retained.
	life, cancel := context.WithTimeout(b.Context(), 10*time.Minute)
	g := &mpcProtection{r: r, borrow: b, ctx: life, cancel: cancel}
	owned := false
	defer func() {
		if !owned {
			g.destroy()
		}
	}()
	ref := core.WalletRef{InstanceID: l.InstanceID, WalletID: wid}
	var parent sm.InstanceMetadata
	var found bool
	e = r.wallets.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		var e error
		parent, e = tx.Instances().Get(c, l.InstanceID)
		if e != nil {
			return e
		}
		if e := check(c, tx, parent); e != nil {
			return e
		}
		g.wrapped, _, e = tx.WalletKeys().Get(c, ref)
		found = e == nil
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		return e
	})
	if e != nil {
		return nil, e
	}
	if !found && !allowCreate {
		return nil, core.ErrStorageFailure
	}
	g.binding = secret.DataKeyContext{Scope: walletScope(ref), Environment: parent.Environment, NodeRole: parent.NodeRole, DataKeyVersion: 1}
	wrap := walletWrapContext(parent, ref, 1, secret.ProtectorPassword)
	protector, e := selectKeyProtector(r.wallets.protectors, secret.ProtectorPassword, pwd)
	if e != nil {
		return nil, e
	}
	if !found {
		raw, e := generateDataKey(ctx, r.wallets.entropy)
		if e != nil {
			return nil, e
		}
		defer raw.Destroy()
		wrapped, e := protector.WrapKey(ctx, raw, secret.WrapKeyRequest{Password: pwd, Context: wrap})
		if e != nil {
			return nil, e
		}
		g.wrapped = secret.WalletKeyEnvelope{Ref: ref, DataKeyVersion: 1, WrappedWDK: wrapped}
	}
	if e = checkWalletEnvelope(parent, g.wrapped); e != nil {
		return nil, e
	}
	g.wdk, e = protector.UnwrapKey(ctx, g.wrapped.WrappedWDK, secret.UnwrapKeyRequest{Password: pwd, Context: wrap})
	if e != nil {
		return nil, e
	}
	if e = life.Err(); e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	g.backup = backup
	owned = true
	context.AfterFunc(life, g.destroy)
	return g, nil
}
func (g *mpcProtection) destroy() {
	g.cancel()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.wdk.Destroy()
	if g.backup != nil {
		g.backup.Close()
	}
	g.borrow.release()
}
func (g *mpcProtection) Context() context.Context { return g.ctx }
func (g *mpcProtection) Close()                   { g.cancel() }
func (g *mpcProtection) Use(ctx context.Context, fn func(context.Context, secret.WalletKeyEnvelope, secret.DataKeyHandle, crypto.BackupKeyProtector) error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.ctx.Err(); e != nil {
		return e
	}
	if e := g.r.checkRoot(ctx); e != nil {
		return e
	}
	c, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(g.ctx, cancel)
	defer func() { stop(); cancel() }()
	done := make(chan struct{})
	h := newPurposeHandle(c, g.ctx, g.borrow.entry.expires, g.binding, []secret.SecretPurpose{secret.PurposeMPCConfig}, func(p secret.SecretPurpose, out *secret.SecretBytes) error {
		var e error
		*out, e = g.r.wallets.deriver.Derive(g.wdk, g.binding, p)
		return e
	}, func() { close(done) })
	defer func() { h.Destroy(); <-done }()
	return fn(c, g.wrapped.Clone(), h, g.backup)
}

func (g *mpcProtection) AttestBackup(ctx context.Context, r m.Record, v storage.ConfigCandidate, packet [32]byte, placement identity.MessageDigest) (identity.SignedPeerEnvelope, error) {
	var zero identity.SignedPeerEnvelope
	if g.ctx.Err() != nil || r.DescriptorHash != v.Descriptor || g.wrapped.Ref.WalletID != r.Descriptor.Scope.WalletID {
		return zero, core.ErrInvalidLease
	}
	h, e := g.r.Devices().Open(ctx, secret.InstanceUnlockLease{InstanceID: g.wrapped.Ref.InstanceID, Token: g.borrow.entry.token})
	if e != nil {
		return zero, e
	}
	defer h.Destroy()
	msg, e := m.FileBackupVerification(r, g.binding.NodeRole, v.ConfigID, v.EnvelopeHash, packet, identity.MessageTime(time.Now().UnixMilli()))
	if e != nil {
		return zero, e
	}
	if placement != (identity.MessageDigest{}) {
		msg = m.WithBackupPlacement(msg, placement)
	}
	return h.SignPeerEnvelope(ctx, msg)
}
