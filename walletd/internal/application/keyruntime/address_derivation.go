package keyruntime

import (
	"context"
	"fmt"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	walletapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	crypto "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	"log/slog"
	"slices"
	"sync"
)

type addressDerivationAccess struct {
	runtime *KeyRuntime
	derive  *walletapp.LocalHDDerivation
}
type addressDerivationSession struct {
	addressSessionSafety
	access  *addressDerivationAccess
	ctx     context.Context
	cancel  context.CancelFunc
	stop    func() bool
	work    *runtimeWork
	borrow  walletKeyBorrow
	binding walletBorrowBinding
	request wallet.LocalHDDeriveRequest
	before  hdDerivationSnapshot
	once    sync.Once
}

func NewAddressDerivationRuntime(r *KeyRuntime, cipher crypto.EnvelopeCipher, deriver interface {
	walletports.LocalHDRootOpener
	walletports.BIP32Deriver
}) (address.Runtime, error) {
	if r == nil || r.wallets == nil || r.cache == nil || deriver == nil {
		return nil, core.ErrInvalidArgument
	}
	access, e := NewWalletDerivationRuntime(r, cipher, deriver)
	if e != nil {
		return nil, e
	}
	derive, e := walletapp.NewLocalHDDerivation(access, deriver)
	if e != nil {
		return nil, e
	}
	return &addressDerivationAccess{r, derive}, nil
}
func (a *addressDerivationAccess) WithinTransaction(ctx context.Context, f func(storage.TxPorts) error) error {
	return a.runtime.wallets.store.WithinTransaction(ctx, f)
}
func (a *addressDerivationAccess) BeginAddressDerivation(ctx context.Context, ref core.WalletRef, lease secret.WalletUnlockLease) (result address.Session, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = nil
		}
	}()
	if ctx == nil || ref.Validate() != nil || lease.Validate() != nil || lease.Ref != ref {
		return nil, core.ErrInvalidArgument
	}
	r := a.runtime
	if err = r.checkScope(ctx, walletScope(ref)); err != nil {
		return nil, err
	}
	work, e := r.cache.startWorkFor(ctx, walletScope(ref), true)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(work.ctx, keyHandleTimeout)
	b, e := r.wallets.access.borrow(ctx, lease)
	if e != nil || b == nil {
		cancel()
		r.cache.finishWork(work)
		if e != nil {
			return nil, e
		}
		return nil, core.ErrWalletLocked
	}
	bb := b.binding().clone()
	ctx, cancelLease := context.WithDeadline(ctx, bb.expiresAt)
	s := &addressDerivationSession{access: a, ctx: ctx, cancel: func() { cancelLease(); cancel() }, work: work, borrow: b, binding: bb}
	s.stop = context.AfterFunc(b.Context(), s.cancel)
	accepted := false
	defer func() {
		if !accepted {
			s.Close()
		}
	}()
	if !slices.Contains(bb.purposes, secret.PurposeSeed) {
		return nil, core.ErrInvalidLease
	}
	if e = r.checkRoot(ctx); e != nil {
		return nil, e
	}
	e = a.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		root, e := tx.LocalHD().GetRoot(tx.Context(), ref)
		if e != nil {
			return e
		}
		path, _ := wallet.ParseDerivationPath("m") // read snapshot only; never a derived address
		s.request = wallet.LocalHDDeriveRequest{Root: root.Creation.Binding, BackendID: root.BackendID, Path: path, Lease: lease}
		s.before, e = readHDDerivationSnapshotTx(tx.Context(), tx, s.request)
		if e != nil {
			return e
		}
		return s.Check(tx)
	})
	if e != nil {
		return nil, e
	}
	accepted = true
	return s, nil
}
func (s *addressDerivationSession) Context() context.Context { return s.ctx }
func (s *addressDerivationSession) Source() address.Source {
	h, _ := s.before.root.Root.Hash()
	return address.Source{Root: s.before.root.Creation.Binding, BackendID: s.before.root.BackendID, RootIdentityHash: h}
}
func (s *addressDerivationSession) DerivePublic(path wallet.DerivationPath) (wallet.DerivedPublicKey, error) {
	if e := s.ctx.Err(); e != nil {
		return wallet.DerivedPublicKey{}, e
	}
	q := s.request
	q.Path = path
	out, e := s.access.derive.DerivePublic(s.ctx, q)
	if e != nil {
		return wallet.DerivedPublicKey{}, e
	}
	if e = s.ctx.Err(); e != nil {
		return wallet.DerivedPublicKey{}, e
	}
	return out, nil
}
func (s *addressDerivationSession) Check(tx storage.TxPorts) error {
	if tx == nil {
		return core.ErrInvalidArgument
	}
	if e := s.ctx.Err(); e != nil {
		return e
	}
	r := s.access.runtime
	if e := r.checkCachedRootTx(tx); e != nil {
		return e
	}
	current, e := readHDDerivationSnapshotTx(tx.Context(), tx, s.request)
	if e != nil {
		return e
	}
	if e = r.wallets.checkBorrow(tx.Context(), s.request.Lease, s.binding, s.borrow, current.keys); e != nil {
		return e
	}
	if !sameHDDerivationSnapshot(s.before, current) {
		return core.ErrVersionConflict
	}
	return s.ctx.Err()
}

// No nested UOW: this checks protected instance identity using the caller's
// transaction, matching the same cache entry used by the wallet lease.
func (r *KeyRuntime) checkCachedRootTx(tx storage.TxPorts) error {
	entry, e := r.cache.current(r.cache.rootScope())
	if e != nil {
		return e
	}
	if entry == nil {
		return core.ErrInstanceSealed
	}
	if r.identity != nil {
		if entry.identity == nil {
			return core.ErrIdentityUnavailable
		}
		latest, e := r.identity.readCheckpoint(tx.Context(), tx, r.opts.InstanceID)
		if e != nil {
			return e
		}
		if e = sameIdentityCheckpoint(*entry.identity, latest); e != nil {
			r.cache.invalidate(entry)
			return core.ErrInvalidLease
		}
	} else {
		v, e := readInstanceKey(tx.Context(), tx, r.opts.InstanceID, false)
		if e != nil {
			return e
		}
		if v.binding() != entry.data || v.version != entry.credential || v.parent.Version != entry.walletVersion {
			return core.ErrInvalidLease
		}
	}
	if entry.ctx.Err() != nil {
		return core.ErrInstanceSealed
	}
	return nil
}
func (s *addressDerivationSession) Close() {
	s.once.Do(func() { s.cancel(); s.stop(); s.borrow.release(); s.access.runtime.cache.finishWork(s.work) })
}

type addressSessionSafety struct{}

func (addressSessionSafety) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("[REDACTED ADDRESS DERIVATION SESSION]"))
}
func (addressSessionSafety) LogValue() slog.Value {
	return slog.StringValue("[REDACTED ADDRESS DERIVATION SESSION]")
}
func (addressSessionSafety) MarshalJSON() ([]byte, error)   { return nil, core.ErrSecretEncoding }
func (addressSessionSafety) MarshalText() ([]byte, error)   { return nil, core.ErrSecretEncoding }
func (addressSessionSafety) MarshalBinary() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (addressSessionSafety) GobEncode() ([]byte, error)     { return nil, core.ErrSecretEncoding }
