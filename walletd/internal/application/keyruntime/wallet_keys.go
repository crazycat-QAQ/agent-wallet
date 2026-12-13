package keyruntime

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

const walletKeyTimeout = 30 * time.Second

// WalletKeys is constructed locked. The private access seam is supplied
// by KeyRuntime's Locker/cache, never by caller-provided raw keys or a runtime
// allow-all switch. Crypto dependencies are fixed by the bootstrap factory.
type WalletKeys struct {
	store      storageports.UnitOfWork
	entropy    cryptoports.EntropySource
	deriver    cryptoports.PurposeKeyDeriver
	protectors cryptoports.KeyProtectorRegistry
	access     walletKeyAccess
	now        func() time.Time
}

var _ keyports.WalletKeyService = (*WalletKeys)(nil)

func NewWalletKeyService(store storageports.UnitOfWork, entropy cryptoports.EntropySource, deriver cryptoports.PurposeKeyDeriver, protectors cryptoports.KeyProtectorRegistry) (*WalletKeys, error) {
	if store == nil || entropy == nil || deriver == nil || protectors == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &WalletKeys{store: store, entropy: entropy, deriver: deriver, protectors: protectors, access: lockedWalletAccess{}, now: time.Now}, nil
}

func (s *WalletKeys) ready(ctx context.Context, ref domaincore.WalletRef) error {
	if ctx == nil || ref.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.store == nil || s.entropy == nil || s.deriver == nil || s.protectors == nil || s.access == nil || s.now == nil {
		return domaincore.ErrWalletLocked
	}
	return nil
}

func (s *WalletKeys) protector(req secretmodel.WalletKeyProtectionRequest) (cryptoports.KeyProtector, error) {
	return selectKeyProtector(s.protectors, req.ProtectorID, req.Password)
}

type walletKeySnapshot struct {
	parent   storagemodel.InstanceMetadata
	wallet   storagemodel.WalletMetadata
	envelope secretmodel.WalletKeyEnvelope
	version  domaincore.StateVersion
}

func (v walletKeySnapshot) keyAccess(recovery bool) error {
	if recovery && v.wallet.Mode == domaincore.WalletMPC2of2 && v.wallet.State == domaincore.WalletRecoveryLocked {
		return v.wallet.Validate()
	}
	return v.wallet.ValidateKeyAccess()
}
func (v walletKeySnapshot) binding() secretmodel.DataKeyContext {
	return secretmodel.DataKeyContext{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: v.wallet.Ref.InstanceID, WalletID: v.wallet.Ref.WalletID}, Environment: v.parent.Environment, NodeRole: v.parent.NodeRole, DataKeyVersion: v.envelope.DataKeyVersion}
}

func walletWrapContext(parent storagemodel.InstanceMetadata, ref domaincore.WalletRef, version secretmodel.DataKeyVersion, protector string) secretmodel.KeyWrapContext {
	return secretmodel.KeyWrapContext{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID}, Environment: parent.Environment, NodeRole: parent.NodeRole, DataKeyVersion: version, ProtectorID: protector}
}

func checkWalletEnvelope(parent storagemodel.InstanceMetadata, e secretmodel.WalletKeyEnvelope) error {
	return e.ValidateContext(parent)
}

func readWalletKey(ctx context.Context, p storageports.TxPorts, ref domaincore.WalletRef, allowMissing bool) (walletKeySnapshot, error) {
	var result walletKeySnapshot
	parent, err := p.Instances().Get(ctx, ref.InstanceID)
	if err != nil {
		return result, err
	}
	if parent.ID != ref.InstanceID || parent.Validate() != nil {
		return result, domaincore.ErrStorageFailure
	}
	wallet, err := p.Wallets().Get(ctx, ref)
	if err != nil {
		return result, err
	}
	if wallet.Ref != ref || wallet.ValidateForInstance(parent) != nil {
		return result, domaincore.ErrStorageFailure
	}
	result.parent = parent
	result.wallet = wallet
	e, v, err := p.WalletKeys().Get(ctx, ref)
	if allowMissing && errors.Is(err, domaincore.ErrNotFound) {
		return result, nil
	}
	if err != nil {
		return walletKeySnapshot{}, err
	}
	if v == 0 || uint64(v) > domaincore.MaxVersion || e.Ref != ref || checkWalletEnvelope(parent, e) != nil {
		return walletKeySnapshot{}, domaincore.ErrStorageFailure
	}
	result.envelope = e.Clone()
	result.version = v
	return result, nil
}

func (s *WalletKeys) read(ctx context.Context, ref domaincore.WalletRef, allowMissing bool) (walletKeySnapshot, error) {
	var result walletKeySnapshot
	err := s.store.WithinTransaction(ctx, func(p storageports.TxPorts) error {
		var err error
		result, err = readWalletKey(p.Context(), p, ref, allowMissing)
		return err
	})
	if err != nil {
		return walletKeySnapshot{}, keyServiceError(err)
	}
	return result, nil
}

func (s *WalletKeys) Create(ctx context.Context, ref domaincore.WalletRef, req secretmodel.WalletKeyProtectionRequest) (result secretmodel.WalletKeyEnvelope, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = secretmodel.WalletKeyEnvelope{}
		}
	}()
	if err = s.ready(ctx, ref); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, walletKeyTimeout)
	defer cancel()
	p, err := s.protector(req)
	if err != nil {
		return result, err
	}
	before, err := s.read(ctx, ref, true)
	if err != nil {
		return result, err
	}
	if before.version != 0 {
		return result, domaincore.ErrAlreadyExists
	}
	if err = before.wallet.ValidateKeyCreate(); err != nil {
		return result, err
	}
	key, err := generateDataKey(ctx, s.entropy)
	if err != nil {
		return result, err
	}
	defer key.Destroy()
	wrapped, err := p.WrapKey(ctx, key, secretmodel.WrapKeyRequest{Password: req.Password, Context: walletWrapContext(before.parent, ref, 1, req.ProtectorID)})
	if err != nil {
		return result, err
	}
	candidate := secretmodel.WalletKeyEnvelope{Ref: ref, DataKeyVersion: 1, WrappedWDK: wrapped.Clone()}
	if err = checkWalletEnvelope(before.parent, candidate); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Re-read after expensive crypto. Never overwrite a competing Create. All
	// material passed to this transaction is ciphertext/public metadata only.
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		current, e := readWalletKey(tx.Context(), tx, ref, true)
		if e != nil {
			return e
		}
		if current.version != 0 {
			return domaincore.ErrAlreadyExists
		}
		if e = current.wallet.ValidateKeyCreate(); e != nil {
			return e
		}
		if current.wallet.Version != before.wallet.Version {
			return domaincore.ErrVersionConflict
		}
		if current.parent.Environment != before.parent.Environment || current.parent.NodeRole != before.parent.NodeRole || current.wallet.Mode != before.wallet.Mode {
			return domaincore.ErrScopeMismatch
		}
		v, e := tx.WalletKeys().Put(tx.Context(), ref, nil, candidate)
		if e != nil {
			return e
		}
		if v != 1 {
			return domaincore.ErrStorageFailure
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	return candidate.Clone(), nil
}

func (s *WalletKeys) Open(ctx context.Context, ref domaincore.WalletRef, lease secretmodel.WalletUnlockLease) (result secretmodel.WalletKeyHandle, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil && result != nil {
			result.Destroy()
			result = nil
		}
	}()
	if ctx == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	release, limitErr := op.Enter(ctx, op.Key, "")
	if limitErr != nil {
		return nil, limitErr
	}
	defer release()
	if err = s.ready(ctx, ref); err != nil {
		return nil, err
	}
	if err = validateWalletLeaseIdentity(ref, lease); err != nil {
		return nil, err
	}
	opCtx, cancel := context.WithTimeout(ctx, walletKeyTimeout)
	defer cancel()
	borrow, err := s.access.borrow(opCtx, lease)
	if err != nil {
		if borrow != nil {
			borrow.release()
		}
		return nil, err
	}
	if borrow == nil {
		return nil, domaincore.ErrWalletLocked
	}
	owned := true
	defer func() {
		if owned {
			borrow.release()
		}
	}()
	current, err := s.read(opCtx, ref, false)
	if err != nil {
		return nil, err
	}
	binding := borrow.binding().clone()
	if err = s.checkBorrow(opCtx, lease, binding, borrow, current); err != nil {
		return nil, err
	}
	if len(binding.purposes) == 0 {
		return nil, domaincore.ErrInvalidLease
	}
	// Probe availability without exporting or copying the raw WDK.
	err = borrow.use(opCtx, func(key secretmodel.SecretBytes) error {
		if key.Len() != secretmodel.DataKeyBytes {
			return domaincore.ErrWalletLocked
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = s.checkBorrow(opCtx, lease, binding, borrow, current); err != nil {
		return nil, err
	}
	result = newWalletHandle(ctx, s, lease, borrow, binding)
	owned = false
	err = s.checkBorrow(opCtx, lease, binding, borrow, current)
	return result, err
}
