package keyruntime

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

const instanceKeyTimeout = 30 * time.Second

// InstanceKeys is constructed sealed. The private access seam is supplied
// by KeyRuntime's Locker/cache, never by caller-provided raw keys or a runtime
// allow-all switch. Crypto dependencies are fixed by the bootstrap factory.
type InstanceKeys struct {
	store      storageports.UnitOfWork
	entropy    cryptoports.EntropySource
	deriver    cryptoports.PurposeKeyDeriver
	protectors cryptoports.KeyProtectorRegistry
	access     instanceKeyAccess
	now        func() time.Time
}

var _ keyports.InstanceKeyService = (*InstanceKeys)(nil)

func NewInstanceKeyService(store storageports.UnitOfWork, entropy cryptoports.EntropySource, deriver cryptoports.PurposeKeyDeriver, protectors cryptoports.KeyProtectorRegistry) (*InstanceKeys, error) {
	if store == nil || entropy == nil || deriver == nil || protectors == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &InstanceKeys{store: store, entropy: entropy, deriver: deriver, protectors: protectors, access: sealedInstanceAccess{}, now: time.Now}, nil
}

func (s *InstanceKeys) ready(ctx context.Context, id domaincore.InstanceID) error {
	if ctx == nil || !id.Valid() {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.store == nil || s.entropy == nil || s.deriver == nil || s.protectors == nil || s.access == nil || s.now == nil {
		return domaincore.ErrInstanceSealed
	}
	return nil
}

func (s *InstanceKeys) protector(req secretmodel.InstanceKeyProtectionRequest) (cryptoports.KeyProtector, error) {
	return selectKeyProtector(s.protectors, req.ProtectorID, req.Password)
}

type instanceKeySnapshot struct {
	parent   storagemodel.InstanceMetadata
	envelope secretmodel.InstanceKeyEnvelope
	version  domaincore.StateVersion
}

func (v instanceKeySnapshot) binding() secretmodel.DataKeyContext {
	return secretmodel.DataKeyContext{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: v.parent.ID}, Environment: v.parent.Environment, NodeRole: v.parent.NodeRole, DataKeyVersion: v.envelope.DataKeyVersion}
}

func wrapContext(parent storagemodel.InstanceMetadata, version secretmodel.DataKeyVersion, protector string) secretmodel.KeyWrapContext {
	return secretmodel.KeyWrapContext{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: parent.ID}, Environment: parent.Environment, NodeRole: parent.NodeRole, DataKeyVersion: version, ProtectorID: protector}
}

func checkInstanceEnvelope(parent storagemodel.InstanceMetadata, e secretmodel.InstanceKeyEnvelope) error {
	if e.InstanceID != parent.ID || e.Validate() != nil {
		return domaincore.ErrStorageFailure
	}
	encoded, err := secretmodel.BuildInstanceKeyWrapContext(wrapContext(parent, e.DataKeyVersion, e.WrappedIDK.ProtectorID))
	if err != nil {
		return domaincore.ErrStorageFailure
	}
	hash, err := encoded.Hash()
	if err != nil || hash != e.WrappedIDK.ContextHash {
		return domaincore.ErrStorageFailure
	}
	return nil
}

func readInstanceKey(ctx context.Context, p storageports.TxPorts, id domaincore.InstanceID, allowMissing bool) (instanceKeySnapshot, error) {
	var result instanceKeySnapshot
	parent, err := p.Instances().Get(ctx, id)
	if err != nil {
		return result, err
	}
	if parent.ID != id || parent.Validate() != nil {
		return result, domaincore.ErrStorageFailure
	}
	result.parent = parent
	e, v, err := p.InstanceKeys().Get(ctx, id)
	if allowMissing && errors.Is(err, domaincore.ErrNotFound) {
		return result, nil
	}
	if err != nil {
		return instanceKeySnapshot{}, err
	}
	if v == 0 || uint64(v) > domaincore.MaxVersion || checkInstanceEnvelope(parent, e) != nil {
		return instanceKeySnapshot{}, domaincore.ErrStorageFailure
	}
	result.envelope = e.Clone()
	result.version = v
	return result, nil
}

func (s *InstanceKeys) read(ctx context.Context, id domaincore.InstanceID, allowMissing bool) (instanceKeySnapshot, error) {
	var result instanceKeySnapshot
	err := s.store.WithinTransaction(ctx, func(p storageports.TxPorts) error {
		var err error
		result, err = readInstanceKey(p.Context(), p, id, allowMissing)
		return err
	})
	if err != nil {
		return instanceKeySnapshot{}, keyServiceError(err)
	}
	return result, nil
}

func (s *InstanceKeys) Create(ctx context.Context, id domaincore.InstanceID, req secretmodel.InstanceKeyProtectionRequest) (result secretmodel.InstanceKeyEnvelope, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = secretmodel.InstanceKeyEnvelope{}
		}
	}()
	if err = s.ready(ctx, id); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	p, err := s.protector(req)
	if err != nil {
		return result, err
	}
	before, err := s.read(ctx, id, true)
	if err != nil {
		return result, err
	}
	if before.version != 0 {
		return result, domaincore.ErrAlreadyExists
	}
	key, err := generateDataKey(ctx, s.entropy)
	if err != nil {
		return result, err
	}
	defer key.Destroy()
	wrapped, err := p.WrapKey(ctx, key, secretmodel.WrapKeyRequest{Password: req.Password, Context: wrapContext(before.parent, 1, req.ProtectorID)})
	if err != nil {
		return result, err
	}
	candidate := secretmodel.InstanceKeyEnvelope{InstanceID: id, DataKeyVersion: 1, WrappedIDK: wrapped.Clone()}
	if err = checkInstanceEnvelope(before.parent, candidate); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Re-read after expensive crypto. Never overwrite a competing Create. All
	// material passed to this transaction is ciphertext/public metadata only.
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		current, e := readInstanceKey(tx.Context(), tx, id, true)
		if e != nil {
			return e
		}
		if current.version != 0 {
			return domaincore.ErrAlreadyExists
		}
		if current.parent.Environment != before.parent.Environment || current.parent.NodeRole != before.parent.NodeRole {
			return domaincore.ErrScopeMismatch
		}
		v, e := tx.InstanceKeys().Put(tx.Context(), id, nil, candidate)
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

func (s *InstanceKeys) Open(ctx context.Context, id domaincore.InstanceID, lease secretmodel.InstanceUnlockLease) (result secretmodel.InstanceKeyHandle, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil && result != nil {
			result.Destroy()
			result = nil
		}
	}()
	if err = s.ready(ctx, id); err != nil {
		return nil, err
	}
	if err = validateLeaseIdentity(id, lease); err != nil {
		return nil, err
	}
	opCtx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	borrow, err := s.access.borrow(opCtx, lease)
	if err != nil {
		if borrow != nil {
			borrow.release()
		}
		return nil, err
	}
	if borrow == nil {
		return nil, domaincore.ErrInstanceSealed
	}
	owned := true
	defer func() {
		if owned {
			borrow.release()
		}
	}()
	current, err := s.read(opCtx, id, false)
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
	// Probe availability without exporting or copying the raw IDK.
	err = borrow.use(opCtx, func(key secretmodel.SecretBytes) error {
		if key.Len() != secretmodel.DataKeyBytes {
			return domaincore.ErrInstanceSealed
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = s.checkBorrow(opCtx, lease, binding, borrow, current); err != nil {
		return nil, err
	}
	result = newInstanceHandle(ctx, s, lease, borrow, binding)
	owned = false
	err = s.checkBorrow(opCtx, lease, binding, borrow, current)
	return result, err
}
