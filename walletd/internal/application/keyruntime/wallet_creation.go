package keyruntime

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"sync"
	"time"
)

// Private implementation of wallet's narrow creation capability.
type walletCreationAccess struct {
	runtime *KeyRuntime
	cipher  cryptoports.EnvelopeCipher
}

type walletCreationSession struct {
	access    *walletCreationAccess
	ctx       context.Context
	cancel    context.CancelFunc
	stop      func() bool
	borrow    *cacheBorrow
	work      *runtimeWork
	request   walletmodel.LocalHDCandidateRequest
	parent    storagemodel.InstanceMetadata
	protector cryptoports.KeyProtector
	mu        sync.Mutex
	active    int
	closed    bool
	released  bool
}

func (*walletCreationSession) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED WALLET CREATION SESSION]"))
}

func (*walletCreationSession) LogValue() slog.Value {
	return slog.StringValue("[REDACTED WALLET CREATION SESSION]")
}

func (*walletCreationSession) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*walletCreationSession) MarshalText() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*walletCreationSession) MarshalBinary() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}

func (*walletCreationSession) GobEncode() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func NewWalletCreationRuntime(runtime *KeyRuntime, cipher cryptoports.EnvelopeCipher) (wallet.CreationRuntime, error) {
	if runtime == nil || runtime.wallets == nil || runtime.instances == nil || runtime.cache == nil || cipher == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &walletCreationAccess{runtime: runtime, cipher: cipher}, nil
}

func (a *walletCreationAccess) WithinTransaction(ctx context.Context, fn func(storageports.TxPorts) error) error {
	return a.runtime.wallets.store.WithinTransaction(ctx, fn)
}

func (a *walletCreationAccess) BeginCreation(ctx context.Context, q walletmodel.LocalHDCandidateRequest) (result wallet.CreationSession, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = nil
		}
	}()
	if ctx == nil || q.Validate() != nil {
		return nil, domaincore.ErrInvalidArgument
	}
	r := a.runtime
	if err = r.checkScope(ctx, instanceScope(q.InstanceID)); err != nil {
		return nil, err
	}
	work, err := r.cache.startWorkFor(ctx, instanceScope(q.InstanceID), true)
	if err != nil {
		return nil, err
	}
	owned := true
	defer func() {
		if owned {
			r.cache.finishWork(work)
		}
	}()
	ctx, cancel := context.WithTimeout(work.ctx, walletKeyTimeout)
	cancelOwned := true
	defer func() {
		if cancelOwned {
			cancel()
		}
	}()
	b, err := r.cache.borrow(ctx, instanceScope(q.InstanceID), q.Lease.Token)
	if err != nil {
		return nil, err
	}
	borrowOwned := true
	defer func() {
		if borrowOwned {
			b.release()
		}
	}()
	var cancelLease context.CancelFunc
	if b.entry.expires.IsZero() {
		ctx, cancelLease = context.WithCancel(ctx)
	} else {
		ctx, cancelLease = context.WithDeadline(ctx, b.entry.expires)
	}
	s := &walletCreationSession{access: a, ctx: ctx, cancel: func() { cancelLease(); cancel() }, borrow: b, work: work, request: q}
	s.stop = context.AfterFunc(b.Context(), s.cancel)
	accepted := false
	defer func() {
		if !accepted {
			s.stop()
			cancelLease()
		}
	}()
	if err = r.checkRoot(ctx); err != nil {
		return nil, err
	}
	s.protector, err = selectKeyProtector(r.wallets.protectors, secretmodel.ProtectorPassword, q.Password)
	if err != nil {
		return nil, err
	}
	err = a.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		s.parent, e = tx.Instances().Get(tx.Context(), q.InstanceID)
		if e != nil {
			return e
		}
		return tx.LocalHD().CheckRootCoverage(tx.Context(), q.InstanceID)
	})
	if err != nil {
		return nil, err
	}
	if s.parent.State != domaincore.InstanceInitialized || s.parent.NodeRole != domaincore.RoleLocal {
		return nil, domaincore.ErrInvalidTransition
	}
	accepted = true
	owned = false
	borrowOwned = false
	cancelOwned = false
	return s, nil
}

func (s *walletCreationSession) Context() context.Context { return s.ctx }

func (s *walletCreationSession) Parent() storagemodel.InstanceMetadata { return s.parent }

func (s *walletCreationSession) beginUse() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return domaincore.ErrSecretDestroyed
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if s.active != 0 {
		return domaincore.ErrSecretInUse
	}
	s.active++
	return nil
}

func (s *walletCreationSession) endUse() { s.mu.Lock(); s.active--; s.releaseLocked(); s.mu.Unlock() }

func (s *walletCreationSession) releaseLocked() {
	if s.closed && s.active == 0 && !s.released {
		s.released = true
		s.borrow.release()
		s.access.runtime.cache.finishWork(s.work)
	}
}

func (s *walletCreationSession) Close() {
	s.cancel()
	s.stop()
	s.mu.Lock()
	s.closed = true
	s.releaseLocked()
	s.mu.Unlock()
}

func (s *walletCreationSession) NewID() (string, error) {
	if err := s.beginUse(); err != nil {
		return "", err
	}
	defer s.endUse()
	var raw [16]byte
	defer clear(raw[:])
	n, e := s.access.runtime.wallets.entropy.Read(raw[:])
	if e != nil || n != len(raw) {
		return "", domaincore.ErrEntropyFailure
	}
	if e = s.ctx.Err(); e != nil {
		return "", e
	}
	return hex.EncodeToString(raw[:]), nil
}

func (s *walletCreationSession) CheckActive() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	return s.access.runtime.checkRoot(s.ctx)
}

func (s *walletCreationSession) Check(tx storageports.TxPorts) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	b := s.borrow
	snap, err := readInstanceKey(tx.Context(), tx, b.entry.data.Scope.InstanceID, false)
	if err != nil {
		return err
	}
	if snap.parent.State != domaincore.InstanceInitialized || snap.binding() != b.entry.data || snap.version != b.entry.credential || snap.parent.Version != b.entry.walletVersion {
		return domaincore.ErrInvalidLease
	}
	c := s.access.runtime.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked()
	if err := c.changeBlockedLocked(b.entry.data.Scope); err != nil {
		return err
	}
	if c.closed || b.closed || b.entry.revoked || c.entries[b.entry.data.Scope] != b.entry || b.Context().Err() != nil {
		return domaincore.ErrInvalidLease
	}
	return tx.Context().Err()
}

func (s *walletCreationSession) AuthenticateExisting(v walletmodel.LocalHDCandidate) error {
	if err := s.beginUse(); err != nil {
		return err
	}
	defer s.endUse()
	var snapshot walletKeySnapshot
	err := s.access.WithinTransaction(s.ctx, func(tx storageports.TxPorts) error {
		var e error
		snapshot, e = readWalletKey(tx.Context(), tx, v.Creation.Binding.Ref, false)
		return e
	})
	if err != nil {
		return err
	}
	key, err := s.protector.UnwrapKey(s.ctx, snapshot.envelope.WrappedWDK, secretmodel.UnwrapKeyRequest{Password: s.request.Password, Context: walletWrapContext(s.parent, snapshot.wallet.Ref, snapshot.envelope.DataKeyVersion, secretmodel.ProtectorPassword)})
	defer func() { key.Destroy(); <-key.Cleared() }()
	if err != nil {
		return err
	}
	if key.Len() != secretmodel.DataKeyBytes {
		return domaincore.ErrSecretCipher
	}
	if err = s.CheckActive(); err != nil {
		return err
	}
	return s.access.WithinTransaction(s.ctx, func(tx storageports.TxPorts) error {
		if e := s.Check(tx); e != nil {
			return e
		}
		current, e := readWalletKey(tx.Context(), tx, snapshot.wallet.Ref, false)
		if e != nil {
			return e
		}
		if current.parent != snapshot.parent || current.wallet != snapshot.wallet || current.version != snapshot.version || wrapperFingerprint(current.envelope.WrappedWDK, current.envelope.DataKeyVersion) != wrapperFingerprint(snapshot.envelope.WrappedWDK, snapshot.envelope.DataKeyVersion) {
			return domaincore.ErrVersionConflict
		}
		return nil
	})
}

func (s *walletCreationSession) Encrypt(root walletmodel.LocalHDRootRecord, m walletmodel.ImportedMnemonicMaterial) (secretmodel.WalletKeyEnvelope, []wallet.EncryptedMaterial, error) {
	if err := s.beginUse(); err != nil {
		return secretmodel.WalletKeyEnvelope{}, nil, err
	}
	defer s.endUse()
	ctx, q, parent, p := s.ctx, s.request, s.parent, s.protector
	if root.Validate() != nil || root.Creation.Binding.Ref.InstanceID != parent.ID || root.DataKeyVersion != 1 {
		return secretmodel.WalletKeyEnvelope{}, nil, domaincore.ErrScopeMismatch
	}
	wdk, err := generateDataKey(ctx, s.access.runtime.wallets.entropy)
	defer func() { wdk.Destroy(); <-wdk.Cleared() }()
	if err != nil {
		return secretmodel.WalletKeyEnvelope{}, nil, err
	}
	wrapCtx := walletWrapContext(parent, root.Creation.Binding.Ref, 1, secretmodel.ProtectorPassword)
	wrapped, err := p.WrapKey(ctx, wdk, secretmodel.WrapKeyRequest{Password: q.Password, Context: wrapCtx})
	if err != nil {
		return secretmodel.WalletKeyEnvelope{}, nil, err
	}
	envelope := secretmodel.WalletKeyEnvelope{Ref: root.Creation.Binding.Ref, DataKeyVersion: 1, WrappedWDK: wrapped.Clone()}
	if err = checkWalletEnvelope(parent, envelope); err != nil {
		return secretmodel.WalletKeyEnvelope{}, nil, err
	}
	verified, err := p.UnwrapKey(ctx, wrapped, secretmodel.UnwrapKeyRequest{Password: q.Password, Context: wrapCtx})
	defer func() { verified.Destroy(); <-verified.Cleared() }()
	if err != nil {
		return secretmodel.WalletKeyEnvelope{}, nil, err
	}
	err = wdk.Use(func(a []byte) error {
		return verified.Use(func(b []byte) error {
			if len(a) != 32 || len(b) != 32 || subtle.ConstantTimeCompare(a, b) != 1 {
				return domaincore.ErrSecretAuthentication
			}
			return nil
		})
	})
	if err != nil {
		return secretmodel.WalletKeyEnvelope{}, nil, err
	}
	verified.Destroy()
	binding := secretmodel.DataKeyContext{Scope: walletScope(envelope.Ref), Environment: parent.Environment, NodeRole: parent.NodeRole, DataKeyVersion: 1}
	// This private handle exists only during initial encryption, never leaves
	// this call and never enters the unlocked-wallet cache.
	keyDone := make(chan struct{})
	handle := newPurposeHandle(ctx, ctx, time.Now().Add(walletKeyTimeout), binding, []secretmodel.SecretPurpose{secretmodel.PurposeSeed, secretmodel.PurposeMnemonic, secretmodel.PurposeBIP39Passphrase}, func(purpose secretmodel.SecretPurpose, out *secretmodel.SecretBytes) error {
		var e error
		*out, e = s.access.runtime.wallets.deriver.Derive(wdk, binding, purpose)
		return e
	}, func() { close(keyDone) })
	// PurposeHandle.Destroy revokes synchronously but drains asynchronously.
	// Keep this session's borrow/work (and WDK) until all derived keys clear.
	defer func() { handle.Destroy(); <-keyDone }()
	mnemonic, err := walletmodel.EncodeLocalHDMnemonicSecret(m.Encoding, m.Entropy)
	defer func() { mnemonic.Destroy(); <-mnemonic.Cleared() }()
	if err != nil {
		return secretmodel.WalletKeyEnvelope{}, nil, err
	}
	plains := []secretmodel.SecretBytes{m.Seed, mnemonic}
	types := []secretmodel.SecretType{secretmodel.SecretSeed, secretmodel.SecretMnemonic}
	if m.Passphrase != nil {
		plains = append(plains, *m.Passphrase)
		types = append(types, secretmodel.SecretBIP39Passphrase)
	}
	blobs := make([]wallet.EncryptedMaterial, 0, len(types))
	for i, t := range types {
		aad, e := root.AAD(parent, t)
		if e != nil {
			return secretmodel.WalletKeyEnvelope{}, nil, e
		}
		blob, e := s.access.cipher.Encrypt(ctx, plains[i], aad, handle)
		if e != nil {
			return secretmodel.WalletKeyEnvelope{}, nil, e
		}
		// Authenticate our newly staged envelope before making it durable.
		e = s.verifyEncrypted(ctx, plains[i], blob, aad, handle)
		if e != nil {
			return secretmodel.WalletKeyEnvelope{}, nil, e
		}
		blobs = append(blobs, wallet.EncryptedMaterial{AAD: aad, Envelope: blob.Clone()})
	}
	if err = ctx.Err(); err != nil {
		return secretmodel.WalletKeyEnvelope{}, nil, err
	}
	return envelope, blobs, nil
}

func (s *walletCreationSession) verifyEncrypted(ctx context.Context, expected secretmodel.SecretBytes, blob secretmodel.EncryptedSecretEnvelope, aad secretmodel.SecretAAD, handle secretmodel.DataKeyHandle) error {
	plain, err := s.access.cipher.Decrypt(ctx, blob, aad, handle)
	defer func() { plain.Destroy(); <-plain.Cleared() }()
	return compareHDPlain(expected, plain, err)
}

func compareHDPlain(a, b secretmodel.SecretBytes, err error) error {
	if err != nil {
		return err
	}
	return a.Use(func(x []byte) error {
		return b.Use(func(y []byte) error {
			if subtle.ConstantTimeCompare(x, y) != 1 {
				return domaincore.ErrSecretAuthentication
			}
			return nil
		})
	})
}
