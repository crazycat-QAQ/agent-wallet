package wallet

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"time"
)

type MPCProtectionLease interface {
	AttestBackup(context.Context, m.Record, storage.ConfigCandidate, [32]byte, identity.MessageDigest) (identity.SignedPeerEnvelope, error)
	Context() context.Context
	Use(context.Context, func(context.Context, secret.WalletKeyEnvelope, secret.DataKeyHandle, crypto.BackupKeyProtector) error) error
	Close()
}
type MPCProtectionFactory func(context.Context, secret.InstanceUnlockLease, p.TaskRecord, secret.SecretBytes, crypto.BackupKeyProtector) (MPCProtectionLease, error)

type MPCCreation struct {
	files    files.RecoveryStore
	encoding uint32
	library  string
	store    storage.UnitOfWork
	role     core.NodeRole
	cipher   crypto.EnvelopeCipher
	backups  mpc.RecoveryCodec
	protect  MPCProtectionFactory
	registry crypto.BackupKeyRegistry
	install  sync.Mutex
	mu       sync.Mutex
	inputs   map[core.OperationID]MPCProtectionLease
}

func NewMPCCreation(store storage.UnitOfWork, role core.NodeRole, cipher crypto.EnvelopeCipher, protect MPCProtectionFactory, backups mpc.RecoveryCodec, registry crypto.BackupKeyRegistry, files files.RecoveryStore, encoding uint32, library string) (*MPCCreation, error) {
	if files == nil || encoding == 0 || library == "" || store == nil || !role.Valid() || cipher == nil || protect == nil || backups == nil || registry == nil {
		return nil, core.ErrInvalidArgument
	}
	return &MPCCreation{files: files, encoding: encoding, library: library, store: store, role: role, cipher: cipher, protect: protect, registry: registry, backups: backups, inputs: make(map[core.OperationID]MPCProtectionLease)}, nil
}
func (s *MPCCreation) Provision(ctx context.Context, lease secret.InstanceUnlockLease, r p.TaskRecord, password, recovery secret.SecretBytes) error {
	if !r.Task.Protected() {
		return core.ErrScopeMismatch
	}
	if e := s.CheckInput(r.Task, password, recovery); e != nil {
		return e
	}
	// Serialize password KDFs without holding the lock used by running wallets.
	s.install.Lock()
	defer s.install.Unlock()
	var pending m.Record
	verified := false
	e := s.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		own := r.Task.Wallet.Devices.Local.Instance
		if s.role == core.RolePolicy {
			own = r.Task.Wallet.Devices.Policy.Instance
		}
		row, e := tx.OwnerTasks().Get(c, own, r.Task.ID)
		if e != nil {
			return e
		}
		if row.SignedTask != r.SignedTask {
			return core.ErrScopeMismatch
		}
		until := row.Task.ExpiresAt
		if row.Renewal != nil {
			until = row.Renewal.Until
		}
		if row.SessionID != "" {
			old, e := tx.MPCSessions().Get(c, row.SessionID)
			if e != nil {
				return e
			}
			if row.Renewal == nil || row.Renewal.PreviousID != row.SessionID {
				until = old.Record.Descriptor.ExpiresAt
			}
			_, e = tx.MPCConfigs().Candidate(c, row.SessionID)
			if e == nil {
				pending = old.Record
				backup, e := tx.MPCConfigs().Backup(c, row.SessionID)
				if e == nil {
					verified = backup.Verified
					if verified {
						_, _, e = s.VerifiedBackup(c, tx, old.Record)
						if errors.Is(e, errBackupRecheck) {
							verified = false
							e = nil
						}
					}
				}
				if errors.Is(e, core.ErrNotFound) {
					return nil
				}
				return e
			}
			if !errors.Is(e, core.ErrNotFound) {
				return e
			}
		}
		if time.Now().UnixMilli() >= int64(until) {
			return core.ErrAuthenticationExpired
		}
		return nil
	})
	if e != nil || verified {
		return e
	}
	s.mu.Lock()
	for id, grant := range s.inputs {
		if grant.Context().Err() != nil {
			delete(s.inputs, id)
		}
	}
	ready := s.ready(r.Task.ID)
	full := len(s.inputs) >= 128
	s.mu.Unlock()
	if !ready {
		if full {
			return core.ErrUnlockLimit
		}
		protector, e := s.registry.Open(ctx, r.Task.BackupFor(s.role), recovery)
		if e != nil {
			return e
		}
		g, e := s.protect(ctx, lease, r, password, protector)
		if e != nil {
			protector.Close()
			return e
		}
		s.mu.Lock()
		s.inputs[r.Task.ID] = g
		s.mu.Unlock()
	}
	if pending.DescriptorHash != (identity.MessageDigest{}) {
		return s.PrepareBackup(ctx, pending)
	}
	return nil
}
func (s *MPCCreation) ready(id core.OperationID) bool {
	g := s.inputs[id]
	return g != nil && g.Context().Err() == nil
}
func (s *MPCCreation) Ready(r p.TaskRecord) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return r.Task.Protected() && s.ready(r.Task.ID)
}
func (s *MPCCreation) input(id core.OperationID) (MPCProtectionLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ready(id) {
		return nil, core.ErrWalletLocked
	}
	return s.inputs[id], nil
}
func (s *MPCCreation) release(id core.OperationID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.inputs[id]; g != nil {
		g.Close()
		delete(s.inputs, id)
	}
}

func MPCConfigAAD(d m.Descriptor, role core.NodeRole, id identity.MessageDigest) secret.SecretAAD {
	host := d.Local.Device.Instance
	if role == core.RolePolicy {
		host = d.Policy.Device.Instance
	}
	name := hex.EncodeToString(id[:])
	return secret.SecretAAD{Secret: secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: host, WalletID: d.Scope.WalletID}, Type: secret.SecretMPCConfig, LogicalKey: name}, Environment: d.Scope.Environment, NodeRole: role, KeyRef: d.Scope.KeyRef, ActiveConfigID: name, DataKeyVersion: 1, EnvelopeVersion: secret.EnvelopeV1}
}
func MPCConfigEnvelopeHash(b secret.EncryptedSecretEnvelope) identity.MessageDigest {
	h := sha256.New()
	h.Write([]byte("agent-wallet/mpc-config-envelope/v1\x00"))
	h.Write(b.AADHash[:])
	h.Write(b.Nonce)
	h.Write(b.Ciphertext)
	return identity.MessageDigest(h.Sum(nil))
}
func advanceWallet(ctx context.Context, tx storage.TxPorts, ref core.WalletRef, from, to core.WalletState) error {
	w, e := tx.Wallets().Get(ctx, ref)
	if e != nil {
		return e
	}
	if w.Mode != core.WalletMPC2of2 || w.State != from {
		return core.ErrInvalidTransition
	}
	v := w.Version
	w.State = to
	w.Version++
	w.UpdatedAt = time.Now().UTC()
	return tx.Wallets().CompareAndSet(ctx, v, w)
}
func (s *MPCCreation) Stage(ctx context.Context, d m.Descriptor, info mpc.ConfigInfo, plain secret.SecretBytes) error {
	scope, e := mpc.ConfigScopeFor(d, s.role)
	if e != nil || info.Scope != scope || info.ConfigID == (identity.MessageDigest{}) || d.Scope.Operation.Kind != m.Keygen {
		return core.ErrScopeMismatch
	}
	g, e := s.input(core.OperationID(d.Scope.Operation.WalletCreationID))
	if e != nil {
		return e
	}
	aad := MPCConfigAAD(d, s.role, info.ConfigID)
	e = g.Use(ctx, func(c context.Context, wrap secret.WalletKeyEnvelope, h secret.DataKeyHandle, _ crypto.BackupKeyProtector) error {
		b, e := s.cipher.Encrypt(c, plain, aad, h)
		if e != nil {
			return e
		}
		restored, e := s.cipher.Decrypt(c, b, aad, h)
		defer restored.Destroy()
		if e != nil {
			return e
		}
		if e = compareConfig(plain, restored); e != nil {
			return e
		}
		return s.store.WithinTransaction(c, func(tx storage.TxPorts) error {
			c := tx.Context()
			old, e := tx.MPCSessions().Get(c, d.Scope.SessionID)
			if e != nil {
				return e
			}
			if old.Record.Descriptor != d || old.Record.State != m.Running {
				return core.ErrInvalidTransition
			}
			v := storage.ConfigCandidate{Descriptor: old.Record.DescriptorHash, ConfigID: info.ConfigID, RootPublic: info.RootPublicKey, ChainHash: info.ChainKeyHash, EnvelopeHash: MPCConfigEnvelopeHash(b)}
			if e = tx.MPCConfigs().Stage(c, old.Record, v); e != nil {
				return e
			}
			if _, e = tx.WalletKeys().Put(c, wrap.Ref, nil, wrap); e != nil {
				return e
			}
			if _, e = tx.Secrets().Put(c, aad.Secret, nil, b); e != nil {
				return e
			}
			return advanceWallet(c, tx, wrap.Ref, core.WalletCreatePending, core.WalletMaterialStaged)
		})
	})
	if e != nil {
		return e
	}
	var r m.Record
	e = s.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		old, e := tx.MPCSessions().Get(tx.Context(), d.Scope.SessionID)
		r = old.Record
		return e
	})
	if e != nil {
		return e
	}
	return s.PrepareBackup(ctx, r)
}
func compareConfig(a, b secret.SecretBytes) error {
	return a.Use(func(x []byte) error {
		return b.Use(func(y []byte) error {
			if !hmac.Equal(x, y) {
				return core.ErrSecretAuthentication
			}
			return nil
		})
	})
}

func (s *MPCCreation) SupportsBackup(ref p.BackupProtection) bool { return s.registry.Supports(ref) }
func (s *MPCCreation) CheckInput(t p.OwnerTask, password, credential secret.SecretBytes) error {
	if !s.SupportsBackup(t.BackupFor(s.role)) {
		return core.ErrAuthorizationUnavailable
	}
	return password.Use(func(pw []byte) error {
		if credential.Len() == 0 {
			return t.CheckLocalInput(s.role, pw, nil)
		}
		return credential.Use(func(rk []byte) error { return t.CheckLocalInput(s.role, pw, rk) })
	})
}
