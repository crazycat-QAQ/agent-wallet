package composition

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	cmp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	wa "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	rm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (b refreshBackend) grant(sid string) (wa.MPCProtectionLease, error) {
	v, ok := b.replacements.Load(sid)
	if !ok {
		return nil, core.ErrWalletLocked
	}
	g := v.(wa.MPCProtectionLease)
	if g.Context().Err() != nil {
		return nil, core.ErrWalletLocked
	}
	return g, nil
}
func (b refreshBackend) Available(sid string) bool { _, e := b.grant(sid); return e == nil }
func (b refreshBackend) CloseReplacement(sid string) {
	if v, ok := b.replacements.LoadAndDelete(sid); ok {
		v.(wa.MPCProtectionLease).Close()
	}
}
func replacementAAD(d m.Descriptor, role core.NodeRole, id identity.MessageDigest) secret.SecretAAD {
	aad := wa.MPCConfigAAD(d, role, id)
	aad.Secret.LogicalKey = "replacement-" + d.Scope.SessionID
	return aad
}
func (b refreshBackend) Install(c context.Context, n *pairing.TaskParticipant, l secret.InstanceUnlockLease, v storage.RefreshOperation, x rm.Transfer, pkg wallet.ConfigBackup, pwd, rk secret.SecretBytes) error {
	d := v.Descriptor
	sid := d.Scope.SessionID
	scope, e := mpc.ConfigScopeFor(d, b.role)
	if e != nil {
		return e
	}
	old := scope
	old.LocalInstance = x.Source.LocalInstance
	ref := core.WalletRef{InstanceID: l.InstanceID, WalletID: x.Freeze.Wallet}
	prot := x.Source.Protection
	if b.role == core.RolePolicy {
		prot = x.PolicyProtection
	}
	key, e := (backupkey.Local{}).Open(c, prot, rk)
	if e != nil {
		return e
	}
	g, e := b.keys.OpenReplacementProtection(c, l, ref, sid, pwd, key)
	if e != nil {
		key.Close()
		return e
	}
	ok := false
	defer func() {
		if !ok {
			g.Close()
		}
	}()
	e = g.Use(c, func(ctx context.Context, wrap secret.WalletKeyEnvelope, h secret.DataKeyHandle, backup crypto.BackupKeyProtector) error {
		aad := replacementAAD(d, b.role, x.Source.Config)
		var raw secret.SecretBytes
		var e error
		if b.role == core.RoleLocal {
			source := x.Source
			id := mpc.BackupIdentity{Protection: prot, Scope: old, CreationID: source.Creation, SessionID: source.Session, CreatedAt: source.CreatedAt, ConfigID: source.Config, Root: source.Root, ChainHash: source.Chain}
			if id.Inventory(cmp.ConfigEncodingVersion, cmp.LibraryCommit).MPC != source {
				return core.ErrScopeMismatch
			}
			raw, e = (cmp.RecoveryCodec{}).Restore(ctx, id, pkg, backup)
		} else {
			var enc secret.EncryptedSecretEnvelope
			var original m.Record
			e = b.db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				c := tx.Context()
				r, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
				if e != nil {
					return e
				}
				if mat.Config != x.Source.Config {
					r, mat, e = tx.Refresh().Archived(c, ref, storage.ArchivedConfig{Config: x.Source.Config})
					if e != nil {
						return e
					}
				}
				if mat.Config != x.Source.Config {
					return core.ErrScopeMismatch
				}
				original = r
				enc, _, e = tx.Secrets().Get(c, wa.MPCConfigAAD(r.Descriptor, b.role, mat.Config).Secret)
				return e
			})
			if e == nil {
				raw, e = newEnvelopeCipher().Decrypt(ctx, enc, wa.MPCConfigAAD(original.Descriptor, b.role, x.Source.Config), h)
			}
		}
		if e != nil {
			return e
		}
		defer raw.Destroy()
		plain, e := cmp.RebindReplacement(ctx, old, scope, x.Source.Config, raw)
		if e != nil {
			return e
		}
		defer plain.Destroy()
		enc, e := newEnvelopeCipher().Encrypt(ctx, plain, aad, h)
		if e != nil {
			return e
		}
		return b.db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			c := tx.Context()
			if e = n.AuthorizeMPC(c, tx, d); e != nil {
				return e
			}
			w, _, e := tx.WalletKeys().Get(c, ref)
			if errors.Is(e, core.ErrNotFound) && b.role == core.RoleLocal {
				_, e = tx.WalletKeys().Put(c, ref, nil, wrap)
			} else if e == nil && w.WrappedWDK.ContextHash != wrap.WrappedWDK.ContextHash {
				return core.ErrScopeMismatch
			}
			if e != nil {
				return e
			}
			saved, _, e := tx.Secrets().Get(c, aad.Secret)
			if errors.Is(e, core.ErrNotFound) {
				_, e = tx.Secrets().Put(c, aad.Secret, nil, enc)
				return e
			}
			if e != nil {
				return e
			}
			again, e := newEnvelopeCipher().Decrypt(c, saved, aad, h)
			if e != nil {
				return e
			}
			defer again.Destroy()
			_, e = cmp.InspectActiveConfig(c, scope, again, x.Source.Config)
			return e
		})
	})
	if e != nil {
		return e
	}
	if prev, loaded := b.replacements.Swap(sid, g); loaded {
		prev.(wa.MPCProtectionLease).Close()
	}
	ok = true
	return nil
}
func (b refreshBackend) replaceProtocol(n *pairing.TaskParticipant, v storage.RefreshOperation) (mpc.Protocol, error) {
	d := v.Descriptor
	ref := core.WalletRef{InstanceID: d.Local.Device.Instance, WalletID: d.Scope.WalletID}
	if b.role == core.RolePolicy {
		ref.InstanceID = d.Policy.Device.Instance
	}
	var x storage.Replacement
	e := b.db.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		x, e = tx.DeviceRecovery().Replacement(tx.Context(), ref)
		return e
	})
	if e != nil {
		return nil, e
	}
	g, e := b.grant(d.Scope.SessionID)
	if e != nil {
		return nil, e
	}
	scope, e := mpc.ConfigScopeFor(d, b.role)
	if e != nil {
		return nil, e
	}
	source := func(c context.Context, target core.WalletRef, id identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
		if target != ref || id != x.Intent.Source.Config {
			return core.ErrScopeMismatch
		}
		return g.Use(c, func(c context.Context, _ secret.WalletKeyEnvelope, h secret.DataKeyHandle, _ crypto.BackupKeyProtector) error {
			aad := replacementAAD(d, b.role, id)
			var enc secret.EncryptedSecretEnvelope
			e := b.db.WithinTransaction(c, func(tx storage.TxPorts) error {
				if e := n.AuthorizeMPC(tx.Context(), tx, d); e != nil {
					return e
				}
				var e error
				enc, _, e = tx.Secrets().Get(tx.Context(), aad.Secret)
				return e
			})
			if e != nil {
				return e
			}
			raw, e := newEnvelopeCipher().Decrypt(c, enc, aad, h)
			if e != nil {
				return e
			}
			defer raw.Destroy()
			return use(c, scope, id, raw)
		})
	}
	stage := func(c context.Context, actual m.Descriptor, i mpc.ConfigInfo, blob secret.SecretBytes) error {
		if d != actual || i.Scope != scope || i.RootPublicKey != x.Intent.Source.Root || i.ChainKeyHash != x.Intent.Source.Chain || i.ConfigID == x.Intent.Source.Config || i.ConfigID == x.Intent.Freeze.Config {
			return core.ErrScopeMismatch
		}
		return g.Use(c, func(c context.Context, _ secret.WalletKeyEnvelope, h secret.DataKeyHandle, _ crypto.BackupKeyProtector) error {
			aad := wa.MPCConfigAAD(d, b.role, i.ConfigID)
			enc, e := newEnvelopeCipher().Encrypt(c, blob, aad, h)
			if e != nil {
				return e
			}
			return b.db.WithinTransaction(c, func(tx storage.TxPorts) error {
				c := tx.Context()
				if e = n.AuthorizeMPC(c, tx, d); e != nil {
					return e
				}
				r, e := tx.MPCSessions().Get(c, d.Scope.SessionID)
				if e != nil {
					return e
				}
				if e = tx.DeviceRecovery().Stage(c, d.Scope.SessionID, storage.ConfigCandidate{Descriptor: r.Record.DescriptorHash, RootPublic: i.RootPublicKey, ConfigID: i.ConfigID, ChainHash: i.ChainKeyHash, EnvelopeHash: wa.MPCConfigEnvelopeHash(enc)}); e != nil {
					return e
				}
				_, e = tx.Secrets().Put(c, aad.Secret, nil, enc)
				return e
			})
		})
	}
	return cmp.NewHistoricalRefresh(b.role, x.Intent.Source.Config, source, n.RefreshAuthorize, stage)
}
func (b refreshBackend) replacementBackup(c context.Context, v storage.RefreshOperation, cand storage.ConfigCandidate) (out rm.Metadata, err error) {
	d := v.Descriptor
	g, e := b.grant(d.Scope.SessionID)
	if e != nil {
		return out, e
	}
	scope, e := mpc.ConfigScopeFor(d, b.role)
	if e != nil {
		return out, e
	}
	err = g.Use(c, func(c context.Context, _ secret.WalletKeyEnvelope, h secret.DataKeyHandle, k crypto.BackupKeyProtector) error {
		aad := wa.MPCConfigAAD(d, b.role, cand.ConfigID)
		var pkg wallet.ConfigBackup
		var enc secret.EncryptedSecretEnvelope
		e := b.db.WithinTransaction(c, func(tx storage.TxPorts) error {
			var e error
			enc, _, e = tx.Secrets().Get(tx.Context(), aad.Secret)
			if e != nil {
				return e
			}
			if wa.MPCConfigEnvelopeHash(enc) != cand.EnvelopeHash {
				return core.ErrScopeMismatch
			}
			pkg, e = tx.Refresh().Packet(tx.Context(), d.Scope.SessionID)
			if errors.Is(e, core.ErrNotFound) {
				return nil
			}
			return e
		})
		if e != nil {
			return e
		}
		raw, e := newEnvelopeCipher().Decrypt(c, enc, aad, h)
		if e != nil {
			return e
		}
		defer raw.Destroy()
		id := mpc.BackupIdentity{Scope: scope, CreationID: v.Creation, SessionID: d.Scope.SessionID, CreatedAt: d.CreatedAt, ConfigID: cand.ConfigID, ChainHash: cand.ChainHash, Root: cand.RootPublic, Protection: k.Ref()}
		var replacement storage.Replacement
		e = b.db.WithinTransaction(c, func(tx storage.TxPorts) error {
			var x error
			replacement, x = tx.DeviceRecovery().Replacement(tx.Context(), core.WalletRef{InstanceID: aad.Secret.Scope.InstanceID, WalletID: d.Scope.WalletID})
			return x
		})
		if e != nil {
			return e
		}
		out, e = b.publishBackup(c, id, raw, pkg, k, replacement.Intent.Destinations.For(b.role))
		return e
	})
	return
}

func (b refreshBackend) FetchBackup(c context.Context, id string, t rm.Permit) (rm.Envelope, error) {
	r, ok := b.files.(files.Destinations)
	if !ok {
		return rm.Envelope{}, core.ErrStorageConfiguration
	}
	return r.Fetch(c, id, t)
}
