package composition

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	cmp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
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
	"sync"
	"time"
)

type refreshBackend struct {
	replacements *sync.Map
	db           storage.UnitOfWork
	keys         *keyruntime.KeyRuntime
	role         core.NodeRole
	files        files.RecoveryStore
}

func (b refreshBackend) Drain(c context.Context, ref core.WalletRef) error {
	return b.keys.WalletLocker().Lock(c, ref)
}
func (b refreshBackend) Protocol(n *pairing.TaskParticipant, v storage.RefreshOperation) (mpc.Protocol, error) {
	if v.Grant.Body.Action == "mpc.recovery.replace" {
		return b.replaceProtocol(n, v)
	}
	source := func(c context.Context, ref core.WalletRef, id identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
		return b.keys.WithRefreshSource(c, ref, id, newEnvelopeCipher(), v.Descriptor, n.RefreshAuthorize, use)
	}
	stage := func(c context.Context, d m.Descriptor, info mpc.ConfigInfo, raw secret.SecretBytes) error {
		return b.keys.StageMPCRefresh(c, d, info, raw, newEnvelopeCipher(), cmp.InspectActiveConfig, n.AuthorizeMPC)
	}
	intent, e := m.ParseRefreshIntent(v.Grant.Body.Payload)
	if e != nil {
		return nil, e
	}
	if intent.Current != intent.Source {
		return cmp.NewHistoricalRefresh(b.role, intent.Source, func(c context.Context, ref core.WalletRef, id identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
			return b.history(c, n, v, ref, id, use)
		}, n.RefreshAuthorize, stage)
	}
	return cmp.NewRefresh(b.role, source, n.RefreshAuthorize, stage)
}
func (b refreshBackend) Backup(ctx context.Context, n *pairing.TaskParticipant, v storage.RefreshOperation, cand storage.ConfigCandidate, rk secret.SecretBytes) (out rm.Metadata, err error) {
	if v.Grant.Body.Action == "mpc.recovery.replace" {
		return b.replacementBackup(ctx, v, cand)
	}
	d := v.Descriptor
	intent, e := m.ParseRefreshIntent(v.Grant.Body.Payload)
	if e != nil {
		return out, e
	}
	scope, e := mpc.ConfigScopeFor(d, b.role)
	if e != nil {
		return out, e
	}
	aad := wa.MPCConfigAAD(d, b.role, cand.ConfigID)
	ref := core.WalletRef{InstanceID: aad.Secret.Scope.InstanceID, WalletID: d.Scope.WalletID}
	var enc secret.EncryptedSecretEnvelope
	var pkg wallet.ConfigBackup
	var prot wallet.BackupProtection
	e = b.db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		_, current, e := tx.MPCConfigs().ActiveSource(c, ref)
		if e != nil {
			return e
		}
		if current.Config != intent.Current {
			return core.ErrScopeMismatch
		}
		meta, e := tx.Recovery().Package(c, ref, hex.EncodeToString(current.Backup[:]))
		if e != nil {
			return e
		}
		if meta.Identity.MPC.Config != current.Config || meta.Identity.MPC.Role != b.role || meta.Identity.MPC.Creation != v.Creation {
			return core.ErrScopeMismatch
		}
		prot = meta.Identity.MPC.Protection
		enc, _, e = tx.Secrets().Get(c, aad.Secret)
		if e != nil {
			return e
		}
		if wa.MPCConfigEnvelopeHash(enc) != cand.EnvelopeHash {
			return core.ErrScopeMismatch
		}
		pkg, e = tx.Refresh().Packet(c, d.Scope.SessionID)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		return e
	})
	if e != nil {
		return out, e
	}
	key, e := b.keys.OpenMPCConfigKey(ctx, ref, intent.Current)
	if e != nil {
		return out, e
	}
	defer key.Destroy()
	raw, e := newEnvelopeCipher().Decrypt(ctx, enc, aad, key)
	if e != nil {
		return out, e
	}
	defer raw.Destroy()
	id := mpc.BackupIdentity{Scope: scope, CreationID: v.Creation, SessionID: d.Scope.SessionID, CreatedAt: d.CreatedAt, ConfigID: cand.ConfigID, ChainHash: cand.ChainHash, Root: cand.RootPublic, Protection: prot}
	g, e := (backupkey.Local{}).Open(ctx, prot, rk)
	if e != nil {
		return out, e
	}
	defer g.Close()
	return b.publishBackup(ctx, id, raw, pkg, g, intent.Destinations.For(b.role))
}
func (b refreshBackend) publishBackup(ctx context.Context, id mpc.BackupIdentity, raw secret.SecretBytes, pkg wallet.ConfigBackup, g crypto.BackupKeyProtector, profile string) (out rm.Metadata, e error) {
	codec := cmp.RecoveryCodec{}
	if pkg.Size() == 0 {
		pkg, e = codec.Seal(ctx, id, raw, g)
		if e != nil {
			return out, e
		}
		e = b.db.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.Refresh().SavePacket(tx.Context(), id.SessionID, pkg) })
		if e != nil {
			return out, e
		}
	}
	file := rm.Envelope{Version: 1, Identity: id.Inventory(cmp.ConfigEncodingVersion, cmp.LibraryCommit), Ciphertext: pkg.Bytes()}
	place, e := files.Publish(ctx, b.files, profile, id.SessionID, file, func(disk rm.Envelope) error {
		if disk.Identity != file.Identity || disk.ID() != file.ID() || disk.Validate() != nil {
			return core.ErrScopeMismatch
		}
		p, e := wallet.NewConfigBackup(disk.Ciphertext)
		if e != nil {
			return e
		}
		restored, e := codec.Restore(ctx, id, p, g)
		if e != nil {
			return e
		}
		defer restored.Destroy()
		e = restored.Use(func(a []byte) error {
			return raw.Use(func(z []byte) error {
				if !bytes.Equal(a, z) {
					return core.ErrScopeMismatch
				}
				return nil
			})
		})
		if e != nil {
			return e
		}
		return nil
	})
	if e != nil {
		return out, e
	}
	return rm.Metadata{Placement: place, ID: file.ID(), Location: file.ID(), Identity: file.Identity, CreatedAt: time.UnixMilli(int64(id.CreatedAt)).UTC()}, nil
}

func (b refreshBackend) history(ctx context.Context, n *pairing.TaskParticipant, v storage.RefreshOperation, ref core.WalletRef, id identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
	intent, e := m.ParseRefreshIntent(v.Grant.Body.Payload)
	if e != nil || intent.Source != id || id == intent.Current {
		return core.ErrScopeMismatch
	}
	var rec m.Record
	var mat wallet.CreationMaterial
	var meta rm.Metadata
	var expected mpc.BackupIdentity
	var enc secret.EncryptedSecretEnvelope
	e = b.db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := n.AuthorizeMPC(c, tx, v.Descriptor); e != nil {
			return e
		}
		var e error
		rec, mat, e = tx.Refresh().Archived(c, ref, storage.ArchivedConfig{Config: id})
		if e != nil {
			return e
		}
		meta, e = tx.Recovery().Package(c, ref, hex.EncodeToString(mat.Backup[:]))
		if e != nil {
			return e
		}
		d := rec.Descriptor
		scope, e := mpc.ConfigScopeFor(d, b.role)
		if e != nil {
			return e
		}
		target, e := mpc.ConfigScopeFor(v.Descriptor, b.role)
		if e != nil || scope != target {
			return core.ErrScopeMismatch
		}
		expected = mpc.BackupIdentity{Scope: scope, CreationID: v.Creation, SessionID: d.Scope.SessionID, CreatedAt: d.CreatedAt, ConfigID: mat.Config, Root: mat.Public.Root, ChainHash: mat.Public.Chain, Protection: meta.Identity.MPC.Protection}
		if meta.Identity != expected.Inventory(cmp.ConfigEncodingVersion, cmp.LibraryCommit) {
			return core.ErrScopeMismatch
		}
		if d.Scope.Operation.Kind == m.Keygen {
			backup, e := tx.MPCConfigs().Backup(c, d.Scope.SessionID)
			if e != nil || !backup.Attested || backup.Package.Hash() != mat.Backup {
				return core.ErrRecoveryPackageInvalid
			}
		}
		aad := wa.MPCConfigAAD(d, b.role, id)
		enc, _, e = tx.Secrets().Get(c, aad.Secret)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		return e
	})
	if e != nil {
		return e
	}
	// Prefer the complete local archive. RecoveryStore is an independent source
	// when the archived online ciphertext is missing.
	if enc.Validate() == nil {
		handle, e := b.keys.OpenMPCConfigKey(ctx, ref, intent.Current)
		if e != nil {
			return e
		}
		defer handle.Destroy()
		blob, e := newEnvelopeCipher().Decrypt(ctx, enc, wa.MPCConfigAAD(rec.Descriptor, b.role, id), handle)
		if e == nil {
			defer blob.Destroy()
			info, e := cmp.InspectActiveConfig(ctx, expected.Scope, blob, id)
			if e != nil || info.RootPublicKey != mat.Public.Root || info.ChainKeyHash != mat.Public.Chain {
				return core.ErrScopeMismatch
			}
			return use(ctx, expected.Scope, id, blob)
		}
	}
	// OpenInput bounds HPKE key access to 30s. Hand the independently
	// owned restored Config to the bounded refresh execution after that borrow ends.
	var recovered secret.SecretBytes
	defer func() { recovered.Destroy() }()
	e = n.UseRefreshInput(ctx, v, func(c context.Context, rk secret.SecretBytes) error {
		file, e := files.Read(c, b.files, meta)
		if e != nil {
			return e
		}
		if file.Identity != expected.Inventory(cmp.ConfigEncodingVersion, cmp.LibraryCommit) || file.ID() != hex.EncodeToString(mat.Backup[:]) {
			return core.ErrScopeMismatch
		}
		pkg, e := wallet.NewConfigBackup(file.Ciphertext)
		if e != nil {
			return e
		}
		grant, e := (backupkey.Local{}).Open(c, expected.Protection, rk)
		if e != nil {
			return e
		}
		defer grant.Close()
		recovered, e = (cmp.RecoveryCodec{}).Restore(c, expected, pkg, grant)
		return e
	})
	if e != nil {
		return e
	}
	if e = n.RefreshAuthorize(ctx, v.Descriptor); e != nil {
		return e
	}
	return use(ctx, expected.Scope, id, recovered)
}

func (b refreshBackend) CheckFile(c context.Context, ref core.WalletRef, st m.RefreshStatement) error {
	id := hex.EncodeToString(st.Package[:])
	var meta rm.Metadata
	e := b.db.WithinTransaction(c, func(tx storage.TxPorts) error {
		var x error
		meta, x = tx.Recovery().Package(tx.Context(), ref, id)
		return x
	})
	if e != nil {
		return e
	}
	file, e := files.Read(c, b.files, meta)
	if e != nil {
		return e
	}
	if meta.Placement.Commitment() != st.Placement || file.Validate() != nil || file.ID() != id || file.Identity != meta.Identity || file.Identity.MPC.Config != st.Config || file.Identity.MPC.Root != st.Root || file.Identity.MPC.Chain != st.Chain {
		return core.ErrRecoveryPackageInvalid
	}
	return nil
}

func (b refreshBackend) CheckKey(tx storage.TxPorts, ref core.WalletRef, id identity.MessageDigest, f string) error {
	return b.keys.CheckRefreshKey(tx, ref, id, f)
}
