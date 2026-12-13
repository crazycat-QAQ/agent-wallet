package keyruntime

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	appwallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// The caller's grant resolver rechecks Owner approval in the same transaction
// as ciphertext + candidate metadata. No active pointer or backup receipt moves.
func (r *KeyRuntime) StageMPCRefresh(ctx context.Context, d m.Descriptor, info mpc.ConfigInfo, blob secret.SecretBytes, cipher crypto.EnvelopeCipher, inspect mpc.ConfigInspector, approve func(context.Context, storage.TxPorts, m.Descriptor) error) error {
	if ctx == nil || cipher == nil || inspect == nil || approve == nil || r.identity == nil || d.Scope.Operation.Kind != m.Refresh {
		return core.ErrInvalidArgument
	}
	scope, e := mpc.ConfigScopeFor(d, r.identity.role)
	if e != nil || scope != info.Scope {
		return core.ErrScopeMismatch
	}
	ref := core.WalletRef{InstanceID: r.opts.InstanceID, WalletID: scope.WalletID}
	s, e := r.openShare(ctx, ref, d.Scope.SessionID)
	if e != nil {
		return e
	}
	defer s.Close()
	if s.scope != scope || hex.EncodeToString(s.material.Config[:]) != d.Scope.Operation.OldActiveConfigID || s.material.Config == info.ConfigID || info.RootPublicKey != s.material.Public.Root || info.ChainKeyHash != s.material.Public.Chain {
		return core.ErrScopeMismatch
	}
	h, e := r.OpenMPCConfigKey(s.ctx, ref, s.material.Config)
	if e != nil {
		return e
	}
	defer h.Destroy()
	aad := appwallet.MPCConfigAAD(d, scope.Role, info.ConfigID)
	enc, e := cipher.Encrypt(s.ctx, blob, aad, h)
	if e != nil {
		return e
	}
	// Re-open the ciphertext that is actually being staged, including the
	// persisted original on exact redelivery. A recomputed DB hash alone cannot
	// attest that the encrypted native config matches the candidate metadata.
	verify := func(enc secret.EncryptedSecretEnvelope) error {
		restored, e := cipher.Decrypt(s.ctx, enc, aad, h)
		if e != nil {
			return e
		}
		defer restored.Destroy()
		actual, e := inspect(s.ctx, scope, restored, info.ConfigID)
		if e != nil {
			return e
		}
		if actual != info {
			return core.ErrScopeMismatch
		}
		return nil
	}
	if e = verify(enc); e != nil {
		return e
	}
	var replay *secret.EncryptedSecretEnvelope
	e = r.wallets.store.WithinTransaction(s.ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := s.Check(tx); e != nil {
			return e
		}
		if e := approve(c, tx, d); e != nil {
			return e
		}
		row, e := tx.MPCSessions().Get(c, d.Scope.SessionID)
		if e != nil {
			return e
		}
		now := identity.MessageTime(time.Now().UnixMilli())
		if row.Record.Descriptor != d || row.Record.State != m.Running || d.ValidateAt(now) != nil || now >= row.Until {
			return core.ErrInvalidTransition
		}
		v := storage.ConfigCandidate{Descriptor: row.Record.DescriptorHash, ConfigID: info.ConfigID, RootPublic: info.RootPublicKey, ChainHash: info.ChainKeyHash, EnvelopeHash: appwallet.MPCConfigEnvelopeHash(enc)}
		prev, e := tx.MPCConfigs().RefreshCandidate(c, d.Scope.SessionID)
		if e == nil {
			stored, version, e := tx.Secrets().Get(c, aad.Secret)
			if e != nil {
				return e
			}
			v.EnvelopeHash = appwallet.MPCConfigEnvelopeHash(stored)
			if prev != v || version != 1 {
				return core.ErrVersionConflict
			}
			replay = &stored
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if e = tx.MPCConfigs().StageRefresh(c, row.Record, v); e != nil {
			return e
		}
		_, e = tx.Secrets().Put(c, aad.Secret, nil, enc)
		return e
	})
	if e == nil && replay != nil {
		e = verify(*replay)
	}
	return e
}

func (r *KeyRuntime) WithRefreshSource(c context.Context, ref core.WalletRef, id identity.MessageDigest, cipher crypto.EnvelopeCipher, d m.Descriptor, check func(context.Context, m.Descriptor) error, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
	if d.Scope.Operation.Kind != m.Refresh || d.Scope.WalletID != ref.WalletID || check == nil {
		return core.ErrScopeMismatch
	}
	if e := check(c, d); e != nil {
		return e
	}
	return r.withRefreshSource(c, ref, id, cipher, d.Scope.SessionID, use)
}
