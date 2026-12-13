package wallet

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Read only a candidate belonging to this exact execution. Every use checks
// the original Config ciphertext, its fully scoped AAD and its current wrapper.
func (s *MPCCreation) candidate(ctx context.Context, tx storage.TxPorts, r m.Record) (storage.ConfigCandidate, secret.EncryptedSecretEnvelope, error) {
	var z storage.ConfigCandidate
	var empty secret.EncryptedSecretEnvelope
	d := r.Descriptor
	v, e := tx.MPCConfigs().Candidate(ctx, d.Scope.SessionID)
	if e != nil {
		return z, empty, e
	}
	if v.Descriptor != r.DescriptorHash || r.State == m.Completed && r.OutcomeHash != v.ConfigID {
		return z, empty, core.ErrScopeMismatch
	}
	aad := MPCConfigAAD(d, s.role, v.ConfigID)
	ref := core.WalletRef{InstanceID: aad.Secret.Scope.InstanceID, WalletID: d.Scope.WalletID}
	if e = tx.MPCConfigs().Owns(ctx, ref, core.OperationID(d.Scope.Operation.WalletCreationID)); e != nil {
		return z, empty, e
	}
	wrap, _, e := tx.WalletKeys().Get(ctx, ref)
	if e != nil || wrap.DataKeyVersion != aad.DataKeyVersion {
		return z, empty, core.ErrWalletCreationUncertain
	}
	b, version, e := tx.Secrets().Get(ctx, aad.Secret)
	if e != nil {
		return z, empty, e
	}
	encoded, e := secret.BuildWalletSecretAAD(aad)
	if e != nil {
		return z, empty, e
	}
	hash, e := encoded.Hash()
	if e != nil || version != 1 || b.AADHash != hash || b.DataKeyVersion != aad.DataKeyVersion || b.EnvelopeVersion != aad.EnvelopeVersion || MPCConfigEnvelopeHash(b) != v.EnvelopeHash {
		return z, empty, core.ErrWalletCreationUncertain
	}
	if s.role == core.RoleLocal {
		if e = tx.LocalHD().CheckRootCoverage(ctx, ref.InstanceID); e != nil {
			return z, empty, e
		}
	}
	if e = tx.MPCConfigs().ClaimRoot(ctx, r, v); e != nil {
		return z, empty, e
	}
	return v, b, nil
}
