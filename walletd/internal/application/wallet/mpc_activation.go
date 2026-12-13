package wallet

import (
	"context"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *MPCCreation) ref(r m.Record) core.WalletRef {
	d := r.Descriptor
	host := d.Local.Device.Instance
	if s.role == core.RolePolicy {
		host = d.Policy.Device.Instance
	}
	return core.WalletRef{InstanceID: host, WalletID: d.Scope.WalletID}
}
func (s *MPCCreation) Verified(ctx context.Context, tx storage.TxPorts, r m.Record) (wm.CreationMaterial, error) {
	var z wm.CreationMaterial
	if r.State != m.Completed && r.State != m.Unknown {
		return z, core.ErrInvalidTransition
	}
	v, _, e := s.candidate(ctx, tx, r)
	if e != nil {
		return z, e
	}
	_, b, e := s.VerifiedBackup(ctx, tx, r)
	if e != nil {
		return z, core.ErrWalletCreationUncertain
	}
	w, e := tx.Wallets().Get(ctx, s.ref(r))
	if e != nil {
		return z, e
	}
	if w.Mode != core.WalletMPC2of2 || (w.State != core.WalletBackupReady && w.State != core.WalletCommitting) {
		return z, core.ErrInvalidTransition
	}
	var placement [32]byte
	task, e := tx.OwnerTasks().Get(ctx, w.Ref.InstanceID, core.OperationID(r.Descriptor.Scope.Operation.WalletCreationID))
	if e != nil {
		return z, e
	}
	if profile := task.Task.Destinations.For(s.role); profile != "" {
		h := b.Hash()
		meta, e := tx.Recovery().Package(ctx, w.Ref, hex.EncodeToString(h[:]))
		if e != nil || meta.Placement.Profile != profile {
			return z, core.ErrScopeMismatch
		}
		placement = meta.Placement.Commitment()
	}
	return wm.CreationMaterial{Placement: placement, Config: v.ConfigID, Backup: b.Hash(), Public: wm.CreationPublic{Root: v.RootPublic, Chain: v.ChainHash, Parties: r.Descriptor.Scope.ParticipantSet}}, nil
}
func (s *MPCCreation) BeginCommit(ctx context.Context, tx storage.TxPorts, r m.Record) error {
	return advanceWallet(ctx, tx, s.ref(r), core.WalletBackupReady, core.WalletCommitting)
}
func (s *MPCCreation) Activate(ctx context.Context, tx storage.TxPorts, r m.Record, facts wm.CreationMaterial) error {
	if s.role == core.RolePolicy {
		if e := s.BeginCommit(ctx, tx, r); e != nil {
			return e
		}
	}
	if e := tx.MPCConfigs().Activate(ctx, r, facts); e != nil {
		return e
	}
	return advanceWallet(ctx, tx, s.ref(r), core.WalletCommitting, core.WalletActive)
}
