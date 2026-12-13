package pairing

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) ExportBackup(ctx context.Context, q p.SignedTask, proof identity.SignedOwnerCommand, box []byte) (wm.ConfigBackup, error) {
	var zero wm.ConfigBackup
	ctx = storage.PeerAdmission(ctx)
	s := n.s
	pin, info, hash, e := n.inputScope(q, box, p.ExportInput)
	if e != nil {
		return zero, e
	}
	msg := proof.Message
	expected := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: s.d.Instance, WalletID: q.Task.Wallet.WalletID}
	if proof.Validate() != nil || msg.Header.Resource != expected || msg.Header.Environment != s.d.Environment || msg.Header.BodyType != p.ExportBodyType || msg.Header.BodyHash != p.ExportHash(hash, box) || msg.CommandSequence != 1 || msg.MessageID != msg.Request.RequestID || msg.MessageID != msg.Request.IdempotencyKey || msg.Expiry-msg.IssuedAt > identity.MessageTime(p.MaxPairingLifetimeMillis) {
		return zero, core.ErrAuthenticationFailed
	}
	// Export is a bounded read. The original creation grant may have expired or
	// its signer rotated. The current Owner must explicitly authorize this read.
	if s.d.Keygen == nil {
		return zero, core.ErrAuthorizationUnavailable
	}
	snapshot := func(call context.Context) (expected mpc.BackupIdentity, packet wm.ConfigBackup, err error) {
		err = s.d.Store.WithinTransaction(call, func(tx storage.TxPorts) error {
			c := tx.Context()
			now := identity.MessageTime(s.d.Now().UnixMilli())
			if now < msg.IssuedAt || now >= msg.Expiry {
				return core.ErrAuthenticationExpired
			}
			if e := s.verifyTaskOwner(c, tx, proof); e != nil {
				return e
			}
			row, e := tx.OwnerTasks().Get(c, s.d.Instance, q.Task.ID)
			if e != nil {
				return e
			}
			if row.SignedTask != q || row.SessionID == "" {
				return core.ErrScopeMismatch
			}
			rec, e := tx.MPCSessions().Get(c, row.SessionID)
			if e != nil {
				return e
			}
			if e = s.CheckMPCBinding(c, tx, q.Task.Pair.PairingID, rec.Record.Descriptor); e != nil {
				return e
			}
			expected, packet, e = s.d.Keygen.VerifiedBackup(c, tx, rec.Record)
			return e
		})
		return
	}
	id, packet, e := snapshot(ctx)
	if e != nil {
		return zero, e
	}
	l, e := n.lease(ctx)
	if e != nil {
		return zero, e
	}
	e = s.d.OpenInput(ctx, l, pin, info, box[36:], func(c context.Context, pw, rk secret.SecretBytes) error {
		if pw.Len() != 0 {
			return core.ErrInvalidArgument
		}
		if e := s.d.Keygen.VerifyExport(c, id, packet, rk); e != nil {
			return e
		}
		current, read, e := snapshot(c)
		if e != nil {
			return e
		}
		if current != id || read.Hash() != packet.Hash() {
			return core.ErrVersionConflict
		}
		return nil
	})
	if e != nil {
		return zero, e
	}
	return packet, nil
}
