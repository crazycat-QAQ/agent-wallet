package pairing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strconv"
	"strings"
)

func deliveryCursor(b p.Command, pos int64) string {
	n := strconv.FormatInt(pos, 10)
	h := sha256.Sum256([]byte(strings.Join([]string{"walletd/delivery-cursor/v1", b.Environment, string(b.Instance), string(b.WalletID), b.PairingID, n}, "\x00")))
	return n + "." + hex.EncodeToString(h[:])
}
func (s *Sessions) listDeliveries(ctx context.Context, q p.OwnerRequest) (out p.Result, err error) {
	b := q.Body
	if b.Validate() != nil || b.Instance != s.d.Instance || b.Environment != s.d.Environment || q.Proof.Message.Request.RequestID != string(b.OperationID) {
		return out, core.ErrScopeMismatch
	}
	cursor := string(b.Payload)
	var after int64
	if cursor != "" {
		n, _, _ := strings.Cut(cursor, ".")
		after, err = strconv.ParseInt(n, 10, 64)
		if err != nil || after <= 0 || cursor != deliveryCursor(b, after) {
			return out, core.ErrScopeMismatch
		}
	}
	h, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return out, e
	}
	pr, e := s.ownerFor(ctx, q.Proof, identity.APIAction(b.Action), h, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Instance, WalletID: b.WalletID})
	if e != nil {
		return out, e
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, pr); e != nil {
			return e
		}
		_, w, e := s.activeWallet(c, tx, b.PairingID, b.WalletID)
		if e != nil {
			return e
		}
		if w.Binding.Version != b.Version {
			return core.ErrScopeMismatch
		}
		id, e := tx.InstanceIdentity().GetIdentity(c, s.d.Instance)
		if e != nil {
			return e
		}
		rows, e := tx.Outbox().ReceivedPage(c, core.WalletRef{InstanceID: b.Instance, WalletID: b.WalletID}, after, 16)
		if e != nil {
			return e
		}
		items := make([]map[string]any, 0, len(rows))
		next := cursor
		for _, r := range rows {
			next = deliveryCursor(b, r.ID)
			raw, e := s.d.AuditCodec.EncodeSignedAudit(r.Envelope.Signed)
			if e != nil {
				return e
			}
			items = append(items, map[string]any{"encoded": raw, "audit_key": r.Envelope.AuditKey[:], "destination": r.Destination})
		}
		raw, e := json.Marshal(map[string]any{"source_audit_key": hex.EncodeToString(id.AuditPublicKey[:]), "previous": cursor, "next": next, "items": items})
		if e != nil {
			return e
		}
		out = p.Result{State: "DELIVERED_PAGE", Version: b.Version, Hash: string(b.OperationID), Payload: raw}
		return nil
	})
	return
}
