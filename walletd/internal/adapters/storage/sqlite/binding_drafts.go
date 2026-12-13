//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
)

func (r *managementRepository) BindingDraft(ctx context.Context, instance core.InstanceID, application string) (d m.BindingDraft, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var id []byte
		e := tx.QueryRowContext(ctx, "SELECT key_id,body,proof FROM agent_binding_drafts WHERE instance_id=? AND application_id=?", instance, application).Scan(&id, &d.Body, &d.Proof)
		if errors.Is(e, sql.ErrNoRows) {
			return core.ErrNotFound
		}
		if e == nil {
			if len(id) != 32 {
				return core.ErrStorageFailure
			}
			copy(d.KeyID[:], id)
		}
		return e
	})
	return
}
func (r *managementRepository) InsertBindingDraft(ctx context.Context, ref core.WalletRef, application string, d m.BindingDraft) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		codec, e := canonicalcbor.NewManagementCodec()
		if e != nil {
			return e
		}
		q, e := codec.DecodeBindingApplication(d.Body, true)
		if e != nil {
			return e
		}
		if q.Instance != ref.InstanceID || q.Wallet != ref.WalletID || q.Application != application || identity.IdentityKeyID(identity.IdentityPublicKey(q.Public)) != d.KeyID || len(d.Proof) != 0 {
			return core.ErrScopeMismatch
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO agent_binding_drafts(instance_id,wallet_id,application_id,key_id,body) VALUES(?,?,?,?,?)", ref.InstanceID, ref.WalletID, application, d.KeyID[:], d.Body)
		return e
	})
}
func (r *managementRepository) SetBindingProof(ctx context.Context, instance core.InstanceID, application string, signed identity.SignedAgentRequest) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		codec, e := canonicalcbor.New()
		if e != nil {
			return e
		}
		proof, e := codec.EncodeSignedAgentRequest(signed)
		if e != nil {
			return e
		}
		if signed.Message.Header.BodyType != "agent.binding.v1" {
			return core.ErrScopeMismatch
		}
		res, e := tx.ExecContext(ctx, "UPDATE agent_binding_drafts SET proof=? WHERE instance_id=? AND application_id=?", proof, instance, application)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if n != 1 {
			return core.ErrNotFound
		}
		return e
	})
}
