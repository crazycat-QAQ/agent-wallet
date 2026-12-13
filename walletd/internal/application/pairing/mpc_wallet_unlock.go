package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Only these public fields are retained for revalidation during the lease.
type mpcUnlockScope struct {
	recovery    bool
	sessions    *Sessions
	ref         core.WalletRef
	config      [32]byte
	pair        string
	binding     core.StateVersion
	owner       identity.SigningKeyID
	version     identity.CredentialVersion
	ownerRecord core.StateVersion
}

func (v mpcUnlockScope) check(c context.Context, tx storage.TxPorts) error {
	owner, err := tx.Identity().GetActiveOwner(c, v.ref.InstanceID)
	if err != nil {
		return err
	}
	if owner.Status != identity.CredentialActive || owner.Key.KeyID != v.owner || owner.Ref.CredentialVersion != v.version || owner.Version != v.ownerRecord {
		return core.ErrAuthorizationDenied
	}
	wallet, err := tx.Wallets().Get(c, v.ref)
	if err != nil {
		return err
	}
	if v.recovery {
		n := &TaskParticipant{s: v.sessions}
		x, op, cfg, e := n.recoveryGeneration(c, tx, v.ref)
		if e != nil {
			return e
		}
		if cfg != v.config || x.Intent.Binding.Version != v.binding || op.Grant.Body.PairingID != v.pair {
			return core.ErrScopeMismatch
		}
		return nil
	}
	if wallet.Mode != core.WalletMPC2of2 || wallet.State != core.WalletActive {
		return core.ErrInvalidTransition
	}
	record, material, err := v.sessions.currentSource(c, tx, v.ref)
	if err != nil {
		return err
	}
	if material.Config != v.config || record.Descriptor.Scope.WalletBindingVersion != v.binding {
		return core.ErrScopeMismatch
	}
	return v.sessions.CheckMPCBinding(c, tx, v.pair, record.Descriptor)
}

func (s *Sessions) unlockMPCWallet(ctx context.Context, lease secret.InstanceUnlockLease, q peering.OwnerRequest) (peering.Result, error) {
	var out peering.Result
	if s.d.MPCWallets == nil || s.d.OpenInput == nil || s.d.PeerCodec == nil {
		return out, core.ErrAuthorizationUnavailable
	}
	ctx = storage.PeerAdmission(ctx)
	cmd := q.Body
	if err := cmd.Validate(); err != nil {
		return out, err
	}
	request := q.Proof.Message.Request
	if cmd.Instance != s.d.Instance || cmd.Environment != s.d.Environment || request.RequestID != string(cmd.OperationID) || request.IdempotencyKey != string(cmd.OperationID) {
		return out, core.ErrScopeMismatch
	}
	hash, err := s.d.PeerCodec.HashPeerCommand(cmd)
	if err != nil {
		return out, err
	}
	ref := core.WalletRef{InstanceID: cmd.Instance, WalletID: cmd.WalletID}
	target := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID}
	principal, err := s.ownerFor(ctx, q.Proof, identity.APIAction(cmd.Action), hash, target)
	if err != nil {
		return out, err
	}
	config, ttl, err := peering.MPCUnlockPayload(cmd.Payload)
	if err != nil {
		return out, err
	}
	pin, err := model.SealedRecipient(cmd.Possession)
	if err != nil || pin.Version != s.d.RecipientVersion {
		return out, core.ErrScopeMismatch
	}
	box := cmd.Possession
	cmd.Possession = nil
	draft, err := s.d.PeerCodec.HashPeerCommand(cmd)
	if err != nil {
		return out, err
	}
	info, err := peering.MPCUnlockInputInfo(draft, s.d.Role, pin)
	if err != nil {
		return out, err
	}

	if lease.Validate() != nil || lease.InstanceID != ref.InstanceID {
		return out, core.ErrInstanceSealed
	}
	scope := mpcUnlockScope{recovery: cmd.Action == peering.RecoveryUnlock, sessions: s, ref: ref, config: config, pair: cmd.PairingID, binding: cmd.Version, owner: principal.KeyID(), version: principal.CredentialVersion(), ownerRecord: principal.CredentialRecordVersion()}
	if err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return scope.check(tx.Context(), tx) }); err != nil {
		return out, err
	}
	execution := identity.ReplayExecution{OperationID: cmd.OperationID, BodyType: principal.BodyType(), BodyHash: hash}
	consume := func(c context.Context) (bool, error) {
		r, err := s.d.Replay.Execute(c, principal, execution, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
			if _, err := s.d.Authenticate.CurrentOwner(c, tx, principal); err != nil {
				return nil, err
			}
			if err := scope.check(c, tx); err != nil {
				return nil, err
			}
			return []byte(`{"state":"UNLOCK_AUTHORIZED"}`), nil
		})
		return !r.Replayed, err
	}
	grant := auth.MPCUnlockGrant{Recovery: scope.recovery, Ref: ref, ConfigID: config, ProofHash: principal.ProofHash(), Duration: ttl, IssueBefore: time.UnixMilli(int64(principal.Expiry())), Check: scope.check, Consume: consume}
	var status secret.LockStatus
	err = s.d.OpenInput(ctx, lease, pin, info, box[36:], func(c context.Context, pw, rk secret.SecretBytes) error {
		if pw.Len() == 0 || rk.Len() != 0 {
			return core.ErrInvalidArgument
		}
		var e error
		status, e = s.d.MPCWallets.UnlockMPCWallet(c, grant, pw)
		if errors.Is(e, core.ErrSecretAuthentication) {
			return core.ErrAuthenticationFailed
		}
		return e
	})
	if err != nil {
		return out, err
	}
	payload, err := json.Marshal(struct {
		Instance core.InstanceID `json:"instance_id"`
		Wallet   core.WalletID   `json:"wallet_id"`
		Config   string          `json:"active_config_id"`
		Expires  int64           `json:"expires_at"`
	}{ref.InstanceID, ref.WalletID, hex.EncodeToString(config[:]), status.ExpiresAt.UnixMilli()})
	if err != nil {
		return out, err
	}
	return peering.Result{State: "WALLET_UNLOCKED", Version: cmd.Version, Hash: hex.EncodeToString(hash[:]), Payload: payload}, nil
}
