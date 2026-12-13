package pairing

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type CancellationQuery struct {
	Recovery core.OperationID
	Request  string
	Outcome  evm.BroadcastOutcome `json:",omitempty"`
	Expected string               `json:",omitempty"`
}
type CancellationPayload struct {
	Raw      string `json:"raw_tx"`
	Expected string `json:"tx_hash"`
}

func (n *TaskParticipant) cancellationDelivery(ctx context.Context, q peer.OwnerRequest) (out peer.Result, err error) {

	ctx = storage.PeerAdmission(ctx)
	s := n.s
	b := q.Body
	var v CancellationQuery
	if b.Validate() != nil || b.Instance != s.d.Instance || b.Environment != s.d.Environment || q.Proof.Message.Request.RequestID != string(b.OperationID) || json.Unmarshal(b.Payload, &v) != nil || !core.ValidToken(v.Request, 128) || !v.Recovery.Valid() {
		return out, core.ErrScopeMismatch
	}
	if b.Action == peer.CancelReport {
		switch v.Outcome {
		case evm.BroadcastSubmitted, evm.BroadcastFailed, evm.BroadcastTimedOut:
		default:
			return out, core.ErrInvalidArgument
		}
	} else if v.Outcome != "" || v.Expected != "" {
		return out, core.ErrInvalidArgument
	}
	hash, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return out, e
	}
	ref := core.WalletRef{InstanceID: b.Instance, WalletID: b.WalletID}
	owner, e := s.ownerFor(ctx, q.Proof, identity.APIAction(b.Action), hash, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Instance, WalletID: b.WalletID})
	if e != nil {
		return out, e
	}
	var entry job.JobRef
	var group quota.Slot
	var pending string
	check := func(c context.Context, tx storage.TxPorts) error {
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, owner); e != nil {
			return e
		}
		x, op, cfg, e := n.recoveryGeneration(c, tx, ref)
		if e != nil {
			return e
		}
		if x.Intent.Freeze.ID != v.Recovery || op.Grant.Body.PairingID != b.PairingID || b.Version != x.Intent.Binding.Version {
			return core.ErrScopeMismatch
		}
		item, e := tx.DeviceRecovery().Cancellation(c, ref, v.Request)
		if e != nil {
			return e
		}
		if item.Batch.Config != cfg || item.Batch.Recovery != v.Recovery {
			return core.ErrScopeMismatch
		}
		if s.d.Role == core.RolePolicy {
			entry = job.JobRef{Wallet: ref, Environment: b.Environment, RequestID: v.Request}
			row, e := tx.Quota().Get(c, entry)
			if e != nil {
				return e
			}
			group = row.Slot
		} else if b.Action == peer.CancelPayload {
			_, e := tx.MPCSessions().Commitment(c, ref, v.Request)
			if e == nil {
				return nil
			}
			if !errors.Is(e, core.ErrNotFound) {
				return e
			}
			d, g, e := n.rebuiltSign(c, tx, v.Request)
			if e != nil {
				return e
			}
			if _, e = n.checkedCancelPlan(item, g); e != nil {
				return e
			}
			if decision, x := tx.Peering().Get(c, s.d.Instance, peer.QuotaDecision, v.Request); x == nil {
				if decision.Body.State != "RELEASED" && decision.Body.State != "SETTLED" {
					return core.ErrStorageFailure
				}
				pending = "RESULT_UNAVAILABLE"
				return nil
			} else if !errors.Is(x, core.ErrNotFound) {
				return x
			}
			row, e := tx.MPCSessions().Get(c, d.Scope.SessionID)
			if e != nil && !errors.Is(e, core.ErrNotFound) {
				return e
			}
			if e == nil && row.Record.Descriptor != d {
				return core.ErrScopeMismatch
			}
			pending = cancellationPhase(row.Record.State, item.Batch.Expiry, identity.MessageTime(s.d.Now().UnixMilli()))
		}
		return nil
	}
	if e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return check(tx.Context(), tx) }); e != nil {
		return out, e
	}
	if pending != "" {
		return peer.Result{State: pending, Hash: v.Request}, nil
	}
	if b.Action == peer.CancelReconcile {
		if s.d.Role != core.RolePolicy || s.d.RecoveryEvidence == nil {
			return out, core.ErrAuthorizationDenied
		}
		var refs []job.JobRef
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			c := tx.Context()
			snap, e := verifiedQuota(c, tx, quota.ScopeOf(entry))
			if e != nil {
				return e
			}
			for _, v := range snap.Entries {
				if v.Slot.Account == group.Account && v.Slot.Nonce == group.Nonce && (v.State == quota.Reserved || v.State == quota.Exposed) {
					refs = append(refs, v.Ref)
				}
			}
			return nil
		})
		if e != nil {
			return out, e
		}

		for _, ref := range refs {
			var selection chain.Selection
			e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				v, e := tx.Quota().Get(tx.Context(), ref)
				selection = v.Plan.Binding.Selection
				return e
			})
			if e != nil {
				return out, e
			}
			verifier, close, e := s.d.RecoveryEvidence(ctx, selection)
			if e != nil {
				return out, e
			}
			e = n.ReconcilePolicyQuota(ctx, ref, map[chain.Selection]ports.ChainEvidenceVerifier{selection: verifier})
			close()
			if e != nil && !errors.Is(e, core.ErrAuthorizationUnavailable) {
				return out, e
			}
		}
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			c := tx.Context()
			if e := check(c, tx); e != nil {
				return e
			}
			snap, e := verifiedQuota(c, tx, quota.ScopeOf(entry))
			if e != nil {
				return e
			}
			out = peer.Result{State: "FINALIZED", Version: snap.Head.Version}
			for _, v := range snap.Entries {
				if v.Slot.Account != group.Account || v.Slot.Nonce != group.Nonce {
					continue
				}
				if v.State == quota.Reserved || v.State == quota.Exposed {
					out.State = "RECOVERY_PENDING"
					continue
				}
				if v.State == quota.Settled && !v.Settlement.Superseded {
					rec, e := tx.Quota().MPCResolution(c, v.Ref)
					if e != nil {
						return e
					}
					out.Payload, e = json.Marshal(rec)
					if e != nil {
						return e
					}
					out.Hash = v.Ref.RequestID
				}
			}
			if out.State == "FINALIZED" && out.Hash == "" {
				return core.ErrStorageFailure
			}
			return nil
		})
		return out, e
	}
	if s.d.Role != core.RoleLocal {
		return out, core.ErrAuthorizationDenied
	}
	payload, e := n.SignedPayload(ctx, ref, v.Request)
	if e != nil {
		return out, e
	}
	expected, e := payload.ExpectedTxHash().Hex()
	if e != nil {
		return out, e
	}
	if b.Action == peer.CancelPayload {
		raw, e := payload.RawSignedHex()
		if e != nil {
			return out, e
		}
		data, e := json.Marshal(CancellationPayload{raw, expected})
		return peer.Result{State: "SIGNED", Hash: expected, Payload: data}, e
	}
	if b.Action != peer.CancelReport || v.Expected != expected {
		return out, core.ErrScopeMismatch
	}
	// The Owner replay record persists the observation. No exposure or nonce is changed.
	result, e := s.d.Replay.Execute(ctx, owner, identity.ReplayExecution{OperationID: b.OperationID, BodyType: q.Proof.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := check(c, tx); e != nil {
			return nil, e
		}
		return json.Marshal(v)
	})
	if e != nil {
		return out, e
	}
	return peer.Result{State: "BROADCAST_REPORTED", Hash: expected, Payload: result.Operation.Result}, nil
}
