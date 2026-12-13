package transaction

import (
	"context"
	"encoding/json"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	codecs "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type EVMAbortDependencies struct {
	Store     storage.UnitOfWork
	Agent     auth.AgentAuthenticator
	Owner     auth.OwnerAuthenticator
	Authorize auth.APIAuthorizer
	Replay    auth.ReplayGuard
	Codec     codecs.AbortCodec
	Now       func() time.Time
}
type EVMAborter struct{ d EVMAbortDependencies }

func NewEVMAborter(d EVMAbortDependencies) (*EVMAborter, error) {
	if d.Store == nil || d.Agent == nil || d.Owner == nil || d.Authorize == nil || d.Replay == nil || d.Codec == nil || d.Now == nil {
		return nil, core.ErrInvalidArgument
	}
	return &EVMAborter{d}, nil
}

// Abort is explicit signed cancellation/expiry cleanup. No signer, network call,
// background authority or chain broadcast is available through this service.
type AbortAudit interface {
	RecordRelease(context.Context, storage.TxPorts, evm.NonceReleaseCheckpoint) error
}

func (s *EVMAborter) Abort(ctx context.Context, q evm.AbortRequest) (evm.NonceReleaseCheckpoint, error) {
	return s.abort(ctx, q, nil)
}

// Internal composition only; current reservations require same-UOW audit.
func (s *EVMAborter) AbortWithAudit(ctx context.Context, q evm.AbortRequest, audit AbortAudit) (evm.NonceReleaseCheckpoint, error) {
	return s.abort(ctx, q, audit)
}
func (s *EVMAborter) abort(ctx context.Context, q evm.AbortRequest, recorder AbortAudit) (out evm.NonceReleaseCheckpoint, err error) {
	defer func() {
		if err != nil {
			out = evm.NonceReleaseCheckpoint{}
		}
	}()
	if s == nil || ctx == nil || q.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	// Own a detached envelope; callers cannot mutate pointers during the UOW.
	if q.Agent != nil {
		proof := *q.Agent
		q.Agent = &proof
	}
	if q.Owner != nil {
		proof := *q.Owner
		q.Owner = &proof
	}
	hash, e := s.d.Codec.HashAbort(q.Body)
	if e != nil {
		return out, e
	}
	var principal identity.PrincipalContext
	var h identity.MessageHeader
	action := identity.ActionTransactionCancel
	if q.Agent != nil {
		h = q.Agent.Message.Header
		principal, e = s.d.Agent.VerifyAgentRequest(ctx, *q.Agent)
	} else {
		h = q.Owner.Message.Header
		action = identity.ActionTransactionAbort
		principal, e = s.d.Owner.VerifyOwnerCommand(ctx, *q.Owner)
	}
	if e != nil {
		return out, e
	}
	rule, _ := action.Permission()
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: q.Body.Ref.Wallet.InstanceID, WalletID: q.Body.Ref.Wallet.WalletID}
	if principal == nil || h.Environment != q.Body.Ref.Environment || h.Resource != resource || h.BodyHash != hash || h.BodyType != rule.BodyType || principal.BodyHash() != hash || principal.BodyType() != rule.BodyType || principal.Resource() != resource {
		return out, core.ErrAuthenticationFailed
	}
	if e = s.d.Authorize.Authorize(ctx, principal, action, resource); e != nil {
		return out, e
	}
	id, e := newPrepareID()
	if e != nil {
		return out, e
	}
	result, e := s.d.Replay.Execute(ctx, principal, identity.ReplayExecution{OperationID: core.OperationID("abort-" + id), BodyType: rule.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		w, e := tx.Wallets().Get(c, q.Body.Ref.Wallet)
		if e != nil {
			return nil, e
		}
		if w.Mode == core.WalletLocalHD {
			_, quotaError := tx.Quota().Get(c, q.Body.Ref)
			if quotaError != nil && !errors.Is(quotaError, core.ErrNotFound) {
				return nil, quotaError
			}
			if quotaError == nil && recorder == nil {
				return nil, core.ErrAuthorizationUnavailable
			}
		}
		checkpoint, e := tx.Transactions().Abort(c, q, op, s.d.Now())
		if e != nil {
			return nil, e
		}
		if recorder != nil {
			if e = recorder.RecordRelease(c, tx, checkpoint); e != nil {
				return nil, e
			}
		}
		return json.Marshal(checkpoint)
	})
	if e != nil {
		return out, e
	}
	if json.Unmarshal(result.Operation.Result, &out) != nil || out.Validate() != nil || out.Lease.Wallet != q.Body.Ref.Wallet || out.Lease.RequestID != q.Body.Ref.RequestID || out.Generation != q.Body.Generation || out.JobVersion != q.Body.JobVersion+1 {
		return evm.NonceReleaseCheckpoint{}, core.ErrStorageFailure
	}
	// Reread current state after known COMMIT, also on Replay's no-effect path.
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		stored, e := tx.Transactions().GetAbort(tx.Context(), q.Body.Ref)
		if e != nil {
			return e
		}
		if stored != out {
			return core.ErrStorageFailure
		}
		current, e := tx.Transactions().GetJob(tx.Context(), q.Body.Ref)
		if e != nil {
			return e
		}
		if current.Version != out.JobVersion || current.Plan.Hash != q.Body.PlanHash || !current.UpdatedAt.Equal(out.ReleasedAt) {
			return core.ErrStorageFailure
		}
		want := "CANCELLED"
		if q.Body.Reason == evm.AbortExpire {
			want = "EXPIRED"
		}
		if string(current.State) != want {
			return core.ErrStorageFailure
		}
		if principal.PrincipalType() == identity.PrincipalAgent && (principal.PrincipalID() != current.Agent.Credential.AgentID || principal.CredentialVersion() != current.Agent.Credential.CredentialVersion || principal.BindingVersion() != current.Agent.BindingVersion || principal.KeyID() != current.Agent.KeyID) {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if e != nil {
		return evm.NonceReleaseCheckpoint{}, e
	}
	if e = s.d.Authorize.Authorize(ctx, principal, action, resource); e != nil {
		return evm.NonceReleaseCheckpoint{}, e
	}
	return out, nil
}
