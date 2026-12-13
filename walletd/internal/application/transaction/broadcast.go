package transaction

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type EVMBroadcastDependencies struct {
	Store        storage.UnitOfWork
	Authenticate auth.AgentAuthenticator
	Authorize    auth.APIAuthorizer
	Replay       auth.ReplayGuard
	Codec        ports.BroadcastReportCodec
	Now          func() time.Time
}
type EVMBroadcastReporter struct {
	d      EVMBroadcastDependencies
	serial chan struct{}
}

func NewEVMBroadcastReporter(d EVMBroadcastDependencies) (*EVMBroadcastReporter, error) {
	if d.Store == nil || d.Authenticate == nil || d.Authorize == nil || d.Replay == nil || d.Codec == nil || d.Now == nil {
		return nil, core.ErrInvalidArgument
	}
	return &EVMBroadcastReporter{d, make(chan struct{}, 1)}, nil
}
func (s *EVMBroadcastReporter) check(ctx context.Context, tx storage.TxPorts, q evm.BroadcastRequest, p identity.PrincipalContext) error {
	j, e := tx.Transactions().GetJob(ctx, q.Body.Ref)
	if errors.Is(e, core.ErrNotFound) {
		r, x := tx.Replacements().Get(ctx, q.Body.Ref)
		if x != nil {
			return x
		}
		if r.Request.Proof.Agent == nil {
			return core.ErrScopeMismatch
		}
		h := r.Request.Proof.Header()
		if r.Plan.Header().Binding.BackendID == wallet.MPCBackendID {
			cp, e := tx.MPCSessions().Commitment(ctx, r.Ref.Wallet, r.Ref.RequestID)
			if e != nil {
				return e
			}
			if r.State != variant.Exposed || p.PrincipalID() != r.Request.Proof.Agent.Message.AgentID || p.KeyID() != h.KeyID || core.StateVersion(p.CredentialVersion()) != h.CredentialVersion || cp.PlanHash != r.PlanHash || r.PlanHash != q.Body.PlanHash || r.Slot.Generation != q.Body.Generation || signing.MPCAttemptID(r.Ref.RequestID) != q.Body.SigningAttemptID {
				return core.ErrScopeMismatch
			}
			return nil
		}
		agent, x := tx.Identity().GetAgent(ctx, identity.AgentCredentialRef{Wallet: q.Body.Ref.Wallet, AgentID: r.Request.Proof.Agent.Message.AgentID, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)})
		if x != nil {
			return x
		}
		if p.PrincipalType() != identity.PrincipalAgent || p.PrincipalID() != agent.Ref.AgentID || p.CredentialVersion() != agent.Ref.CredentialVersion || p.BindingVersion() != agent.BindingVersion || p.KeyID() != agent.Key.KeyID {
			return core.ErrScopeMismatch
		}
		cert, x := tx.Replacements().Certificate(ctx, r.Ref, "EXPOSURE")
		if x != nil {
			return x
		}
		if cert.Body.Reservation.Plan.Hash != q.Body.PlanHash || cert.Body.AttemptID != q.Body.SigningAttemptID || cert.Body.Reservation.Slot.Generation != q.Body.Generation {
			return core.ErrScopeMismatch
		}
		return nil
	}
	if e != nil {
		return e
	}
	if p.PrincipalType() != identity.PrincipalAgent || p.PrincipalID() != j.Agent.Credential.AgentID || p.CredentialVersion() != j.Agent.Credential.CredentialVersion || p.BindingVersion() != j.Agent.BindingVersion || p.KeyID() != j.Agent.KeyID {
		return core.ErrScopeMismatch
	}
	if j.Binding.BackendID == wallet.MPCBackendID {
		cp, e := tx.MPCSessions().Commitment(ctx, j.Ref.Wallet, j.Ref.RequestID)
		if e != nil {
			return e
		}
		lease, e := tx.Nonces().Get(ctx, evm.NonceLeaseRef{Wallet: j.Ref.Wallet, RequestID: j.Ref.RequestID})
		if e != nil {
			return e
		}
		if j.State != job.Signed || j.Plan.Hash != q.Body.PlanHash || cp.PlanHash != [32]byte(j.Plan.Hash) || cp.SignatureHash != j.Result.Hash || q.Body.Generation != lease.Generation || q.Body.SigningAttemptID != j.Attempt.ID {
			return core.ErrScopeMismatch
		}
		return nil
	}
	g, e := tx.Quota().Exposure(ctx, q.Body.Ref)
	if e != nil {
		return e
	}
	r := g.Exposure.Receipt
	if r.Request.PlanHash != q.Body.PlanHash || r.Request.SigningAttemptID != q.Body.SigningAttemptID || r.Reservation.Slot.Generation != q.Body.Generation {
		return core.ErrScopeMismatch
	}
	return nil
}

// A report is authenticated testimony, never authority to release risk or nonce.
// There is no signer, RPC, Quota write or Job transition in this service.
type BroadcastRecorder interface {
	RecordBroadcast(context.Context, storage.TxPorts, evm.BroadcastObservation) error
}

func (s *EVMBroadcastReporter) Report(ctx context.Context, q evm.BroadcastRequest) (evm.BroadcastReceipt, error) {
	return s.report(ctx, q, nil)
}
func (s *EVMBroadcastReporter) ReportRecorded(ctx context.Context, q evm.BroadcastRequest, r BroadcastRecorder) (evm.BroadcastReceipt, error) {
	if r == nil {
		return evm.BroadcastReceipt{}, core.ErrInvalidArgument
	}
	return s.report(ctx, q, r)
}
func (s *EVMBroadcastReporter) report(ctx context.Context, q evm.BroadcastRequest, recorder BroadcastRecorder) (out evm.BroadcastReceipt, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = evm.BroadcastReceipt{}
		}
	}()
	if s == nil || ctx == nil || q.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	q.Body = q.Body.Clone()
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return out, ctx.Err()
	}
	hash, e := s.d.Codec.HashBroadcastReport(q.Body)
	if e != nil {
		return out, e
	}
	h := q.Proof.Message.Header
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: q.Body.Ref.Wallet.InstanceID, WalletID: q.Body.Ref.Wallet.WalletID}
	if h.BodyType != evm.BroadcastReportBodyType || h.BodyHash != identity.MessageDigest(hash) || h.Environment != q.Body.Ref.Environment || h.Resource != resource {
		return out, core.ErrAuthenticationFailed
	}
	p, e := s.d.Authenticate.VerifyAgentRequest(ctx, q.Proof)
	if e != nil {
		return out, e
	}
	if p == nil || p.BodyHash() != identity.MessageDigest(hash) || p.BodyType() != evm.BroadcastReportBodyType || p.Resource() != resource {
		return out, core.ErrAuthenticationFailed
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionTransactionReportBroadcast, resource); e != nil {
		return out, e
	}
	if e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return s.check(tx.Context(), tx, q, p) }); e != nil {
		return out, e
	}
	id, e := newPrepareID()
	if e != nil {
		return out, e
	}
	result, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: core.OperationID("broadcast-" + id), BodyType: evm.BroadcastReportBodyType, BodyHash: identity.MessageDigest(hash)}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		if e := s.check(c, tx, q, p); e != nil {
			return nil, e
		}
		obs, e := tx.Observations().Report(c, q, op, s.d.Now())
		if e != nil {
			return nil, e
		}
		if recorder != nil {
			if e = recorder.RecordBroadcast(c, tx, obs); e != nil {
				return nil, e
			}
		}
		return json.Marshal(obs.Receipt)
	})
	if e != nil {
		return out, e
	}
	if json.Unmarshal(result.Operation.Result, &out) != nil || out.Validate() != nil || out.Ref != q.Body.Ref || out.ReportID != q.Body.ReportID || out.BodyHash != hash {
		return evm.BroadcastReceipt{}, core.ErrStorageFailure
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := s.check(tx.Context(), tx, q, p); e != nil {
			return e
		}
		saved, e := tx.Observations().GetReport(tx.Context(), q.Body.Ref, q.Body.ReportID)
		if e != nil {
			return e
		}
		raw, e := json.Marshal(saved.Receipt)
		if e != nil || !bytes.Equal(raw, result.Operation.Result) {
			return core.ErrStorageFailure
		}
		return nil
	})
	if e != nil {
		return evm.BroadcastReceipt{}, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionTransactionReportBroadcast, resource); e != nil {
		return evm.BroadcastReceipt{}, e
	}
	return out, nil
}
