package management

import (
	"context"
	policyapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Enrollment/revocation are constrained views of a complete signed policy.write;
// they never manufacture policy authorization from an unsigned Agent key.
func (s *Service) WritePolicy(ctx context.Context, q policy.ActivationRequest, route identity.APIAction) (out policy.ActivationResult, err error) {
	if s == nil || ctx == nil || q.Validate() != nil || route != identity.ActionPolicyWrite && route != identity.ActionAgentEnroll && route != identity.ActionAgentRevoke {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	f := q.Signed.Manifest.Fields()
	if f.Scope.Environment != s.d.Environment || f.Scope.Wallet.InstanceID != s.d.Instance {
		return out, core.ErrScopeMismatch
	}
	p, e := s.d.Auth.VerifyOwnerCommand(ctx, q.Authorization)
	if e != nil {
		return out, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionPolicyWrite, q.Authorization.Message.Header.Resource); e != nil {
		return out, e
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	out, e = s.d.PolicyWriter.ActivateRecorded(ctx, q, policyRecorder{s: s, p: p, ss: ss, route: route})
	// The underlying runtime freeze drains/revokes all wallet grants on changes.
	if e == nil && out.Changed {
		delete(s.wallets, f.Scope.Wallet)
	}
	return out, e
}

type policyRecorder struct {
	s     *Service
	p     identity.PrincipalContext
	ss    sessions
	route identity.APIAction
}

var _ policyapp.ActivationObserver = policyRecorder{}

func (r policyRecorder) checkRoute(v policy.ActivationRecord) error {
	switch r.route {
	case identity.ActionAgentEnroll:
		if v.Result.BindingChange != policy.BindingEnroll && v.Result.BindingChange != policy.BindingReplace {
			return core.ErrInvalidTransition
		}
	case identity.ActionAgentRevoke:
		if v.Result.BindingChange != policy.BindingRevoke {
			return core.ErrInvalidTransition
		}
	}
	return nil
}
func (r policyRecorder) RecordPolicyActivation(ctx context.Context, tx storage.TxPorts, v policy.ActivationRecord) error {
	if e := r.checkRoute(v); e != nil {
		return e
	}
	if _, e := r.s.d.Auth.CurrentOwner(ctx, tx, r.p); e != nil {
		return e
	}
	return r.s.fact(ctx, tx, r.ss, v.Body.Scope.Wallet, model.Event("mgmt-policy-", v.Body.OperationID), audit.PolicyActivated, v.Result.PolicyVersion, [32]byte(v.Body.ManifestHash))
}
func (r policyRecorder) CheckPolicyActivation(ctx context.Context, tx storage.TxPorts, v policy.ActivationRecord) error {
	if e := r.checkRoute(v); e != nil {
		return e
	}
	c := audit.Chain{Environment: v.Body.Scope.Environment, Wallet: v.Body.Scope.Wallet, Actor: core.RoleLocal}
	id := model.Event("mgmt-policy-", v.Body.OperationID)
	e, x := r.s.readFact(ctx, tx, c, id)
	if x != nil {
		return x
	}
	if e.Event.Fact.Kind != audit.PolicyActivated || e.Event.Fact.Version != v.Result.PolicyVersion || e.Event.Fact.StateHash != [32]byte(v.Body.ManifestHash) {
		return core.ErrStorageFailure
	}
	_, x = tx.Journal().Get(ctx, c, e.Event.EventID)
	return x
}
