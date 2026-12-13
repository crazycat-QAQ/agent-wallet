package keyruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	policyapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// PolicyActivations is the lifecycle wrapper around application/policy's
// transaction engine. It shares the existing store, replay and unique key cache.
// No HTTP endpoint, wallet activation/unlock or signing capability is enabled.
type PolicyActivations struct {
	r          *KeyRuntime
	store      storage.UnitOfWork
	engine     *policyapp.ActivationEngine
	bodies     protocol.PolicyActivationCodec
	codec      protocol.CanonicalCodec
	signatures protocol.IdentitySignatures
	auth       *auth.Authenticators
	authorizer *auth.APIAuthorizer
	replay     *auth.ReplayGuard
}
type policyActivationSource struct{ plan *policyapp.ActivationPlan }

func NewPolicyActivationService(r *KeyRuntime, manifests protocol.PolicyManifestCodec, manifestSignatures protocol.PolicyManifestSignatures, bodies protocol.PolicyActivationCodec) (*PolicyActivations, error) {
	if r == nil || r.identity == nil || r.cache == nil || r.identity.role != core.RoleLocal {
		return nil, core.ErrIdentityUnavailable
	}
	codec, ok := r.identity.codec.(protocol.CanonicalCodec)
	if !ok {
		return nil, core.ErrIdentityUnavailable
	}
	engine, e := policyapp.NewActivationEngine(manifests, manifestSignatures, bodies, codec, r.identity.signatures, policyapp.LocalHDPolicyKeys{}, func() time.Time { return time.Now().UTC() })
	if e != nil {
		return nil, e
	}
	opts := auth.AuthenticationOptions{InstanceID: r.opts.InstanceID, NodeRole: r.identity.role}
	authenticator, e := auth.NewAuthenticators(r.instances.store, codec, r.identity.signatures, opts)
	if e != nil {
		return nil, e
	}
	authorizer, e := auth.NewAPIAuthorizer(r.instances.store, opts)
	if e != nil {
		return nil, e
	}
	replay, e := auth.NewReplayGuard(r.instances.store, opts)
	if e != nil {
		return nil, e
	}
	return &PolicyActivations{r: r, store: r.instances.store, engine: engine, bodies: bodies, codec: codec, signatures: r.identity.signatures, auth: authenticator, authorizer: authorizer, replay: replay}, nil
}

func (s *PolicyActivations) authorize(ctx context.Context, command identity.SignedOwnerCommand, scope policy.Scope, operation core.OperationID, body identity.MessageDigest, action identity.APIAction) (identity.PrincipalContext, error) {
	if command.Validate() != nil || command.Message.Request.RequestID != string(operation) || command.Message.Header.BodyHash != body || command.Message.Header.Environment != scope.Environment {
		return nil, core.ErrAuthenticationFailed
	}
	p, e := s.auth.VerifyOwnerCommand(ctx, command)
	if e != nil {
		return nil, e
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: scope.Wallet.InstanceID, WalletID: scope.Wallet.WalletID}
	if e = s.authorizer.Authorize(ctx, p, action, resource); e != nil {
		return nil, e
	}
	return p, nil
}
func (s *PolicyActivations) verifyCommitted(ctx context.Context, tx storage.TxPorts, r policy.ActivationRecord) error {
	stored, e := tx.Policies().Get(ctx, policy.RecordRef{Wallet: r.Body.Scope.Wallet, Version: r.Result.PolicyVersion})
	if e != nil {
		return e
	}
	if stored.Hash != r.Body.ManifestHash || stored.Head().Scope != r.Body.Scope || stored.RootIdentityHash != r.RootIdentityHash {
		return core.ErrStorageFailure
	}
	current, e := tx.Policies().GetCurrent(ctx, r.Body.Scope.Wallet)
	if e != nil {
		return e
	}
	if current.Ref().Version < r.Result.PolicyVersion || current.RootIdentityHash != r.RootIdentityHash {
		return core.ErrStorageFailure
	}
	latest, e := tx.Identity().GetLatestAgentBinding(ctx, r.Body.Scope.Wallet)
	if e != nil {
		return e
	}
	if !current.Signed.Manifest.Fields().Agent.MatchesCredential(latest) {
		return core.ErrVersionConflict
	}
	currentReceipt, e := tx.Policies().GetActivation(ctx, core.OperationRef{Scope: r.Body.Ref().Scope, OperationID: current.ActivationOperationID})
	if e != nil {
		return e
	}
	if latest.Version != currentReceipt.Result.CredentialRecordVersion {
		return core.ErrVersionConflict
	}
	if e := s.engine.VerifyEvidence(ctx, tx, r); e != nil {
		return e
	}
	if current.ActivationOperationID != r.Body.OperationID {
		currentRef := core.OperationRef{Scope: r.Body.Ref().Scope, OperationID: current.ActivationOperationID}
		if e = s.engine.VerifyEvidence(ctx, tx, currentReceipt); e != nil {
			return e
		}
		value, e := json.Marshal(currentReceipt.Result)
		if e != nil {
			return core.ErrStorageFailure
		}
		if e = auth.VerifyCommittedOwnerOperation(ctx, tx, currentRef, currentReceipt.Request.Authorization, currentReceipt.CommandHash, currentReceipt.ProofHash, value, s.codec, s.signatures); e != nil {
			return e
		}
	}
	result, e := json.Marshal(r.Result)
	if e != nil {
		return core.ErrStorageFailure
	}
	return auth.VerifyCommittedOwnerOperation(ctx, tx, r.Body.Ref(), r.Request.Authorization, r.CommandHash, r.ProofHash, result, s.codec, s.signatures)
}

func (s *PolicyActivations) Activate(ctx context.Context, q policy.ActivationRequest) (policy.ActivationResult, error) {
	return s.activate(ctx, q, nil)
}
func (s *PolicyActivations) ActivateRecorded(ctx context.Context, q policy.ActivationRequest, observer policyapp.ActivationObserver) (policy.ActivationResult, error) {
	if observer == nil {
		return policy.ActivationResult{}, core.ErrInvalidArgument
	}
	return s.activate(ctx, q, observer)
}
func (s *PolicyActivations) activate(ctx context.Context, q policy.ActivationRequest, observer policyapp.ActivationObserver) (result policy.ActivationResult, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrPolicyActivationUncertain
		}
		err = keyServiceError(err)
		if err != nil {
			result = policy.ActivationResult{}
		}
	}()
	if ctx == nil {
		return result, core.ErrInvalidArgument
	}
	if s == nil || s.r == nil || s.engine == nil {
		return result, core.ErrAuthorizationUnavailable
	}
	if err = q.Validate(); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	work, e := s.r.cache.startWork(ctx)
	if e != nil {
		return result, e
	}
	defer s.r.cache.finishWork(work)
	ctx = work.ctx
	body, hash, e := s.engine.RequestBody(q.OperationID, q.Signed, q.Possession)
	if e != nil {
		return result, e
	}
	p, e := s.authorize(ctx, q.Authorization, body.Scope, q.OperationID, hash, identity.ActionPolicyWrite)
	if e != nil {
		return result, e
	}
	var existing policy.ActivationRecord
	err = s.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		existing, e = tx.Policies().GetActivation(tx.Context(), body.Ref())
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		if existing.BodyHash != hash {
			return core.ErrIdempotencyConflict
		}
		if e := s.verifyCommitted(tx.Context(), tx, existing); e != nil {
			return e
		}
		if observer != nil {
			return observer.CheckPolicyActivation(tx.Context(), tx, existing)
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	input := identity.ReplayExecution{OperationID: q.OperationID, BodyType: q.Authorization.Message.Header.BodyType, BodyHash: hash}
	if existing.Body.OperationID != "" {
		out, e := s.replay.Execute(ctx, p, input, func(context.Context, storage.TxPorts, core.OperationRef) ([]byte, error) {
			return nil, core.ErrStorageFailure
		})
		if e != nil {
			return result, e
		}
		want, _ := json.Marshal(existing.Result)
		if !bytes.Equal(out.Operation.Result, want) {
			return result, core.ErrStorageFailure
		}
		var pending *passwordActivation
		err = s.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if _, e := s.auth.CurrentOwner(tx.Context(), tx, p); e != nil {
				return e
			}
			fresh, e := tx.Policies().GetActivation(tx.Context(), body.Ref())
			if e != nil {
				return e
			}
			if fresh.BodyHash != hash || fresh.Result != existing.Result {
				return core.ErrVersionConflict
			}
			if e = s.verifyCommitted(tx.Context(), tx, fresh); e != nil {
				return e
			}
			pending = s.policyBarrier(body.Ref(), hash)
			return nil
		})
		if err != nil {
			return result, err
		}
		if err = s.releasePolicyFreeze(body.Ref(), hash, pending); err != nil {
			return result, err
		}
		return existing.Result, ctx.Err()
	}
	var plan *policyapp.ActivationPlan
	err = s.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := s.auth.FreshOwnerCommand(tx.Context(), tx, p); e != nil {
			return e
		}
		var e error
		plan, e = s.engine.Prepare(tx.Context(), tx, q)
		return e
	})
	if err != nil {
		return result, err
	}
	scoped, e := s.r.cache.startWorkFor(ctx, walletScope(body.Scope.Wallet), true)
	if e != nil {
		return result, e
	}
	defer s.r.cache.finishWork(scoped)
	ctx = scoped.ctx
	var activation *passwordActivation
	writeStarted, finished, uncertain := false, false, false
	if plan.ChangesPolicy() {
		activation, err = s.r.cache.freezeChange(ctx, &passwordActivation{scope: walletScope(body.Scope.Wallet), id: q.OperationID, oldHash: [32]byte(hash), newHash: [32]byte(body.ManifestHash), policy: &policyActivationSource{plan: plan}})
		if activation != nil {
			defer func() {
				s.r.cache.finishChange(activation, uncertain || (!finished && writeStarted) || errors.Is(err, core.ErrCommitUnknown) || errors.Is(err, core.ErrPolicyActivationUncertain))
			}()
		}
		if err != nil {
			return result, err
		}
		err = s.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if e := s.auth.FreshOwnerCommand(tx.Context(), tx, p); e != nil {
				return e
			}
			return s.engine.CheckSource(tx.Context(), tx, plan)
		})
		if err != nil {
			return result, err
		}
		if err = s.r.cache.drainChange(ctx, activation); err != nil {
			return result, err
		}
	}
	var receipt policy.ActivationRecord
	writeStarted = true
	out, e := s.replay.Execute(ctx, p, input, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if _, e := s.auth.CurrentOwner(c, tx, p); e != nil {
			return nil, e
		}
		var e error
		receipt, e = s.engine.Apply(c, tx, plan, p.SigningHash(), p.ProofHash())
		if e != nil {
			return nil, e
		}
		if observer != nil {
			if e = observer.RecordPolicyActivation(c, tx, receipt); e != nil {
				return nil, e
			}
		}
		return json.Marshal(receipt.Result)
	})
	finished = true
	err = e
	if err != nil {
		return result, err
	}
	want, _ := json.Marshal(receipt.Result)
	if receipt.Validate() != nil || !bytes.Equal(out.Operation.Result, want) {
		uncertain = true
		return result, core.ErrPolicyActivationUncertain
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	return receipt.Result, nil
}

func (s *PolicyActivations) policyBarrier(ref core.OperationRef, hash identity.MessageDigest) *passwordActivation {
	c := s.r.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.changes[walletScope(core.WalletRef{InstanceID: ref.Scope.InstanceID, WalletID: ref.Scope.WalletID})]
	if a != nil && a.policy != nil && a.id == ref.OperationID && a.oldHash == [32]byte(hash) {
		return a
	}
	return nil
}
func (s *PolicyActivations) releasePolicyFreeze(ref core.OperationRef, hash identity.MessageDigest, observed *passwordActivation) error {
	c := s.r.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	scope := walletScope(core.WalletRef{InstanceID: ref.Scope.InstanceID, WalletID: ref.Scope.WalletID})
	a := c.changes[scope]
	if a == nil || a.policy == nil || a.id != ref.OperationID || a.oldHash != [32]byte(hash) {
		return nil
	}
	if a != observed {
		return core.ErrVersionConflict
	}
	if !a.uncertain {
		return core.ErrSecretInUse
	}
	delete(c.changes, scope)
	return nil
}

func (s *PolicyActivations) resolveTarget(ctx context.Context, tx storage.TxPorts, b policy.ActivationResolutionBody) (policy.ActivationResolutionResult, *passwordActivation, error) {
	result := policy.ActivationResolutionResult{Target: b.Target(), BodyHash: b.TargetBodyHash}
	key, e := (policyapp.LocalHDPolicyKeys{}).ResolvePolicyKey(ctx, tx, b.Scope.Wallet)
	if e != nil {
		return policy.ActivationResolutionResult{}, nil, e
	}
	if key.Scope != b.Scope {
		return policy.ActivationResolutionResult{}, nil, core.ErrScopeMismatch
	}
	c := s.r.cache
	c.mu.Lock()
	pending := c.changes[walletScope(b.Scope.Wallet)]
	if pending != nil && (pending.policy == nil || pending.id != b.TargetOperationID || pending.oldHash != [32]byte(b.TargetBodyHash) || !pending.uncertain) {
		c.mu.Unlock()
		return policy.ActivationResolutionResult{}, nil, core.ErrSecretInUse
	}
	c.mu.Unlock()
	r, e := tx.Policies().GetActivation(ctx, b.Target())
	if e == nil {
		if r.BodyHash != b.TargetBodyHash {
			return policy.ActivationResolutionResult{}, nil, core.ErrIdempotencyConflict
		}
		if e = s.verifyCommitted(ctx, tx, r); e != nil {
			return policy.ActivationResolutionResult{}, nil, e
		}
		result.Applied = true
		result.Activation = r.Result
		return result, pending, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return policy.ActivationResolutionResult{}, nil, e
	}
	if _, e := tx.Operations().Get(ctx, b.Target()); e == nil {
		return policy.ActivationResolutionResult{}, nil, core.ErrStorageFailure
	} else if !errors.Is(e, core.ErrNotFound) {
		return policy.ActivationResolutionResult{}, nil, e
	}
	if _, e := tx.Policies().GetCurrent(ctx, b.Scope.Wallet); e != nil && !errors.Is(e, core.ErrNotFound) {
		return policy.ActivationResolutionResult{}, nil, e
	}
	if pending != nil {
		if e = s.engine.CheckSource(ctx, tx, pending.policy.plan); e != nil {
			return policy.ActivationResolutionResult{}, nil, e
		}
	}
	return result, pending, ctx.Err()
}

func (s *PolicyActivations) Resolve(ctx context.Context, q policy.ActivationResolutionRequest) (result policy.ActivationResolutionResult, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrPolicyActivationUncertain
		}
		err = keyServiceError(err)
		if err != nil {
			result = policy.ActivationResolutionResult{}
		}
	}()
	if ctx == nil {
		return result, core.ErrInvalidArgument
	}
	if s == nil || s.r == nil {
		return result, core.ErrAuthorizationUnavailable
	}
	if err = q.Body.Validate(); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	work, e := s.r.cache.startWork(ctx)
	if e != nil {
		return result, e
	}
	defer s.r.cache.finishWork(work)
	ctx = work.ctx
	hash, e := s.bodies.HashPolicyActivationResolution(q.Body)
	if e != nil {
		return result, e
	}
	p, e := s.authorize(ctx, q.Authorization, q.Body.Scope, q.Body.OperationID, hash, identity.ActionPolicyActivationResolve)
	if e != nil {
		return result, e
	}
	out, e := s.replay.Execute(ctx, p, identity.ReplayExecution{OperationID: q.Body.OperationID, BodyType: q.Authorization.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		v, _, e := s.resolveTarget(c, tx, q.Body)
		if e != nil {
			return nil, e
		}
		return json.Marshal(v)
	})
	if e != nil {
		return result, e
	}
	if json.Unmarshal(out.Operation.Result, &result) != nil || result.Target != q.Body.Target() || result.BodyHash != q.Body.TargetBodyHash {
		return policy.ActivationResolutionResult{}, core.ErrStorageFailure
	}
	var current policy.ActivationResolutionResult
	var pending *passwordActivation
	err = s.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, e := s.auth.CurrentOwner(tx.Context(), tx, p); e != nil {
			return e
		}
		var e error
		current, pending, e = s.resolveTarget(tx.Context(), tx, q.Body)
		return e
	})
	if err != nil {
		return result, err
	}
	if current != result {
		return result, core.ErrVersionConflict
	}
	if err = s.releasePolicyFreeze(q.Body.Target(), q.Body.TargetBodyHash, pending); err != nil {
		return result, err
	}
	return result, ctx.Err()
}
