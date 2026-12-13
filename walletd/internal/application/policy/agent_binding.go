package policy

import (
	"context"
	"errors"
	"time"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// BindingAuthority comes from the activation orchestrator's trusted policy/root
// lookup, never an uploaded checkpoint. Current is the exact stored Manifest
// committed by Head (possibly expired or signed by a historical Owner). For a
// confirmed empty history it is zero. KeyRef ownership is resolved by that
// orchestrator; this participant owns only the identity part of activation.
type BindingAuthority struct {
	Head    model.Head
	Current model.Manifest
}

type BindingRequest struct {
	Signed     model.SignedManifest
	Possession identity.SignedAgentRequest
}

type bindingSource struct {
	parent  storage.InstanceMetadata
	wallet  storage.WalletMetadata
	owner   identity.OwnerCredential
	history model.BindingHistory
}

func (s bindingSource) equal(other bindingSource) bool {
	return s.parent == other.parent && s.wallet == other.wallet && s.owner == other.owner && s.history.Equal(other.history)
}

// BindingPreparation is private, immutable evidence for one source snapshot.
// It is not durable authority and cannot bypass Apply's fresh revalidation.
type BindingPreparation struct {
	manager   *AgentBindings
	authority BindingAuthority
	request   BindingRequest
	source    bindingSource
	change    model.AgentBindingChange
	hash      model.ManifestHash
}

func (p *BindingPreparation) Kind() model.BindingChangeKind {
	if p == nil {
		return ""
	}
	return p.change.Kind()
}
func (p *BindingPreparation) ManifestHash() model.ManifestHash {
	if p == nil {
		return model.ManifestHash{}
	}
	return p.hash
}
func (p *BindingPreparation) Target() model.AgentBinding {
	if p == nil {
		return model.AgentBinding{}
	}
	return p.change.Target()
}
func (p *BindingPreparation) CheckRotationBody(body identity.AgentRotationBody) error {
	if p == nil {
		return core.ErrInvalidArgument
	}
	return p.change.CheckRotationBody(body)
}
func (*BindingPreparation) MarshalJSON() ([]byte, error)   { return nil, core.ErrPrincipalEncoding }
func (*BindingPreparation) MarshalText() ([]byte, error)   { return nil, core.ErrPrincipalEncoding }
func (*BindingPreparation) MarshalBinary() ([]byte, error) { return nil, core.ErrPrincipalEncoding }
func (*BindingPreparation) GobEncode() ([]byte, error)     { return nil, core.ErrPrincipalEncoding }

// BindingEffect describes provisional writes, not a committed result. Never
// release a response or signing permission until the outer activation commits.
type BindingEffect struct {
	Kind         model.BindingChangeKind
	ManifestHash model.ManifestHash
	Credential   identity.AgentCredential
}

type AgentBindings struct {
	manifests  protocol.PolicyManifestCodec
	verifier   *ManifestVerifier
	signatures protocol.IdentitySignatures
	now        func() time.Time
}

func NewAgentBindings(codec protocol.PolicyManifestCodec, manifestSignatures protocol.PolicyManifestSignatures, signatures protocol.IdentitySignatures, now func() time.Time) (*AgentBindings, error) {
	if nilDependency(signatures) {
		return nil, core.ErrInvalidArgument
	}
	verifier, err := NewManifestVerifier(codec, manifestSignatures, now)
	if err != nil {
		return nil, err
	}
	return &AgentBindings{manifests: codec, verifier: verifier, signatures: signatures, now: now}, nil
}

func bindingError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	var code core.ErrorCode
	if errors.As(err, &code) && code.Valid() {
		return code
	}
	return core.ErrAuthorizationUnavailable
}

func (s *AgentBindings) ready(ctx context.Context, tx ports.TxPorts) error {
	if s == nil || s.verifier == nil || s.now == nil {
		return core.ErrAuthorizationUnavailable
	}
	if ctx == nil || nilDependency(tx) || tx.Context() == nil {
		return core.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return tx.Context().Err()
}

func (s *AgentBindings) checkAuthority(a BindingAuthority) error {
	if a.Head.Validate() != nil {
		return core.ErrAuthorizationUnavailable
	}
	if a.Head.Version == 0 {
		if a.Current.Validate() == nil {
			return core.ErrVersionConflict
		}
		return nil
	}
	if a.Current.Validate() != nil {
		return core.ErrAuthorizationUnavailable
	}
	f := a.Current.Fields()
	h, err := s.manifests.HashManifest(a.Current)
	if err != nil {
		return core.ErrAuthorizationUnavailable
	}
	if f.Scope != a.Head.Scope || f.PolicyVersion != a.Head.Version || h != a.Head.Hash {
		return core.ErrVersionConflict
	}
	return nil
}

func optionalCredential(value identity.AgentCredential, err error) (*identity.AgentCredential, error) {
	if errors.Is(err, core.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if value.Validate() != nil {
		return nil, core.ErrStorageFailure
	}
	copy := value.Clone()
	return &copy, nil
}

func readBindingSource(ctx context.Context, tx ports.TxPorts, scope model.Scope, target model.AgentBinding) (bindingSource, error) {
	var src bindingSource
	var err error
	src.parent, err = tx.Instances().Get(ctx, scope.Wallet.InstanceID)
	if err != nil {
		return bindingSource{}, err
	}
	if src.parent.Validate() != nil || src.parent.State != core.InstanceInitialized || src.parent.ID != scope.Wallet.InstanceID || src.parent.Environment != scope.Environment {
		return bindingSource{}, core.ErrAuthorizationDenied
	}
	src.wallet, err = tx.Wallets().Get(ctx, scope.Wallet)
	if err != nil {
		return bindingSource{}, err
	}
	if src.wallet.ValidateForInstance(src.parent) != nil || src.wallet.Ref != scope.Wallet || src.wallet.State != core.WalletLocked && src.wallet.State != core.WalletActive {
		return bindingSource{}, core.ErrInvalidTransition
	}
	src.owner, err = tx.Identity().GetActiveOwner(ctx, scope.Wallet.InstanceID)
	if err != nil {
		return bindingSource{}, err
	}
	if src.owner.Validate() != nil || src.owner.Ref.InstanceID != scope.Wallet.InstanceID || src.owner.Status != identity.CredentialActive || uint64(src.owner.Ref.CredentialVersion) != src.parent.OwnerPublicKeyVersion {
		return bindingSource{}, core.ErrAuthorizationDenied
	}
	h := model.BindingHistoryFields{Wallet: scope.Wallet, TargetAgentID: target.AgentID, TargetKeyID: target.Key.KeyID}
	h.LatestBinding, err = optionalCredential(tx.Identity().GetLatestAgentBinding(ctx, scope.Wallet))
	if err != nil {
		return bindingSource{}, err
	}
	h.Active, err = optionalCredential(tx.Identity().GetActiveAgent(ctx, scope.Wallet))
	if err != nil {
		return bindingSource{}, err
	}
	h.TargetLatest, err = optionalCredential(tx.Identity().GetLatestAgent(ctx, scope.Wallet, target.AgentID))
	if err != nil {
		return bindingSource{}, err
	}
	h.TargetKeyUse, err = optionalCredential(tx.Identity().GetLatestAgentForKey(ctx, scope.Wallet, target.AgentID, target.Key))
	if err != nil {
		return bindingSource{}, err
	}
	src.history, err = model.NewBindingHistory(h)
	if err != nil {
		return bindingSource{}, core.ErrStorageFailure
	}
	if err = ctx.Err(); err != nil {
		return bindingSource{}, err
	}
	return src, nil
}

func (s *AgentBindings) verifyPossession(ctx context.Context, q BindingRequest, hash model.ManifestHash, required bool, allowRetry bool) error {
	if !required {
		if q.Possession == (identity.SignedAgentRequest{}) {
			return ctx.Err()
		}
		if !allowRetry {
			return core.ErrInvalidArgument
		}
	}
	p := q.Possession
	if p.Validate() != nil {
		return core.ErrAuthorizationDenied
	}
	expected, err := model.AgentBindingProofMessage(q.Signed.Manifest, hash, p.Message.Replay.IssuedAt, p.Message.Replay.Expiry)
	if err != nil || p.Message != expected {
		return core.ErrAuthorizationDenied
	}
	now := s.now()
	if !core.ValidTime(now) || now.UnixMilli() <= 0 {
		return core.ErrAuthorizationUnavailable
	}
	ms := identity.MessageTime(now.UnixMilli())
	if ms < p.Message.Replay.IssuedAt || ms >= p.Message.Replay.Expiry {
		return core.ErrAuthorizationDenied
	}
	if err = s.signatures.VerifyAgentRequest(ctx, q.Signed.Manifest.Fields().Agent.Key.PublicKey, p); err != nil {
		return bindingError(ctx, err)
	}
	after := s.now()
	if !core.ValidTime(after) || after.Before(now) {
		return core.ErrAuthorizationUnavailable
	}
	if identity.MessageTime(after.UnixMilli()) >= p.Message.Replay.Expiry {
		return core.ErrAuthorizationDenied
	}
	return ctx.Err()
}

// Prepare only reads the caller's transaction. The source must already be
// logically LOCKED for a credential change; policy-only updates may be ACTIVE.
func (s *AgentBindings) Prepare(ctx context.Context, tx ports.TxPorts, a BindingAuthority, q BindingRequest) (result *BindingPreparation, err error) {
	return s.prepare(ctx, tx, a, q, true)
}

// Activation preflight may inspect an ACTIVE wallet without changing it. Only
// the enclosing activation transaction may lock it before the public Apply.
func (s *AgentBindings) prepare(ctx context.Context, tx ports.TxPorts, a BindingAuthority, q BindingRequest, requireLocked bool) (result *BindingPreparation, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		err = bindingError(ctx, err)
		if err != nil {
			result = nil
		}
	}()
	if err = s.ready(ctx, tx); err != nil {
		return nil, err
	}
	if err = s.checkAuthority(a); err != nil {
		return nil, err
	}
	if q.Signed.Validate() != nil {
		return nil, core.ErrAuthorizationDenied
	}
	started := s.now()
	if err = validAt(started, q.Signed.Manifest.Fields()); err != nil {
		return nil, err
	}
	target := q.Signed.Manifest.Fields().Agent
	src, err := readBindingSource(ctx, tx, a.Head.Scope, target)
	if err != nil {
		return nil, err
	}
	verification, err := s.verifier.Verify(ctx, q.Signed, Authority{Head: a.Head, Owner: src.owner})
	if err != nil {
		return nil, err
	}
	latest := src.history.Fields().LatestBinding
	if a.Head.Version != 0 && (latest == nil || !a.Current.Fields().Agent.MatchesCredential(*latest)) {
		return nil, core.ErrVersionConflict
	}
	change, err := model.PlanAgentBinding(src.history, target)
	if err != nil {
		return nil, err
	}
	if requireLocked && change.ChangesCredential() && src.wallet.State != core.WalletLocked {
		return nil, core.ErrInvalidTransition
	}
	if verification.Transition == model.Unchanged && change.Kind() != model.BindingKeep {
		return nil, core.ErrVersionConflict
	}
	if err = s.verifyPossession(ctx, q, verification.Hash, change.RequiresPossession(), change.Kind() == model.BindingKeep); err != nil {
		return nil, err
	}
	finished := s.now()
	if err = validAt(finished, q.Signed.Manifest.Fields()); err != nil {
		return nil, err
	}
	if finished.Before(started) {
		return nil, core.ErrAuthorizationUnavailable
	}
	if err = s.ready(ctx, tx); err != nil {
		return nil, err
	}
	return &BindingPreparation{manager: s, authority: a, request: q, source: src, change: change, hash: verification.Hash}, nil
}

// Apply is an internal transaction PARTICIPANT, never a standalone activation.
// The caller must re-read Head/Current and resolve KeyRef, hold the wallet's
// runtime revocation/drain barrier through COMMIT, and atomically save the Policy,
// replay/operation result and binding effects. Propagate every error to rollback.
func (s *AgentBindings) Apply(ctx context.Context, tx ports.TxPorts, a BindingAuthority, p *BindingPreparation) (out BindingEffect, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		err = bindingError(ctx, err)
		if err != nil {
			out = BindingEffect{}
		}
	}()
	if err = s.ready(ctx, tx); err != nil {
		return out, err
	}
	if p == nil || p.manager != s || a.Head != p.authority.Head {
		return out, core.ErrVersionConflict
	}
	started := s.now()
	if !core.ValidTime(started) {
		return out, core.ErrAuthorizationUnavailable
	}
	fresh, err := s.Prepare(ctx, tx, a, p.request)
	if err != nil {
		return out, err
	}
	if !fresh.source.equal(p.source) || fresh.hash != p.hash || fresh.change.Kind() != p.change.Kind() {
		return out, core.ErrVersionConflict
	}
	writeAt := s.now()
	if !core.ValidTime(writeAt) || writeAt.Before(started) {
		return out, core.ErrAuthorizationUnavailable
	}
	if writeAt.Before(p.source.parent.UpdatedAt) || writeAt.Before(p.source.wallet.UpdatedAt) || writeAt.Before(p.source.owner.UpdatedAt) {
		return out, core.ErrVersionConflict
	}
	writes, err := p.change.Stage(writeAt)
	if err != nil {
		return out, err
	}
	if writes.Candidate != nil {
		if err = tx.Identity().CreateAgent(ctx, *writes.Candidate); err != nil {
			return out, err
		}
	}
	if writes.Retired != nil {
		if err = tx.Identity().CompareAndSetAgent(ctx, p.source.history.Fields().LatestBinding.Version, *writes.Retired); err != nil {
			return out, err
		}
	}
	if writes.ExpectedFinalVersion != 0 {
		if err = tx.Identity().CompareAndSetAgent(ctx, writes.ExpectedFinalVersion, writes.Final); err != nil {
			return out, err
		}
	}
	after, err := readBindingSource(ctx, tx, a.Head.Scope, p.change.Target())
	if err != nil {
		return out, err
	}
	latest := after.history.Fields().LatestBinding
	if after.parent != p.source.parent || after.wallet != p.source.wallet || after.owner != p.source.owner || latest == nil || !model.SameAgentCredential(*latest, writes.Final) || !p.change.Target().MatchesCredential(*latest) {
		return out, core.ErrVersionConflict
	}
	finished := s.now()
	if err = validAt(finished, p.request.Signed.Manifest.Fields()); err != nil {
		return out, err
	}
	if finished.Before(writeAt) {
		return out, core.ErrAuthorizationUnavailable
	}
	if err = s.verifyPossession(ctx, p.request, p.hash, p.change.RequiresPossession(), p.change.Kind() == model.BindingKeep); err != nil {
		return out, err
	}
	if err = s.ready(ctx, tx); err != nil {
		return out, err
	}
	return BindingEffect{Kind: p.change.Kind(), ManifestHash: p.hash, Credential: writes.Final.Clone()}, nil
}
