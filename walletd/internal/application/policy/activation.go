package policy

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type ResolvedPolicyKey struct {
	Scope            model.Scope
	RootIdentityHash [32]byte
}

// Fixed trusted resolver, not a request parameter. Future MPC supplies its
// actual persisted root/binding; no fabricated KeyRef is accepted meanwhile.
type PolicyKeyResolver interface {
	ResolvePolicyKey(context.Context, ports.TxPorts, core.WalletRef) (ResolvedPolicyKey, error)
}
type LocalHDPolicyKeys struct{}

func (LocalHDPolicyKeys) ResolvePolicyKey(ctx context.Context, tx ports.TxPorts, ref core.WalletRef) (ResolvedPolicyKey, error) {
	if ctx == nil || nilDependency(tx) || ref.Validate() != nil {
		return ResolvedPolicyKey{}, core.ErrInvalidArgument
	}
	parent, e := tx.Instances().Get(ctx, ref.InstanceID)
	if e != nil {
		return ResolvedPolicyKey{}, e
	}
	metadata, e := tx.Wallets().Get(ctx, ref)
	if e != nil {
		return ResolvedPolicyKey{}, e
	}
	if parent.Validate() != nil || metadata.ValidateForInstance(parent) != nil || parent.NodeRole != core.RoleLocal || metadata.Mode != core.WalletLocalHD {
		return ResolvedPolicyKey{}, core.ErrInvalidTransition
	}
	root, e := tx.LocalHD().GetRoot(ctx, ref)
	if e != nil {
		return ResolvedPolicyKey{}, e
	}
	if root.Validate() != nil || root.Creation.Binding.Ref != ref || root.BackendID != wallet.LocalHDBackendID {
		return ResolvedPolicyKey{}, core.ErrScopeMismatch
	}
	hash, e := root.Root.Hash()
	if e != nil {
		return ResolvedPolicyKey{}, e
	}
	if e = ctx.Err(); e != nil {
		return ResolvedPolicyKey{}, e
	}
	return ResolvedPolicyKey{Scope: model.Scope{Environment: parent.Environment, Wallet: ref, KeyRef: root.Creation.Binding.KeyRef}, RootIdentityHash: hash}, nil
}

// ActivationEngine owns policy/binding rules and transaction effects. The
// lifecycle wrapper owns Owner authentication/replay and the unique Runtime's
// revoke/drain barrier; it is the only component that may commit these effects.
type ActivationEngine struct {
	bindings           *AgentBindings
	manifests          protocol.PolicyManifestCodec
	manifestSignatures protocol.PolicyManifestSignatures
	bodies             protocol.PolicyActivationCodec
	codec              protocol.CanonicalCodec
	signatures         protocol.IdentitySignatures
	keys               PolicyKeyResolver
	now                func() time.Time
}

func NewActivationEngine(manifests protocol.PolicyManifestCodec, manifestSignatures protocol.PolicyManifestSignatures, bodies protocol.PolicyActivationCodec, codec protocol.CanonicalCodec, signatures protocol.IdentitySignatures, keys PolicyKeyResolver, now func() time.Time) (*ActivationEngine, error) {
	if nilDependency(bodies) || nilDependency(codec) || nilDependency(keys) {
		return nil, core.ErrInvalidArgument
	}
	bindings, e := NewAgentBindings(manifests, manifestSignatures, signatures, now)
	if e != nil {
		return nil, e
	}
	return &ActivationEngine{bindings, manifests, manifestSignatures, bodies, codec, signatures, keys, now}, nil
}

type ActivationPlan struct {
	engine    *ActivationEngine
	request   model.ActivationRequest
	body      model.ActivationBody
	bodyHash  identity.MessageDigest
	authority BindingAuthority
	key       ResolvedPolicyKey
	binding   *BindingPreparation
}

func (p *ActivationPlan) Ref() core.OperationRef {
	if p == nil {
		return core.OperationRef{}
	}
	return p.body.Ref()
}
func (p *ActivationPlan) BodyHash() identity.MessageDigest {
	if p == nil {
		return identity.MessageDigest{}
	}
	return p.bodyHash
}
func (p *ActivationPlan) ChangesPolicy() bool {
	return p != nil && p.authority.Head.Hash != p.body.ManifestHash
}
func (*ActivationPlan) MarshalJSON() ([]byte, error)   { return nil, core.ErrPrincipalEncoding }
func (*ActivationPlan) MarshalText() ([]byte, error)   { return nil, core.ErrPrincipalEncoding }
func (*ActivationPlan) MarshalBinary() ([]byte, error) { return nil, core.ErrPrincipalEncoding }
func (*ActivationPlan) GobEncode() ([]byte, error)     { return nil, core.ErrPrincipalEncoding }

func (e *ActivationEngine) RequestBody(operation core.OperationID, signed model.SignedManifest, proof identity.SignedAgentRequest) (model.ActivationBody, identity.MessageDigest, error) {
	if e == nil || e.bindings == nil {
		return model.ActivationBody{}, identity.MessageDigest{}, core.ErrAuthorizationUnavailable
	}
	if signed.Validate() != nil || !operation.Valid() {
		return model.ActivationBody{}, identity.MessageDigest{}, core.ErrInvalidArgument
	}
	h, err := e.manifests.HashManifest(signed.Manifest)
	if err != nil {
		return model.ActivationBody{}, identity.MessageDigest{}, err
	}
	b := model.ActivationBody{Scope: signed.Manifest.Fields().Scope, OperationID: operation, ManifestHash: h}
	if proof != (identity.SignedAgentRequest{}) {
		encoded, err := e.codec.EncodeSignedAgentRequest(proof)
		if err != nil {
			return model.ActivationBody{}, identity.MessageDigest{}, err
		}
		b.PossessionHash = identity.MessageDigest(sha256.Sum256(append([]byte(model.DomainAgentPossessionHash), encoded...)))
	}
	hash, err := e.bodies.HashPolicyActivationBody(b)
	if err != nil {
		return model.ActivationBody{}, identity.MessageDigest{}, err
	}
	return b, hash, nil
}

func (e *ActivationEngine) authority(ctx context.Context, tx ports.TxPorts, ref core.WalletRef) (BindingAuthority, ResolvedPolicyKey, error) {
	key, err := e.keys.ResolvePolicyKey(ctx, tx, ref)
	if err != nil {
		return BindingAuthority{}, ResolvedPolicyKey{}, err
	}
	if key.Scope.Validate() != nil || key.Scope.Wallet != ref || key.RootIdentityHash == ([32]byte{}) {
		return BindingAuthority{}, ResolvedPolicyKey{}, core.ErrScopeMismatch
	}
	a := BindingAuthority{Head: model.Head{Scope: key.Scope}}
	r, err := tx.Policies().GetCurrent(ctx, ref)
	if errors.Is(err, core.ErrNotFound) {
		return a, key, nil
	}
	if err != nil {
		return BindingAuthority{}, ResolvedPolicyKey{}, err
	}
	if r.Validate() != nil || r.Head().Scope != key.Scope || r.RootIdentityHash != key.RootIdentityHash {
		return BindingAuthority{}, ResolvedPolicyKey{}, core.ErrScopeMismatch
	}
	if err = e.verifyPolicy(ctx, tx, r); err != nil {
		return BindingAuthority{}, ResolvedPolicyKey{}, err
	}
	receipt, err := tx.Policies().GetActivation(ctx, core.OperationRef{Scope: core.OperationScope{InstanceID: ref.InstanceID, WalletID: ref.WalletID}, OperationID: r.ActivationOperationID})
	if err != nil {
		return BindingAuthority{}, ResolvedPolicyKey{}, err
	}
	latest, err := tx.Identity().GetLatestAgentBinding(ctx, ref)
	if err != nil {
		return BindingAuthority{}, ResolvedPolicyKey{}, err
	}
	if latest.Version != receipt.Result.CredentialRecordVersion || !r.Signed.Manifest.Fields().Agent.MatchesCredential(latest) {
		return BindingAuthority{}, ResolvedPolicyKey{}, core.ErrVersionConflict
	}
	a.Head, a.Current = r.Head(), r.Signed.Manifest
	return a, key, nil
}
func (e *ActivationEngine) verifyPolicy(ctx context.Context, tx ports.TxPorts, r model.Record) error {
	f := r.Signed.Manifest.Fields()
	owner, err := tx.Identity().GetOwner(ctx, identity.OwnerCredentialRef{InstanceID: f.Scope.Wallet.InstanceID, CredentialVersion: f.OwnerCredentialVersion})
	if err != nil {
		return err
	}
	if owner.Validate() != nil || owner.Key.KeyID != f.OwnerKeyID {
		return core.ErrStorageFailure
	}
	if err = e.manifestSignatures.VerifyPolicyManifest(ctx, owner.Key.PublicKey, r.Signed); err != nil {
		return err
	}
	h, err := e.manifests.HashManifest(r.Signed.Manifest)
	if err != nil || h != r.Hash {
		return core.ErrStorageFailure
	}
	return ctx.Err()
}

func (e *ActivationEngine) Prepare(ctx context.Context, tx ports.TxPorts, q model.ActivationRequest) (plan *ActivationPlan, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		err = bindingError(ctx, err)
		if err != nil {
			plan = nil
		}
	}()
	if e == nil || e.bindings == nil {
		return nil, core.ErrAuthorizationUnavailable
	}
	if err = e.bindings.ready(ctx, tx); err != nil {
		return nil, err
	}
	if err = q.Validate(); err != nil {
		return nil, err
	}
	b, h, err := e.RequestBody(q.OperationID, q.Signed, q.Possession)
	if err != nil {
		return nil, err
	}
	if h != q.Authorization.Message.Header.BodyHash {
		return nil, core.ErrAuthenticationFailed
	}
	a, key, err := e.authority(ctx, tx, b.Scope.Wallet)
	if err != nil {
		return nil, err
	}
	if key.Scope != b.Scope {
		return nil, core.ErrScopeMismatch
	}
	p, err := e.bindings.prepare(ctx, tx, a, BindingRequest{Signed: q.Signed, Possession: q.Possession}, false)
	if err != nil {
		return nil, err
	}
	if err = e.signatures.VerifyOwnerCommand(ctx, p.source.owner.Key.PublicKey, q.Authorization); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return &ActivationPlan{e, q, b, h, a, key, p}, nil
}

// No expiry check here: reconciliation after a lost commit response checks the
// exact PRE-commit source, not whether an old request is still executable.
func (e *ActivationEngine) CheckSource(ctx context.Context, tx ports.TxPorts, p *ActivationPlan) error {
	if e == nil || p == nil || p.engine != e {
		return core.ErrInvalidArgument
	}
	if err := e.bindings.ready(ctx, tx); err != nil {
		return err
	}
	a, key, err := e.authority(ctx, tx, p.body.Scope.Wallet)
	if err != nil {
		return err
	}
	if a.Head != p.authority.Head || key != p.key {
		return core.ErrVersionConflict
	}
	src, err := readBindingSource(ctx, tx, a.Head.Scope, p.binding.change.Target())
	if err != nil {
		return err
	}
	if !src.equal(p.binding.source) {
		return core.ErrVersionConflict
	}
	return ctx.Err()
}

func (e *ActivationEngine) Apply(ctx context.Context, tx ports.TxPorts, p *ActivationPlan, commandHash, proofHash identity.MessageDigest) (out model.ActivationRecord, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		err = bindingError(ctx, err)
		if err != nil {
			out = model.ActivationRecord{}
		}
	}()
	if err = e.CheckSource(ctx, tx, p); err != nil {
		return out, err
	}
	fresh, err := e.Prepare(ctx, tx, p.request)
	if err != nil {
		return out, err
	}
	if fresh.bodyHash != p.bodyHash || !fresh.binding.source.equal(p.binding.source) {
		return out, core.ErrVersionConflict
	}
	if fresh.binding.change.ChangesCredential() && fresh.binding.source.wallet.State == core.WalletActive {
		metadata := fresh.binding.source.wallet
		expected := metadata.Version
		if uint64(expected) >= core.MaxVersion {
			return out, core.ErrVersionConflict
		}
		metadata.State = core.WalletLocked
		metadata.Version++
		metadata.UpdatedAt = e.now()
		if err = tx.Wallets().CompareAndSet(ctx, expected, metadata); err != nil {
			return out, err
		}
	}
	prepared, err := e.bindings.Prepare(ctx, tx, p.authority, p.binding.request)
	if err != nil {
		return out, err
	}
	effect, err := e.bindings.Apply(ctx, tx, p.authority, prepared)
	if err != nil {
		return out, err
	}
	metadata, err := tx.Wallets().Get(ctx, p.body.Scope.Wallet)
	if err != nil {
		return out, err
	}
	f := p.request.Signed.Manifest.Fields()
	out = model.ActivationRecord{Body: p.body, BodyHash: p.bodyHash, Request: p.request, Before: p.authority.Head, RootIdentityHash: p.key.RootIdentityHash, CommandHash: commandHash, ProofHash: proofHash, CreatedAt: e.now(), Result: model.ActivationResult{Ref: p.Ref(), PolicyVersion: f.PolicyVersion, ManifestHash: p.body.ManifestHash, AgentID: f.Agent.AgentID, CredentialVersion: effect.Credential.Ref.CredentialVersion, BindingVersion: effect.Credential.BindingVersion, CredentialRecordVersion: effect.Credential.Version, AgentStatus: effect.Credential.Status, WalletState: metadata.State, WalletVersion: metadata.Version, Changed: p.ChangesPolicy(), BindingChange: effect.Kind}}
	if err = out.Validate(); err != nil {
		return out, err
	}
	if err = e.VerifyEvidence(ctx, tx, out); err != nil {
		return out, err
	}
	if err = tx.Policies().Activate(ctx, out); err != nil {
		return out, err
	}
	if err = validAt(e.now(), p.request.Signed.Manifest.Fields()); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	return out, nil
}

// Verify immutable public evidence, including old/expired authorizations. The
// wrapper separately checks the committed Replay/Operation/idempotency records.
func (e *ActivationEngine) VerifyEvidence(ctx context.Context, tx ports.TxPorts, r model.ActivationRecord) error {
	if e == nil || e.bindings == nil {
		return core.ErrAuthorizationUnavailable
	}
	if err := e.bindings.ready(ctx, tx); err != nil {
		return err
	}
	if r.Validate() != nil {
		return core.ErrStorageFailure
	}
	b, hash, err := e.RequestBody(r.Request.OperationID, r.Request.Signed, r.Request.Possession)
	if err != nil || b != r.Body || hash != r.BodyHash {
		return core.ErrStorageFailure
	}
	key, err := e.keys.ResolvePolicyKey(ctx, tx, r.Body.Scope.Wallet)
	if err != nil {
		return err
	}
	if key.Scope != r.Body.Scope || key.RootIdentityHash != r.RootIdentityHash {
		return core.ErrScopeMismatch
	}
	if err = e.verifyPolicy(ctx, tx, model.Record{Signed: r.Request.Signed, Hash: r.Body.ManifestHash, RootIdentityHash: r.RootIdentityHash, ActivationOperationID: r.Request.OperationID, CreatedAt: r.CreatedAt}); err != nil {
		return err
	}
	owner, err := tx.Identity().GetOwner(ctx, identity.OwnerCredentialRef{InstanceID: r.Body.Scope.Wallet.InstanceID, CredentialVersion: identity.CredentialVersion(r.Request.Authorization.Message.Header.CredentialVersion)})
	if err != nil {
		return err
	}
	if err = e.signatures.VerifyOwnerCommand(ctx, owner.Key.PublicKey, r.Request.Authorization); err != nil {
		return err
	}
	command, err := e.codec.HashOwnerCommand(r.Request.Authorization.Message)
	if err != nil || command != r.CommandHash {
		return core.ErrStorageFailure
	}
	f := r.Request.Signed.Manifest.Fields()
	at := identity.MessageTime(r.CreatedAt.UnixMilli())
	if at < f.NotBefore || at >= f.ExpiresAt {
		return core.ErrStorageFailure
	}
	ownerMessage := r.Request.Authorization.Message
	if at >= ownerMessage.Expiry || ownerMessage.IssuedAt > at && ownerMessage.IssuedAt-at > 30000 {
		return core.ErrStorageFailure
	}
	required := r.Result.BindingChange == model.BindingEnroll || r.Result.BindingChange == model.BindingReplace || r.Result.BindingChange == model.BindingRotate || r.Result.BindingChange == model.BindingResume
	proof := r.Request.Possession
	if proof == (identity.SignedAgentRequest{}) {
		if required {
			return core.ErrStorageFailure
		}
	} else {
		if !required && r.Result.BindingChange != model.BindingKeep {
			return core.ErrStorageFailure
		}
		m, err := model.AgentBindingProofMessage(r.Request.Signed.Manifest, r.Body.ManifestHash, proof.Message.Replay.IssuedAt, proof.Message.Replay.Expiry)
		if err != nil || m != proof.Message || at < m.Replay.IssuedAt || at >= m.Replay.Expiry {
			return core.ErrStorageFailure
		}
		if err = e.signatures.VerifyAgentRequest(ctx, f.Agent.Key.PublicKey, proof); err != nil {
			return err
		}
	}
	return ctx.Err()
}
