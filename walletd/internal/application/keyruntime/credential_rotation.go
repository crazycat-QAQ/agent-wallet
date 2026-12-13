package keyruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	requestauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"time"
)

// CredentialRotations is normal, current-Owner-authorized lifecycle work. It
// owns no Owner/Agent private key and exposes no unsigned mutation/approval API.
type CredentialRotations struct {
	r                *KeyRuntime
	store            storageports.UnitOfWork
	codec            protocolports.CanonicalCodec
	bodies           protocolports.CredentialRotationCodec
	signatures       protocolports.IdentitySignatures
	deviceSignatures protocolports.DeviceRotationSignatures
	auth             *requestauth.Authenticators
	authorizer       *requestauth.APIAuthorizer
	replay           *requestauth.ReplayGuard
	now              func() time.Time
}

var _ keyports.CredentialRotationService = (*CredentialRotations)(nil)

func NewCredentialRotationService(r *KeyRuntime) (*CredentialRotations, error) {
	if r == nil || r.identity == nil {
		return nil, domaincore.ErrIdentityUnavailable
	}
	codec, ok := r.identity.codec.(protocolports.CanonicalCodec)
	if !ok {
		return nil, domaincore.ErrIdentityUnavailable
	}
	bodies, ok := r.identity.codec.(protocolports.CredentialRotationCodec)
	if !ok {
		return nil, domaincore.ErrIdentityUnavailable
	}
	dsig, ok := r.identity.signatures.(protocolports.DeviceRotationSignatures)
	if !ok {
		return nil, domaincore.ErrIdentityUnavailable
	}
	opts := requestauth.AuthenticationOptions{InstanceID: r.opts.InstanceID, NodeRole: r.identity.role}
	auth, e := requestauth.NewAuthenticators(r.instances.store, codec, r.identity.signatures, opts)
	if e != nil {
		return nil, e
	}
	authorizer, e := requestauth.NewAPIAuthorizer(r.instances.store, opts)
	if e != nil {
		return nil, e
	}
	replay, e := requestauth.NewReplayGuard(r.instances.store, opts)
	if e != nil {
		return nil, e
	}
	return &CredentialRotations{r: r, store: r.instances.store, codec: codec, bodies: bodies, signatures: r.identity.signatures, deviceSignatures: dsig, auth: auth, authorizer: authorizer, replay: replay, now: time.Now}, nil
}

func (s *CredentialRotations) ready(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if s == nil || s.r == nil || s.store == nil || s.auth == nil || s.authorizer == nil || s.replay == nil || s.now == nil {
		return domaincore.ErrIdentityUnavailable
	}
	return ctx.Err()
}

type credentialRotationSource struct {
	record   identitymodel.CredentialRotationRecord
	parent   storagemodel.InstanceMetadata
	owner    identitymodel.OwnerCredential
	agent    identitymodel.AgentCredential
	device   identitymodel.DeviceCredential
	identity identityCheckpoint
}

func (s credentialRotationSource) scope() secretmodel.SecretScope {
	if s.record.Subject.Kind == identitymodel.PrincipalAgent {
		return walletScope(domaincore.WalletRef{InstanceID: s.parent.ID, WalletID: s.record.Ref.Scope.WalletID})
	}
	return instanceScope(s.parent.ID)
}

func (s *CredentialRotations) RotateOwner(ctx context.Context, q identitymodel.OwnerRotationRequest) (identitymodel.CredentialRotationResult, error) {
	if e := s.ready(ctx); e != nil {
		return identitymodel.CredentialRotationResult{}, e
	}
	if e := q.Body.Validate(); e != nil {
		return identitymodel.CredentialRotationResult{}, e
	}
	h, e := s.bodies.HashOwnerRotationBody(q.Body)
	if e != nil {
		return identitymodel.CredentialRotationResult{}, keyServiceError(e)
	}
	r := identitymodel.CredentialRotationRecord{Ref: identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: q.Body.InstanceID}, OperationID: q.Body.OperationID}, Subject: identitymodel.ReplaySubject{InstanceID: q.Body.InstanceID, Kind: identitymodel.PrincipalOwner, PrincipalID: string(q.Body.InstanceID), CredentialVersion: q.Body.ExpectedCredentialVersion + 1}, OwnerBody: q.Body, Authorization: q.Authorization, NewOwnerProof: q.NewOwnerProof, PublicKey: q.Body.PublicKey}
	return s.rotate(ctx, r, h, identitymodel.ActionOwnerRotate, secretmodel.SecretBytes{})
}

func (s *CredentialRotations) RotateAgent(ctx context.Context, q identitymodel.AgentRotationRequest) (identitymodel.CredentialRotationResult, error) {
	if e := s.ready(ctx); e != nil {
		return identitymodel.CredentialRotationResult{}, e
	}
	q.Body = q.Body.Clone()
	if e := q.Body.Validate(); e != nil {
		return identitymodel.CredentialRotationResult{}, e
	}
	h, e := s.bodies.HashAgentRotationBody(q.Body)
	if e != nil {
		return identitymodel.CredentialRotationResult{}, keyServiceError(e)
	}
	r := identitymodel.CredentialRotationRecord{Ref: identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: q.Body.Wallet.InstanceID, WalletID: q.Body.Wallet.WalletID}, OperationID: q.Body.OperationID}, Subject: identitymodel.ReplaySubject{InstanceID: q.Body.Wallet.InstanceID, WalletID: q.Body.Wallet.WalletID, Kind: identitymodel.PrincipalAgent, PrincipalID: q.Body.AgentID, CredentialVersion: q.Body.ExpectedCredentialVersion + 1}, AgentBody: q.Body, Authorization: q.Authorization, NewAgentProof: q.NewAgentProof, PublicKey: q.Body.PublicKey}
	return s.rotate(ctx, r, h, identitymodel.ActionAgentRotate, secretmodel.SecretBytes{})
}

func (s *CredentialRotations) RotateDevice(ctx context.Context, q identitymodel.DeviceRotationRequest) (identitymodel.CredentialRotationResult, error) {
	if e := s.ready(ctx); e != nil {
		return identitymodel.CredentialRotationResult{}, e
	}
	if e := q.Body.Validate(); e != nil {
		return identitymodel.CredentialRotationResult{}, e
	}
	h, e := s.bodies.HashDeviceRotationBody(q.Body)
	if e != nil {
		return identitymodel.CredentialRotationResult{}, keyServiceError(e)
	}
	r := identitymodel.CredentialRotationRecord{Ref: identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: q.Body.InstanceID}, OperationID: q.Body.OperationID}, Subject: identitymodel.ReplaySubject{InstanceID: q.Body.InstanceID, Kind: identitymodel.PrincipalDevice, PrincipalID: q.Body.DeviceID, CredentialVersion: q.Body.ExpectedCredentialVersion + 1}, DeviceBody: q.Body, Authorization: q.Authorization}
	return s.rotate(ctx, r, h, identitymodel.ActionDeviceRotate, q.Password)
}

func (s *CredentialRotations) authorize(ctx context.Context, authorization identitymodel.SignedOwnerCommand, hash identitymodel.MessageDigest, id domaincore.OperationID, action identitymodel.APIAction, target identitymodel.MessageResource) (identitymodel.PrincipalContext, error) {
	if hash == (identitymodel.MessageDigest{}) || authorization.Message.Header.BodyHash != hash || authorization.Message.Request.RequestID != string(id) {
		return nil, domaincore.ErrInvalidArgument
	}
	p, e := s.auth.VerifyOwnerCommand(ctx, authorization)
	if e != nil {
		return nil, e
	}
	if e = s.authorizer.Authorize(ctx, p, action, target); e != nil {
		return nil, e
	}
	return p, nil
}

func rotationTarget(scope domaincore.OperationScope) identitymodel.MessageResource {
	r := identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: scope.InstanceID}
	if scope.WalletID != "" {
		r.Kind = identitymodel.ResourceWallet
		r.WalletID = scope.WalletID
	}
	return r
}

func (s *CredentialRotations) readSource(ctx context.Context, tx storageports.TxPorts, r identitymodel.CredentialRotationRecord) (credentialRotationSource, error) {
	src := credentialRotationSource{record: r}
	p, e := tx.Instances().Get(ctx, r.Subject.InstanceID)
	if e != nil {
		return src, e
	}
	src.parent = p
	if p.State != domaincore.InstanceInitialized || p.NodeRole != s.r.identity.role {
		return src, domaincore.ErrInvalidTransition
	}
	switch r.Subject.Kind {
	case identitymodel.PrincipalOwner:
		v, e := tx.Identity().GetActiveOwner(ctx, p.ID)
		if e != nil {
			return src, e
		}
		if v.Ref.CredentialVersion != r.OwnerBody.ExpectedCredentialVersion || v.Version != r.OwnerBody.ExpectedRecordVersion || p.OwnerPublicKeyVersion != uint64(v.Ref.CredentialVersion) || uint64(p.Version) >= domaincore.MaxVersion {
			return src, domaincore.ErrVersionConflict
		}
		src.owner = v
	case identitymodel.PrincipalAgent:
		// Managed wallets change credentials only together with their signed
		// policy. This legacy normal-rotation transaction cannot update policy.
		if _, e := tx.Policies().GetCurrent(ctx, r.AgentBody.Wallet); e == nil {
			return src, domaincore.ErrAuthorizationDenied
		} else if !errors.Is(e, domaincore.ErrNotFound) {
			return src, e
		}
		v, e := tx.Identity().GetActiveAgent(ctx, r.AgentBody.Wallet)
		if e != nil {
			return src, e
		}
		if v.Ref.AgentID != r.Subject.PrincipalID || v.Ref.CredentialVersion != r.AgentBody.ExpectedCredentialVersion || v.Version != r.AgentBody.ExpectedRecordVersion || v.BindingVersion != r.AgentBody.ExpectedBindingVersion {
			return src, domaincore.ErrVersionConflict
		}
		src.agent = v.Clone()
	case identitymodel.PrincipalDevice:
		v, e := s.r.identity.readCheckpoint(ctx, tx, p.ID)
		if e != nil {
			return src, e
		}
		if v.deviceCredential.Ref.DeviceID != r.Subject.PrincipalID || v.deviceCredential.Ref.CredentialVersion != r.DeviceBody.ExpectedCredentialVersion || v.deviceCredential.Version != r.DeviceBody.ExpectedRecordVersion || uint64(p.Version) >= domaincore.MaxVersion {
			return src, domaincore.ErrVersionConflict
		}
		src.identity = v
		src.device = v.deviceCredential
	default:
		return src, domaincore.ErrInvalidArgument
	}
	return src, nil
}

func (s *CredentialRotations) validateSource(ctx context.Context, tx storageports.TxPorts, before credentialRotationSource) error {
	next, e := s.readSource(ctx, tx, before.record)
	if e != nil {
		return e
	}
	if next.parent != before.parent || next.owner != before.owner || next.device != before.device || next.agent.Ref != before.agent.Ref || next.agent.Key != before.agent.Key || next.agent.Status != before.agent.Status || next.agent.RecordVersion != before.agent.RecordVersion || next.agent.BindingVersion != before.agent.BindingVersion || !slices.Equal(next.agent.Scopes, before.agent.Scopes) {
		return domaincore.ErrVersionConflict
	}
	if before.record.Subject.Kind == identitymodel.PrincipalDevice && sameIdentityCheckpoint(before.identity, next.identity) != nil {
		return domaincore.ErrVersionConflict
	}
	return nil
}

func (s *CredentialRotations) freshOwnerProof(ctx context.Context, tx storageports.TxPorts, p identitymodel.PrincipalContext) error {
	return s.auth.FreshOwnerCommand(ctx, tx, p)
}

func (s *CredentialRotations) checkProposedKey(ctx context.Context, tx storageports.TxPorts, src credentialRotationSource) error {
	r := src.record
	if r.Subject.Kind == identitymodel.PrincipalDevice {
		return nil
	}
	if _, e := s.signatures.KeyID(r.PublicKey); e != nil {
		return e
	}
	if r.Subject.Kind == identitymodel.PrincipalOwner && r.PublicKey == src.owner.Key.PublicKey {
		return domaincore.ErrInvalidArgument
	}
	if r.Subject.Kind == identitymodel.PrincipalAgent && r.PublicKey == src.agent.Key.PublicKey && slices.Equal(r.AgentBody.Scopes, src.agent.Scopes) {
		return domaincore.ErrInvalidArgument
	}
	// Scope-only generations may retain the ACTIVE key, even when that same
	// key also appears in older scope generations. Once replaced by another
	// key, the history check below still forbids restoring it.
	keepActiveAgentKey := r.Subject.Kind == identitymodel.PrincipalAgent && r.PublicKey == src.agent.Key.PublicKey
	for n := identitymodel.CredentialVersion(1); n <= r.PreviousVersion(); n++ {
		var key identitymodel.IdentityPublicKey
		if r.Subject.Kind == identitymodel.PrincipalOwner {
			v, e := tx.Identity().GetOwner(ctx, identitymodel.OwnerCredentialRef{InstanceID: r.Subject.InstanceID, CredentialVersion: n})
			if e != nil {
				return e
			}
			key = v.Key.PublicKey
		} else {
			v, e := tx.Identity().GetAgent(ctx, identitymodel.AgentCredentialRef{Wallet: r.AgentBody.Wallet, AgentID: r.Subject.PrincipalID, CredentialVersion: n})
			if e != nil {
				return e
			}
			key = v.Key.PublicKey
		}
		if key == r.PublicKey && !keepActiveAgentKey {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

func (s *CredentialRotations) rotate(ctx context.Context, r identitymodel.CredentialRotationRecord, bodyHash identitymodel.MessageDigest, action identitymodel.APIAction, password secretmodel.SecretBytes) (result identitymodel.CredentialRotationResult, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = identitymodel.CredentialRotationResult{}
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	operationWork, e := s.r.cache.startWork(ctx)
	if e != nil {
		return result, e
	}
	defer s.r.cache.finishWork(operationWork)
	ctx = operationWork.ctx
	p, err := s.authorize(ctx, r.Authorization, bodyHash, r.Ref.OperationID, action, rotationTarget(r.Ref.Scope))
	if err != nil {
		return result, err
	}
	r.CommandHash, r.ProofHash, r.CreatedAt = p.SigningHash(), p.ProofHash(), s.now().UTC()
	if r.Subject.Kind != identitymodel.PrincipalDevice {
		r.KeyID, err = s.signatures.KeyID(r.PublicKey)
		if err != nil {
			return result, err
		}
	}
	if r.Subject.Kind == identitymodel.PrincipalOwner {
		if err = requestauth.VerifyNewOwnerPossession(ctx, r.OwnerBody, r.Authorization, r.NewOwnerProof, s.signatures); err != nil {
			return result, err
		}
	}
	if r.Subject.Kind == identitymodel.PrincipalAgent {
		if err = requestauth.VerifyNewAgentPossession(ctx, r.AgentBody, r.Authorization, r.NewAgentProof, s.signatures); err != nil {
			return result, err
		}
	}
	var existing identitymodel.CredentialRotationRecord
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		existing, e = tx.Rotations().Get(tx.Context(), r.Ref)
		if errors.Is(e, domaincore.ErrNotFound) {
			return nil
		}
		return e
	})
	if err != nil {
		return result, err
	}
	input := identitymodel.ReplayExecution{OperationID: r.Ref.OperationID, BodyType: r.Authorization.Message.Header.BodyType, BodyHash: bodyHash}
	if existing.Ref.OperationID != "" {
		if existing.Subject != r.Subject || existing.Authorization.Message.Header.BodyHash != bodyHash || existing.Authorization.Message.Header.CredentialVersion != r.Authorization.Message.Header.CredentialVersion {
			return result, domaincore.ErrIdempotencyConflict
		}
		var pending *passwordActivation
		err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			current, e := s.auth.CurrentOwner(tx.Context(), tx, p)
			if e != nil {
				return e
			}
			if e = requestauth.VerifyCommittedRotation(tx.Context(), tx, existing, current.Key.PublicKey, s.codec, s.bodies, s.signatures, s.deviceSignatures); e != nil {
				return e
			}
			pending = s.rotationBarrier(existing.Ref, bodyHash)
			return nil
		})
		if err != nil {
			return result, err
		}
		out, e := s.replay.Execute(ctx, p, input, func(context.Context, storageports.TxPorts, domaincore.OperationRef) ([]byte, error) {
			return nil, domaincore.ErrStorageFailure
		})
		if e != nil {
			return result, e
		}
		want, _ := json.Marshal(existing.Result())
		if !bytes.Equal(out.Operation.Result, want) {
			return result, domaincore.ErrStorageFailure
		}
		if e = s.releaseResolvedFreeze(existing.Ref, bodyHash, pending); e != nil {
			return result, e
		}
		return existing.Result(), nil
	}
	var source credentialRotationSource
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if e := s.freshOwnerProof(tx.Context(), tx, p); e != nil {
			return e
		}
		var e error
		source, e = s.readSource(tx.Context(), tx, r)
		if e != nil {
			return e
		}
		return s.checkProposedKey(tx.Context(), tx, source)
	})
	if err != nil {
		return result, err
	}
	if r.CreatedAt.Before(source.parent.UpdatedAt) {
		return result, domaincore.ErrInvalidArgument
	}
	work, err := s.r.cache.startWorkFor(ctx, source.scope(), true)
	if err != nil {
		return result, err
	}
	defer s.r.cache.finishWork(work)
	ctx = work.ctx
	var candidate secretmodel.EncryptedSecretEnvelope
	if r.Subject.Kind == identitymodel.PrincipalDevice {
		r, candidate, err = s.prepareDevice(ctx, source, password)
		if err != nil {
			return result, err
		}
		source.record = r
	}
	if err = r.Validate(); err != nil {
		return result, err
	}
	activation, err := s.r.cache.freezeChange(ctx, &passwordActivation{scope: source.scope(), id: r.Ref.OperationID, oldHash: [32]byte(bodyHash), newHash: [32]byte(r.KeyID), rotation: &source})
	writeStarted, finished := false, false
	if activation != nil {
		defer func() {
			s.r.cache.finishChange(activation, (!finished && writeStarted) || errors.Is(err, domaincore.ErrCommitUnknown))
		}()
	}
	if err != nil {
		return result, err
	}
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if e := s.freshOwnerProof(tx.Context(), tx, p); e != nil {
			return e
		}
		return s.validateSource(tx.Context(), tx, source)
	})
	if err != nil {
		return result, err
	}
	if err = s.r.cache.drainChange(ctx, activation); err != nil {
		return result, err
	}
	writeStarted = true
	effect := func(c context.Context, tx storageports.TxPorts, _ domaincore.OperationRef) ([]byte, error) {
		if e := s.validateSource(c, tx, source); e != nil {
			return nil, e
		}
		if e := s.activate(c, tx, source, r, candidate); e != nil {
			return nil, e
		}
		return json.Marshal(r.Result())
	}
	var out identitymodel.ReplayResult
	if r.Subject.Kind == identitymodel.PrincipalOwner {
		ownerReplay, e := requestauth.NewOwnerRotationReplay(s.replay, s.codec, s.bodies, s.signatures)
		if e != nil {
			return result, e
		}
		out, err = ownerReplay.Execute(ctx, p, input, source.parent, source.owner, r, effect)
	} else {
		out, err = s.replay.Execute(ctx, p, input, effect)
	}

	finished = true
	if err != nil {
		return result, err
	}
	want, _ := json.Marshal(r.Result())
	if !bytes.Equal(out.Operation.Result, want) {
		return result, domaincore.ErrStorageFailure
	}
	return r.Result(), nil
}
