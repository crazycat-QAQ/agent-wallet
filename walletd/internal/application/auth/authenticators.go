package auth

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"time"
)

const authenticationTimeout = 30 * time.Second

const maxAuthenticationProofLifetime = 15 * time.Minute

const authenticationClockSkew = 30 * time.Second

type MPCAgentResolver func(context.Context, storageports.TxPorts, identitymodel.AgentCredentialRef) (identitymodel.AgentCredential, error)

type AuthenticationOptions struct {
	// Set on the Local management surface. Credential-only services have
	// no wallet policy, while MPC uses the signed peer policy resolvers.
	LocalPolicySignatures protocolports.PolicyManifestSignatures
	MPCTransactionAgent   MPCAgentResolver
	InstanceID            domaincore.InstanceID
	NodeRole              domaincore.NodeRole
	// Local's verified Owner policy mirror is the credential source for MPC address
	// allocation only. No other Agent action gains access from this projection.
	MPCAddressAgent func(context.Context, storageports.TxPorts, identitymodel.AgentCredentialRef) (identitymodel.AgentCredential, error)
}

// Authenticators verify registered PUBLIC credentials only. Crypto work runs
// between two consistent snapshots, never while holding a storage transaction.
// The fixed production factory supplies codec/signatures/clock; no request can
// choose trust roots, bypass checks, supply a public key or instantiate principal.
type Authenticators struct {
	store      storageports.UnitOfWork
	codec      protocolports.CanonicalCodec
	signatures protocolports.IdentitySignatures
	opts       AuthenticationOptions
	now        func() time.Time
}

var _ authports.AgentAuthenticator = (*Authenticators)(nil)

var _ authports.OwnerAuthenticator = (*Authenticators)(nil)

var _ authports.PeerAuthenticator = (*Authenticators)(nil)

func NewAuthenticators(store storageports.UnitOfWork, codec protocolports.CanonicalCodec, signatures protocolports.IdentitySignatures, opts AuthenticationOptions) (*Authenticators, error) {
	if store == nil || codec == nil || signatures == nil || !opts.InstanceID.Valid() || !opts.NodeRole.Valid() {
		return nil, domaincore.ErrInvalidArgument
	}
	return &Authenticators{store: store, codec: codec, signatures: signatures, opts: opts, now: time.Now}, nil
}

func (s *Authenticators) ready(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if s == nil || s.store == nil || s.codec == nil || s.signatures == nil || s.now == nil {
		return domaincore.ErrAuthenticationUnavailable
	}
	return ctx.Err()
}

func authenticationError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	for _, e := range []error{domaincore.ErrAuthenticationFailed, domaincore.ErrAuthenticationUnavailable, domaincore.ErrAuthenticationExpired, domaincore.ErrResourceLimited, domaincore.ErrInvalidArgument} {
		if errors.Is(err, e) {
			return e
		}
	}
	for _, e := range []error{domaincore.ErrNotFound, domaincore.ErrScopeMismatch, domaincore.ErrInvalidTransition, domaincore.ErrIdentitySignatureInvalid, domaincore.ErrIdentityKeyMismatch, domaincore.ErrInvalidIdentityPublicKey} {
		if errors.Is(err, e) {
			return domaincore.ErrAuthenticationFailed
		}
	}
	return domaincore.ErrAuthenticationUnavailable
}

// Closed internal request plan: only the four typed public methods below build
// these closures. No raw key/domain/decoder/callback is accepted from clients.
type authenticationRequest struct {
	replay            identitymodel.ReplayProof
	kind              identitymodel.PrincipalType
	header            identitymodel.MessageHeader
	request           identitymodel.RequestBinding
	issued, expiry    identitymodel.MessageTime
	agentID, deviceID string
	sender            domaincore.InstanceID
	role              domaincore.NodeRole
	shape             error
	verify            func(context.Context, identitymodel.IdentityPublicKey) error
	hash              func() (identitymodel.MessageDigest, error)
	encode            func() ([]byte, error)
}

type authenticationSnapshot struct {
	// Only principal revalidation populates this transaction-local result.
	localPolicy *policy.ManifestFields
	parent      storagemodel.InstanceMetadata
	wallet      storagemodel.WalletMetadata
	owner       identitymodel.OwnerCredential
	device      identitymodel.DeviceCredential
	agent       identitymodel.AgentCredential
}

func (a authenticationSnapshot) same(b authenticationSnapshot) bool {
	return a.parent == b.parent && a.wallet == b.wallet && a.owner == b.owner && a.device == b.device && a.agent.Ref == b.agent.Ref && a.agent.BindingVersion == b.agent.BindingVersion && a.agent.Key == b.agent.Key && a.agent.Status == b.agent.Status && a.agent.RecordVersion == b.agent.RecordVersion && slices.Equal(a.agent.Scopes, b.agent.Scopes)
}

func (v authenticationSnapshot) key(kind identitymodel.PrincipalType) identitymodel.CredentialKey {
	switch kind {
	case identitymodel.PrincipalAgent:
		return v.agent.Key
	case identitymodel.PrincipalOwner:
		return v.owner.Key
	default:
		return v.device.Key
	}
}

func (s *Authenticators) window(issued, expiry identitymodel.MessageTime) error {
	now := s.now().UTC()
	millis := now.UnixMilli()
	if now.IsZero() || millis < 0 || millis > int64(identitymodel.MaxMessageTime) {
		return domaincore.ErrAuthenticationUnavailable
	}
	if expiry <= issued || expiry-issued > identitymodel.MessageTime(maxAuthenticationProofLifetime.Milliseconds()) || int64(issued) > millis+authenticationClockSkew.Milliseconds() {
		return domaincore.ErrAuthenticationFailed
	}
	if int64(expiry) <= millis {
		return domaincore.ErrAuthenticationExpired
	}
	return nil
}

func (s *Authenticators) load(ctx context.Context, tx storageports.TxPorts, q authenticationRequest) (v authenticationSnapshot, err error) {
	v.parent, err = tx.Instances().Get(ctx, s.opts.InstanceID)
	if err != nil {
		return v, err
	}
	if v.parent.Validate() != nil || v.parent.ID != s.opts.InstanceID || v.parent.State != domaincore.InstanceInitialized || v.parent.NodeRole != s.opts.NodeRole || q.header.Resource.InstanceID != s.opts.InstanceID || q.header.Environment != v.parent.Environment {
		return v, domaincore.ErrAuthenticationFailed
	}
	if q.header.Resource.Kind == identitymodel.ResourceWallet {
		ref := domaincore.WalletRef{InstanceID: s.opts.InstanceID, WalletID: q.header.Resource.WalletID}
		v.wallet, err = tx.Wallets().Get(ctx, ref)
		if err != nil {
			return v, err
		}
		if v.wallet.Ref != ref || v.wallet.ValidateForInstance(v.parent) != nil {
			return v, domaincore.ErrAuthenticationFailed
		}
	}
	r := tx.Identity()
	version := identitymodel.CredentialVersion(q.header.CredentialVersion)
	switch q.kind {
	case identitymodel.PrincipalAgent:
		ref := identitymodel.AgentCredentialRef{Wallet: domaincore.WalletRef{InstanceID: s.opts.InstanceID, WalletID: q.header.Resource.WalletID}, AgentID: q.agentID, CredentialVersion: version}
		var resolve MPCAgentResolver
		if v.wallet.Mode == domaincore.WalletMPC2of2 {
			switch q.header.BodyType {
			case "address.derive.v1":
				resolve = s.opts.MPCAddressAgent
			case "transaction.cancel.v1", "transaction.speedup.v1", "transaction.cancel-own.v1", "transaction.nonce-repair.prepare.v1", "transaction.prepare.v1", "transaction.confirm.v1", "transaction.quota.v1", "transaction.signed-payload.v1", "transaction.read.v1", "transaction.wait.v1", "events.read.v1", "transaction.report-broadcast.v1", "transaction.reconcile.v1":
				resolve = s.opts.MPCTransactionAgent
			}
		}
		if resolve != nil {
			v.agent, err = resolve(ctx, tx, ref)
			if err != nil {
				return v, err
			}
			if v.agent.Validate() != nil || v.agent.Ref != ref || v.agent.Status != identitymodel.CredentialActive {
				return v, domaincore.ErrAuthenticationFailed
			}
			break
		}
		v.agent, err = r.GetAgent(ctx, ref)
		if err != nil {
			return v, err
		}
		if v.agent.Validate() != nil || v.agent.Ref != ref || v.agent.Status != identitymodel.CredentialActive {
			return v, domaincore.ErrAuthenticationFailed
		}
		active, e := r.GetActiveAgent(ctx, ref.Wallet)
		if e != nil {
			return v, e
		}
		if active.Validate() != nil || active.Ref != ref || active.BindingVersion != v.agent.BindingVersion || active.Key != v.agent.Key || active.Status != v.agent.Status || active.RecordVersion != v.agent.RecordVersion || !slices.Equal(active.Scopes, v.agent.Scopes) {
			return v, domaincore.ErrAuthenticationFailed
		}
		v.agent = v.agent.Clone()
	case identitymodel.PrincipalOwner:
		ref := identitymodel.OwnerCredentialRef{InstanceID: s.opts.InstanceID, CredentialVersion: version}
		v.owner, err = r.GetOwner(ctx, ref)
		if err != nil {
			return v, err
		}
		if v.owner.Validate() != nil || v.owner.Ref != ref || v.owner.Status != identitymodel.CredentialActive || uint64(version) != v.parent.OwnerPublicKeyVersion {
			return v, domaincore.ErrAuthenticationFailed
		}
		active, e := r.GetActiveOwner(ctx, s.opts.InstanceID)
		if e != nil {
			return v, e
		}
		if active != v.owner {
			return v, domaincore.ErrAuthenticationFailed
		}
	case identitymodel.PrincipalDevice:
		ref := identitymodel.DeviceCredentialRef{DeviceSubjectRef: identitymodel.DeviceSubjectRef{InstanceID: s.opts.InstanceID, DeviceID: q.deviceID}, CredentialVersion: version}
		v.device, err = r.GetDevice(ctx, ref)
		if err != nil {
			return v, err
		}
		if v.device.Validate() != nil || v.device.Ref != ref || v.device.Status != identitymodel.CredentialActive || v.device.SubjectInstanceID != q.sender || v.device.NodeRole != q.role {
			return v, domaincore.ErrAuthenticationFailed
		}
		active, e := r.GetActiveDevice(ctx, ref.DeviceSubjectRef)
		if e != nil {
			return v, e
		}
		if active != v.device {
			return v, domaincore.ErrAuthenticationFailed
		}
	default:
		return v, domaincore.ErrAuthenticationFailed
	}
	if v.key(q.kind).KeyID != q.header.KeyID {
		return v, domaincore.ErrAuthenticationFailed
	}
	return v, nil
}

// ProofHash v1 includes the supplied Signature, unlike SigningHash. Domains are
// exact typed constants validated above, separated by NUL; no caller API exists.
func authenticatedProofHash(d identitymodel.MessageDomain, wire []byte) identitymodel.MessageDigest {
	return identitymodel.ProofDigest(d, wire)
}

func (s *Authenticators) authenticate(ctx context.Context, q authenticationRequest) (principal identitymodel.PrincipalContext, err error) {
	if ctx == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	release, limitErr := op.Enter(ctx, op.Auth, "")
	if limitErr != nil {
		return nil, limitErr
	}
	defer release()

	defer func() {
		err = authenticationError(err)
		if err != nil {
			op.Event(ctx, op.Authentication, op.Failed, "")
		}
		if err != nil {
			principal = nil
		}
	}()
	if err = s.ready(ctx); err != nil {
		return nil, err
	}
	if q.shape != nil {
		return nil, domaincore.ErrAuthenticationFailed
	}
	ctx, cancel := context.WithTimeout(ctx, authenticationTimeout)
	defer cancel()
	if err = s.window(q.issued, q.expiry); err != nil {
		return nil, err
	}
	var before authenticationSnapshot
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error { var e error; before, e = s.load(tx.Context(), tx, q); return e })
	if err != nil {
		return nil, err
	}
	if err = q.verify(ctx, before.key(q.kind).PublicKey); err != nil {
		return nil, err
	}
	signing, err := q.hash()
	if err != nil || signing == (identitymodel.MessageDigest{}) {
		return nil, domaincore.ErrAuthenticationUnavailable
	}
	wire, err := q.encode()
	if err != nil || len(wire) == 0 {
		return nil, domaincore.ErrAuthenticationUnavailable
	}
	proof := authenticatedProofHash(q.header.Domain, wire)
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		latest, e := s.load(tx.Context(), tx, q)
		if e != nil {
			return e
		}
		if !before.same(latest) {
			return domaincore.ErrAuthenticationFailed
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = s.window(q.issued, q.expiry); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	p := &principalContext{kind: q.kind, registry: s.opts.InstanceID, resource: q.header.Resource, header: q.header, request: q.request, issued: q.issued, expiry: q.expiry, signing: signing, proof: proof, replay: q.replay}
	switch q.kind {
	case identitymodel.PrincipalAgent:
		p.id = before.agent.Ref.AgentID
		p.subject = s.opts.InstanceID
		p.credential = before.agent.Ref.CredentialVersion
		p.record = before.agent.Version
		p.binding = before.agent.BindingVersion
		p.scopes = slices.Clone(before.agent.Scopes)
	case identitymodel.PrincipalOwner:
		p.id = string(s.opts.InstanceID)
		p.subject = s.opts.InstanceID
		p.credential = before.owner.Ref.CredentialVersion
		p.record = before.owner.Version
	case identitymodel.PrincipalDevice:
		p.id = before.device.Ref.DeviceID
		p.subject = before.device.SubjectInstanceID
		p.role = before.device.NodeRole
		p.credential = before.device.Ref.CredentialVersion
		p.record = before.device.Version
	}
	if q.kind == identitymodel.PrincipalAgent {
		release, e := op.Enter(ctx, op.Agent, p.id)
		if e != nil {
			return nil, e
		}
		release()
	}
	return p, nil
}

func (s *Authenticators) VerifyAgentRequest(ctx context.Context, m identitymodel.SignedAgentRequest) (identitymodel.PrincipalContext, error) {
	return s.authenticate(ctx, authenticationRequest{kind: identitymodel.PrincipalAgent, replay: identitymodel.ReplayProof{MessageID: m.Message.Replay.MessageID, SessionID: m.Message.Replay.SessionID, Sequence: m.Message.Replay.Sequence}, header: m.Message.Header, request: m.Message.Request, issued: m.Message.Replay.IssuedAt, expiry: m.Message.Replay.Expiry, agentID: m.Message.AgentID, shape: m.Validate(), verify: func(c context.Context, k identitymodel.IdentityPublicKey) error {
		return s.signatures.VerifyAgentRequest(c, k, m)
	}, hash: func() (identitymodel.MessageDigest, error) { return s.codec.HashAgentRequest(m.Message) }, encode: func() ([]byte, error) { return s.codec.EncodeSignedAgentRequest(m) }})
}

func (s *Authenticators) VerifyOwnerCommand(ctx context.Context, m identitymodel.SignedOwnerCommand) (identitymodel.PrincipalContext, error) {
	return s.authenticate(ctx, authenticationRequest{kind: identitymodel.PrincipalOwner, replay: identitymodel.ReplayProof{MessageID: m.Message.MessageID, Sequence: m.Message.CommandSequence, PreviousCommandHash: m.Message.PreviousCommandHash}, header: m.Message.Header, request: m.Message.Request, issued: m.Message.IssuedAt, expiry: m.Message.Expiry, shape: m.Validate(), verify: func(c context.Context, k identitymodel.IdentityPublicKey) error {
		return s.signatures.VerifyOwnerCommand(c, k, m)
	}, hash: func() (identitymodel.MessageDigest, error) { return s.codec.HashOwnerCommand(m.Message) }, encode: func() ([]byte, error) { return s.codec.EncodeSignedOwnerCommand(m) }})
}

func (s *Authenticators) VerifyRecoveryCommand(ctx context.Context, m identitymodel.SignedRecoveryCommand) (identitymodel.PrincipalContext, error) {
	return s.authenticate(ctx, authenticationRequest{kind: identitymodel.PrincipalOwner, replay: identitymodel.ReplayProof{MessageID: m.Message.MessageID, Sequence: m.Message.CommandSequence, PreviousCommandHash: m.Message.PreviousCommandHash}, header: m.Message.Header, request: m.Message.Request, issued: m.Message.IssuedAt, expiry: m.Message.Expiry, shape: m.Validate(), verify: func(c context.Context, k identitymodel.IdentityPublicKey) error {
		return s.signatures.VerifyRecoveryCommand(c, k, m)
	}, hash: func() (identitymodel.MessageDigest, error) { return s.codec.HashRecoveryCommand(m.Message) }, encode: func() ([]byte, error) { return s.codec.EncodeSignedRecoveryCommand(m) }})
}

func (s *Authenticators) VerifyPeerEnvelope(ctx context.Context, m identitymodel.SignedPeerEnvelope) (identitymodel.PrincipalContext, error) {
	return s.authenticate(ctx, authenticationRequest{kind: identitymodel.PrincipalDevice, replay: identitymodel.ReplayProof{MessageID: m.Message.Replay.MessageID, SessionID: m.Message.Replay.SessionID, Sequence: m.Message.Replay.Sequence}, header: m.Message.Header, request: m.Message.Request, issued: m.Message.Replay.IssuedAt, expiry: m.Message.Replay.Expiry, deviceID: m.Message.SenderDeviceID, sender: m.Message.SenderInstanceID, role: m.Message.SenderRole, shape: m.Validate(), verify: func(c context.Context, k identitymodel.IdentityPublicKey) error {
		return s.signatures.VerifyPeerEnvelope(c, k, m)
	}, hash: func() (identitymodel.MessageDigest, error) { return s.codec.HashPeerEnvelope(m.Message) }, encode: func() ([]byte, error) { return s.codec.EncodeSignedPeerEnvelope(m) }})
}
