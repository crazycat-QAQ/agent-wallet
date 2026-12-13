package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peerModel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"strconv"
	"sync"
	"time"
)

type OwnerChecker interface {
	VerifyOwnerEvidence(context.Context, storage.TxPorts, core.OperationRef, identity.SignedOwnerCommand, identity.MessageDigest, identity.MessageDigest, []byte) error
	VerifyRecoveryCommand(context.Context, identity.SignedRecoveryCommand) (identity.PrincipalContext, error)
	VerifyOwnerCommand(context.Context, identity.SignedOwnerCommand) (identity.PrincipalContext, error)
	CurrentOwner(context.Context, storage.TxPorts, identity.PrincipalContext) (identity.OwnerCredential, error)
}
type ProtectedKeygen interface {
	VerifiedBackup(context.Context, storage.TxPorts, mpcsession.Record) (mpc.BackupIdentity, wm.ConfigBackup, error)
	CheckInput(model.OwnerTask, secret.SecretBytes, secret.SecretBytes) error
	SupportsBackup(model.BackupProtection) bool
	VerifyExport(context.Context, mpc.BackupIdentity, wm.ConfigBackup, secret.SecretBytes) error
	mpc.Protocol
	Provision(context.Context, secret.InstanceUnlockLease, model.TaskRecord, secret.SecretBytes, secret.SecretBytes) error
}

func (s *Sessions) keygenProgress(id core.OperationID, stage string) {
	if s.d.Logger != nil {
		s.d.Logger.Info("wallet creation", "trace", op.RequestTraceID(string(id)), "role", s.d.Role, "stage", stage)
	}
}

type SessionDependencies struct {
	Logger       *slog.Logger
	BackupChecks interface {
		Run(context.Context, management.Request, management.Input) (management.Result, error)
		VerifySealed(context.Context, management.Request, management.Input) (management.Result, error)
	}

	Networks           evm.Networks
	ReadyRPCs          func(context.Context, []chain.Selection) []chain.Selection
	Refresh            RefreshBackend
	Replacements       evmports.ReplacementCodec
	AuditCodec         protocol.AuditCodec
	AuditSignatures    protocol.AuditSignatures
	ExposureCodec      protocol.ExposureCodec
	ExposureSignatures protocol.ExposureSignatures
	RestoreSignature   func(context.Context, signing.SignatureCheckpoint, string, string, func(context.Context, storage.TxPorts) error) error
	ResultRecipient    func(context.Context, secret.InstanceUnlockLease, model.RecipientRef) ([32]byte, error)
	SealResult         func([32]byte, []byte, []byte) ([]byte, error)
	OpenResult         func(context.Context, secret.InstanceUnlockLease, model.RecipientRef, []byte, []byte, func([]byte) error) error
	OpenPayload        func(context.Context, core.WalletRef, string) (signing.SignatureCheckpoint, evm.SignedPayload, error)
	Assemble           func(context.Context, evm.TransactionPlan, signing.SignatureCheckpoint) (evm.SignedPayload, error)
	BeginSpendAudit    func(context.Context, secret.InstanceUnlockLease) (SpendAuditSession, error)
	Queries            evmports.QueryCodec
	Plans              evmports.PlanCodec
	RecoveryEvidence   func(context.Context, chain.Selection) (evmports.ChainEvidenceVerifier, func(), error)
	CheckCancellation  func(context.Context, evm.TransactionPlan, [33]byte, bool) error
	QuoteSpend         func(context.Context, evm.TransactionPlan) (evm.FeeQuote, error)
	VerifySpend        func(context.Context, core.WalletRef, identity.MessageDigest, evm.TransactionIntent, evm.ConfirmBody) error
	Intents            evmports.IntentCodec
	Confirmations      evmports.ConfirmationCodec
	FinalityRules      map[string]string
	ReadWalletLease    func(context.Context, core.WalletRef) core.NodeLeaseView
	CheckConfigLease   func(storage.TxPorts, core.WalletRef, identity.MessageDigest) error
	MPCWallets         auth.MPCWalletUnlocker
	ManagementCodec    protocol.ManagementCodec
	ChangePassword     func(context.Context, core.WalletRef, secret.PasswordChangeRequest, core.StateVersion, func(context.Context, func(storage.TxPorts) error) error) (secret.PasswordChangeResult, error)
	ResolvePassword    func(context.Context, secret.SecretScope, core.OperationID) (secret.PasswordChangeResult, error)
	OpenProtectorInput OwnerInputOpener
	OpenInput          OwnerInputOpener
	RecipientVersion   uint32
	Keygen             ProtectedKeygen
	KeygenRecovery     KeygenRecovery
	RoundSigner        keys.MPCRoundSigner
	Policies           protocol.PolicyManifestCodec
	PolicySignatures   protocol.PolicyManifestSignatures
	Rotations          keys.CredentialRotationService
	PeerCodec          protocol.PeeringCodec
	Materials          peerport.Materials
	Instance           core.InstanceID
	Environment        string
	Role               core.NodeRole
	Store              storage.UnitOfWork
	Authenticate       OwnerChecker
	Authorize          auth.APIAuthorizer
	Replay             auth.ReplayGuard
	Codec              protocol.PairingCodec
	Control            protocol.PairingControlCodec
	Identity           protocol.CanonicalCodec
	Signatures         protocol.IdentitySignatures
	LiveDeviceIdentity func(context.Context, secret.InstanceUnlockLease) (identity.DeviceIdentity, error)
	Devices            keys.DeviceKeyService
	Entropy            crypto.EntropySource
	Now                func() time.Time
	SigningDigest      func(context.Context, evm.TransactionPlan) ([32]byte, error)
	SpendPublic        func(context.Context, core.WalletRef, identity.MessageDigest, wm.DerivationPath) ([33]byte, error)
	VerifySignature    func(context.Context, [32]byte, [33]byte, [65]byte) error
	SealSignature      func(context.Context, signing.SignatureCheckpoint, string, string) error
	OpenSignature      func(context.Context, core.WalletRef, string) (signing.SignatureCheckpoint, error)
	BeginJournal       func(context.Context, secret.InstanceUnlockLease) (JournalSigner, error)
	BeginExposure      func(context.Context, secret.InstanceUnlockLease) (ExposureSigner, error)
	AppendCritical     func(context.Context, storage.TxPorts, JournalSigner, audit.Chain, string) (journal.SignedRecord, error)
	HashExposure       func(quota.SignedExposure) (quota.Hash, error)
	OutboxDestinations []outbox.Destination
}

// JournalSigner and ExposureSigner are the only capabilities the signing gate
// borrows. Bootstrap supplies the concrete audit and exposure adapters.
type JournalSigner interface {
	Identity() journal.Authority
	SignCritical(context.Context, storage.TxPorts, journal.Record) (journal.SignedRecord, error)
	Close()
}
type ExposureSigner interface {
	Identity() quota.Authority
	SignExposure(context.Context, storage.TxPorts, quota.ExposureReceipt) (quota.SignedExposure, error)
	Close()
}
type Sessions struct {
	// Only consecutive retries of the same verified expired confirmation are grouped.
	warningMu      sync.Mutex
	warningTrace   string
	warningExpiry  identity.MessageTime
	warningCount   uint64
	observationMu  sync.RWMutex
	discoveryHeads map[core.WalletID]observedHead
	leaseTimes     map[core.WalletRef]int64
	refreshInputs  sync.Map
	resultMu       sync.Mutex
	resultFlights  map[job.JobRef]*resultFlight
	d              SessionDependencies
	serial         chan struct{}
	caller         peerport.Caller
}

func NewSessions(d SessionDependencies) (*Sessions, error) {
	if !d.Instance.Valid() || !core.ValidToken(d.Environment, core.MaxEnvironmentBytes) || !d.Role.Valid() || d.Store == nil || d.Authenticate == nil || d.Authorize == nil || d.Replay == nil || d.Codec == nil || d.Control == nil || d.Identity == nil || d.Signatures == nil || d.Devices == nil || d.Entropy == nil || d.Now == nil {
		return nil, core.ErrInvalidArgument
	}
	return &Sessions{discoveryHeads: make(map[core.WalletID]observedHead), leaseTimes: make(map[core.WalletRef]int64), d: d, serial: make(chan struct{}, 1)}, nil
}
func (s *Sessions) enter(ctx context.Context) error {
	select {
	case s.serial <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Sessions) leave() { <-s.serial }
func (s *Sessions) owner(ctx context.Context, proof identity.SignedOwnerCommand, action identity.APIAction, hash identity.MessageDigest) (identity.PrincipalContext, error) {
	resource := identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: s.d.Instance}
	return s.ownerFor(ctx, proof, action, hash, resource)
}
func (s *Sessions) ownerFor(ctx context.Context, proof identity.SignedOwnerCommand, action identity.APIAction, hash identity.MessageDigest, resource identity.MessageResource) (identity.PrincipalContext, error) {
	h := proof.Message.Header
	r, ok := action.Permission()
	if !ok || h.Environment != s.d.Environment || h.BodyType != r.BodyType || h.BodyHash != hash || h.Resource != resource {
		return nil, core.ErrAuthenticationFailed
	}
	p, e := s.d.Authenticate.VerifyOwnerCommand(ctx, proof)
	if e != nil {
		return nil, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, action, resource); e != nil {
		return nil, e
	}
	return p, nil
}
func (s *Sessions) device(ctx context.Context, lease secret.InstanceUnlockLease) (identity.DeviceKeyHandle, error) {
	if lease.Validate() != nil || lease.InstanceID != s.d.Instance {
		return nil, core.ErrInstanceSealed
	}
	h, e := s.d.Devices.Open(ctx, lease)
	if e != nil {
		return nil, e
	}
	i := h.Identity()
	if i.InstanceID != s.d.Instance || i.Environment != s.d.Environment || i.NodeRole != s.d.Role {
		h.Destroy()
		return nil, core.ErrScopeMismatch
	}
	return h, nil
}
func (s *Sessions) checkDevices(d model.Devices, i identity.DeviceIdentity) error {
	if d.Validate() != nil {
		return core.ErrInvalidArgument
	}
	for _, v := range []model.Device{d.Local, d.Policy} {
		if _, e := s.d.Signatures.ParsePublicKey(v.Key.PublicKey[:]); e != nil {
			return e
		}
	}
	local := d.Local
	if s.d.Role == core.RolePolicy {
		local = d.Policy
	}
	if local.Instance != i.InstanceID || local.DeviceID != i.DeviceID() || local.Key.PublicKey != i.PublicKey || local.Key.KeyID != i.KeyID || uint64(local.CredentialVersion) != uint64(i.CredentialVersion) {
		return core.ErrScopeMismatch
	}
	return nil
}
func (s *Sessions) current(ctx context.Context, tx storage.TxPorts, p identity.PrincipalContext, i identity.DeviceIdentity) error {
	if _, e := s.d.Authenticate.CurrentOwner(ctx, tx, p); e != nil {
		return e
	}
	return s.deviceCurrent(ctx, tx, i)
}
func (s *Sessions) deviceCurrent(ctx context.Context, tx storage.TxPorts, i identity.DeviceIdentity) error {
	m, e := tx.Instances().Get(ctx, s.d.Instance)
	if e != nil {
		return e
	}
	if m.NodeRole != s.d.Role || m.Environment != s.d.Environment {
		return core.ErrScopeMismatch
	}
	d, e := tx.Identity().GetActiveDevice(ctx, identity.DeviceSubjectRef{InstanceID: s.d.Instance, DeviceID: i.DeviceID()})
	if e != nil {
		return e
	}
	if d.SubjectInstanceID != i.InstanceID || d.Key.KeyID != i.KeyID || d.Key.PublicKey != i.PublicKey || uint64(d.Ref.CredentialVersion) != uint64(i.CredentialVersion) {
		return core.ErrAuthenticationFailed
	}
	return nil
}
func (s *Sessions) known(ctx context.Context, op core.OperationID) (model.Record, bool, error) {
	var r model.Record
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		r, e = tx.Pairings().ByOperation(tx.Context(), core.OperationRef{Scope: core.OperationScope{InstanceID: s.d.Instance}, OperationID: op})
		return e
	})
	if errors.Is(e, core.ErrNotFound) {
		return model.Record{}, false, nil
	}
	return r, e == nil, e
}
func (s *Sessions) resume(ctx context.Context, p identity.PrincipalContext, proof identity.SignedOwnerCommand) (model.Record, error) {
	r, _, e := s.resumeWithDecision(ctx, p, proof)
	return r, e
}
func (s *Sessions) resumeWithDecision(ctx context.Context, p identity.PrincipalContext, proof identity.SignedOwnerCommand) (model.Record, model.Rejection, error) {
	r, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: core.OperationID(proof.Message.Request.RequestID), BodyType: proof.Message.Header.BodyType, BodyHash: proof.Message.Header.BodyHash}, func(context.Context, storage.TxPorts, core.OperationRef) ([]byte, error) {
		return nil, core.ErrIdempotencyConflict
	})
	if e != nil {
		return model.Record{}, model.NoRejection, e
	}
	var ack model.SessionAck
	if json.Unmarshal(r.Operation.Result, &ack) != nil {
		return model.Record{}, model.NoRejection, core.ErrStorageFailure
	}
	var record model.Record
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, e := s.d.Authenticate.CurrentOwner(tx.Context(), tx, p); e != nil {
			return e
		}
		var e error
		record, e = tx.Pairings().Get(tx.Context(), s.d.Instance, ack.PairingID)
		return e
	})
	return record, ack.Rejection, e
}
func (s *Sessions) sign(ctx context.Context, h identity.DeviceKeyHandle, session model.Session, previous identity.MessageDigest, p identity.PrincipalContext, proof identity.SignedOwnerCommand, request []byte, kind model.CheckpointKind, rejection model.Rejection) (model.Event, error) {
	c := model.Checkpoint{Instance: s.d.Instance, Session: session, PreviousHash: previous, RequestHash: p.BodyHash(), OwnerProofHash: p.ProofHash(), Kind: kind, Rejection: rejection}
	hash, e := s.d.Control.HashPairingCheckpoint(c)
	if e != nil {
		return model.Event{}, e
	}
	i := h.Identity()
	target := session.Authorization.Devices.Policy.Instance
	if s.d.Role == core.RolePolicy {
		target = session.Authorization.Devices.Local.Instance
	}
	now := session.UpdatedAt
	msg := identity.PeerEnvelope{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainPeerEnvelope, Environment: s.d.Environment, Resource: identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: target}, Algorithm: identity.AlgorithmEd25519, KeyID: i.KeyID, CredentialVersion: i.CredentialVersion, BodyType: model.CheckpointBodyType, BodyHash: hash}, SenderInstanceID: i.InstanceID, SenderDeviceID: i.DeviceID(), SenderRole: i.NodeRole, Replay: identity.SessionReplay{MessageID: "pairing-" + session.Authorization.PairingID + "-" + strconv.FormatUint(uint64(session.Version), 10), SessionID: "pairing-" + session.Authorization.PairingID, Sequence: uint64(session.Version), IssuedAt: now, Expiry: now + 15*60*1000}, Request: identity.RequestBinding{RequestID: proof.Message.Request.RequestID, IdempotencyKey: hex.EncodeToString(c.OwnerProofHash[:])}}
	dp, e := h.SignPeerEnvelope(ctx, msg)
	if e != nil {
		return model.Event{}, e
	}
	return model.Event{Checkpoint: c, DeviceProof: dp, OwnerProof: proof, RequestBody: append([]byte(nil), request...)}, nil
}
func (s *Sessions) commit(ctx context.Context, p identity.PrincipalContext, h identity.DeviceKeyHandle, event model.Event) (model.Record, error) {
	op := core.OperationID(event.OwnerProof.Message.Request.RequestID)
	r, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: op, BodyType: event.OwnerProof.Message.Header.BodyType, BodyHash: p.BodyHash()}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return nil, e
		}
		if e := tx.Pairings().Append(c, model.Head{Instance: s.d.Instance, PairingID: event.Checkpoint.Session.Authorization.PairingID, Version: event.Checkpoint.Session.Version - 1, Hash: event.Checkpoint.PreviousHash}, event); e != nil {
			return nil, e
		}
		now := s.d.Now()
		if !core.ValidTime(now) || now.UnixMilli() < int64(event.Checkpoint.Session.UpdatedAt) || uint64(now.UnixMilli()) >= uint64(event.OwnerProof.Message.Expiry) {
			return nil, core.ErrAuthenticationExpired
		}
		if event.Checkpoint.Kind != model.SessionExpired && uint64(now.UnixMilli()) >= uint64(event.Checkpoint.Session.Authorization.ExpiresAt) {
			return nil, core.ErrAuthenticationExpired
		}
		return json.Marshal(model.SessionAck{PairingID: event.Checkpoint.Session.Authorization.PairingID, Rejection: event.Checkpoint.Rejection})
	})
	if e != nil {
		return model.Record{}, e
	}
	var ack model.SessionAck
	if json.Unmarshal(r.Operation.Result, &ack) != nil {
		return model.Record{}, core.ErrStorageFailure
	}
	var record model.Record
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := s.current(tx.Context(), tx, p, h.Identity()); e != nil {
			return e
		}
		var e error
		record, e = tx.Pairings().Get(tx.Context(), s.d.Instance, ack.PairingID)
		return e
	})
	return record, e
}
func (s *Sessions) view(ctx context.Context, r model.Record) (model.View, error) {
	a := r.Event.Checkpoint.Session.Authorization
	b, e := s.d.Codec.EncodePairingAuthorization(a)
	if e != nil {
		return model.View{}, e
	}
	h, e := s.d.Codec.HashPairingAuthorization(a)
	if e != nil {
		return model.View{}, e
	}
	state := r.Event.Checkpoint.Session
	expired := s.d.Now().UnixMilli() >= int64(a.ExpiresAt)
	view := model.View{PairingID: a.PairingID, State: state.State, Version: state.Version, Attempts: state.Attempts, Expired: expired, OwnerAuthorized: state.State == model.Authorized && !expired, Authorization: b, AuthorizationHash: "0x" + hex.EncodeToString(h[:])}
	if s.d.PeerCodec != nil {
		binding, e := s.record(ctx, peerModel.InstanceBinding, a.PairingID)
		if e == nil {
			switch binding.Body.State {
			case "ACTIVE":
				view.State = model.Active
				view.PeerBound = true
				view.OwnerAuthorized = true
				own := a.Devices.Local
				if s.d.Role == core.RolePolicy {
					own = a.Devices.Policy
				}
				check := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
					d, e := tx.Identity().GetActiveDevice(tx.Context(), identity.DeviceSubjectRef{InstanceID: s.d.Instance, DeviceID: own.DeviceID})
					if e != nil {
						return e
					}
					if d.Key.KeyID != own.Key.KeyID || d.Ref.CredentialVersion != own.CredentialVersion {
						return core.ErrIdentityKeyMismatch
					}
					return nil
				})
				if check != nil && !errors.Is(check, core.ErrIdentityKeyMismatch) && !errors.Is(check, core.ErrNotFound) {
					return model.View{}, check
				}
				if check != nil {
					view.PeerBound = false
					view.OwnerAuthorized = false
					view.RecoveryRequired = true
					view.BlockedReason = "DEVICE_CHANGED"
				}
				view.Expired = false
			case "COMMITTING":
				view.State = model.Committing
			case "REVOKED", "CONFLICT":
				view.PeerBound = false
				view.OwnerAuthorized = false
				view.RecoveryRequired = true
				view.BlockedReason = "PEER_BINDING_REVOKED"
			}
		}
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return model.View{}, e
		}
	}
	return view, nil
}
func (s *Sessions) Prepare(ctx context.Context, lease secret.InstanceUnlockLease, q model.DraftRequest) (out model.View, err error) {
	if s == nil || ctx == nil || q.Body.Validate() != nil || q.Body.Environment != s.d.Environment || q.Body.Instance != s.d.Instance || q.Proof.Message.Request.RequestID != string(q.Body.OperationID) {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	hash, e := s.d.Control.HashPairingDraft(q.Body)
	if e != nil {
		return out, e
	}
	p, e := s.owner(ctx, q.Proof, identity.ActionPairingDraft, hash)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	if e = s.checkDevices(q.Body.Devices, h.Identity()); e != nil {
		return out, e
	}
	if _, known, e := s.known(ctx, q.Body.OperationID); e != nil {
		return out, e
	} else if known {
		r, e := s.resume(ctx, p, q.Proof)
		if e != nil {
			return out, e
		}
		return s.view(ctx, r)
	}
	var random [32]byte
	n, e := s.d.Entropy.Read(random[:])
	if e != nil || n != len(random) || random == [32]byte{} {
		return out, core.ErrEntropyFailure
	}
	now := s.d.Now().UTC()
	if !core.ValidTime(now) {
		return out, core.ErrInvalidTransition
	}
	a := model.Authorization{Environment: s.d.Environment, PairingID: hex.EncodeToString(random[:]), Devices: q.Body.Devices, IssuedAt: identity.MessageTime(now.UnixMilli()), ExpiresAt: identity.MessageTime(now.Add(time.Duration(q.Body.LifetimeSeconds) * time.Second).UnixMilli())}
	session := model.Session{Authorization: a, State: model.Created, Version: 1, UpdatedAt: a.IssuedAt}
	raw, e := s.d.Control.EncodePairingDraft(q.Body)
	if e != nil {
		return out, e
	}
	event, e := s.sign(ctx, h, session, identity.MessageDigest{}, p, q.Proof, raw, model.DraftCreated, model.NoRejection)
	if e != nil {
		return out, e
	}
	r, e := s.commit(ctx, p, h, event)
	if e != nil {
		return out, e
	}
	return s.view(ctx, r)
}
func (s *Sessions) Read(ctx context.Context, lease secret.InstanceUnlockLease, q model.ReadRequest) (out model.View, err error) {
	if s == nil || ctx == nil || q.Body.Validate() != nil || q.Body.Instance != s.d.Instance || q.Body.Environment != s.d.Environment || q.Proof.Message.Request.RequestID != string(q.Body.OperationID) {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	hash, e := s.d.Control.HashPairingRead(q.Body)
	if e != nil {
		return out, e
	}
	p, e := s.owner(ctx, q.Proof, identity.ActionPairingRead, hash)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	_, e = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: q.Body.OperationID, BodyType: q.Proof.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return nil, e
		}
		if _, e := tx.Pairings().Get(c, s.d.Instance, q.Body.PairingID); e != nil {
			return nil, e
		}
		return json.Marshal(model.SessionAck{PairingID: q.Body.PairingID, Rejection: model.NoRejection})
	})
	if e != nil {
		return out, e
	}
	var r model.Record
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := s.current(tx.Context(), tx, p, h.Identity()); e != nil {
			return e
		}
		var e error
		r, e = tx.Pairings().Get(tx.Context(), s.d.Instance, q.Body.PairingID)
		return e
	})
	if e != nil {
		return out, e
	}
	return s.view(ctx, r)
}
