package pairing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strconv"
)

func (s *Sessions) record(ctx context.Context, kind model.Kind, id string) (out model.SignedRecord, err error) {
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		out, e = tx.Peering().Get(tx.Context(), s.d.Instance, kind, id)
		return e
	})
	return
}
func (s *Sessions) recordHead(ctx context.Context, kind model.Kind, id string) (model.Head, error) {
	r, e := s.record(ctx, kind, id)
	if errors.Is(e, core.ErrNotFound) {
		return model.Head{Instance: s.d.Instance, Kind: kind, ID: id}, nil
	}
	if e != nil {
		return model.Head{}, e
	}
	h, e := s.d.PeerCodec.HashPeerRecord(r.Body)
	return model.Head{Instance: s.d.Instance, Kind: kind, ID: id, Version: r.Body.Version, Hash: h}, e
}

// Task-based pairing has a separate replay namespace from legacy instance commands.
func (s *Sessions) pairAuthority(ctx context.Context, tx storage.TxPorts, pid string) (base.Session, core.StateVersion, error) {
	old, e := tx.Pairings().Get(ctx, s.d.Instance, pid)
	if !errors.Is(e, core.ErrNotFound) {
		return old.Event.Checkpoint.Session, old.Event.OwnerProof.Message.Header.CredentialVersion, e
	}
	grant, e := tx.OwnerTasks().Pair(ctx, s.d.Instance, pid)
	if e != nil {
		return base.Session{}, 0, e
	}
	hash, e := s.d.Codec.HashPairingAuthorization(grant.Task.Pair)
	return base.Session{Authorization: grant.Task.Pair, AuthorizationHash: hash, State: base.Authorized}, grant.Proof.Message.Header.CredentialVersion, e
}
func (s *Sessions) approval(ctx context.Context, tx storage.TxPorts, pid string, own identity.DeviceIdentity) (base.Authorization, error) {
	session, ownerVersion, e := s.pairAuthority(ctx, tx, pid)
	if e != nil {
		return base.Authorization{}, e
	}
	if e = s.checkDevices(session.Authorization.Devices, own); e != nil {
		return base.Authorization{}, e
	}
	if session.AuthorizationHash == (identity.MessageDigest{}) {
		return base.Authorization{}, core.ErrAuthorizationDenied
	}
	remote := session.Authorization.Devices.Policy
	if s.d.Role == core.RolePolicy {
		remote = session.Authorization.Devices.Local
	}
	revoked, e := tx.Peering().Get(ctx, s.d.Instance, model.DeviceRevocation, deviceRevocationID(remote))
	if e == nil {
		var tomb revokedDevice
		if json.Unmarshal(revoked.Body.Payload, &tomb) != nil {
			return base.Authorization{}, core.ErrStorageFailure
		}
		if remote.CredentialVersion <= tomb.Device.CredentialVersion {
			return base.Authorization{}, core.ErrAuthorizationDenied
		}
	} else if !errors.Is(e, core.ErrNotFound) {
		return base.Authorization{}, e
	}
	currentPeers, x := peerRecords(ctx, tx.Peering(), s.d.Instance, model.InstanceBinding)
	if x != nil {
		return base.Authorization{}, x
	}
	for _, candidate := range currentPeers {
		if candidate.Body.State != "ACTIVE" || candidate.Body.PairingID == pid {
			continue
		}
		var state instanceState
		if json.Unmarshal(candidate.Body.Payload, &state) != nil {
			return base.Authorization{}, core.ErrStorageFailure
		}
		d := state.Binding.Devices.Policy
		if s.d.Role == core.RolePolicy {
			d = state.Binding.Devices.Local
		}
		if d.Instance == remote.Instance && d.DeviceID == remote.DeviceID && d.CredentialVersion > remote.CredentialVersion {
			return base.Authorization{}, core.ErrAuthorizationDenied
		}
	}
	committed := false
	b, e := tx.Peering().Get(ctx, s.d.Instance, model.InstanceBinding, pid)
	if e == nil {
		if b.Body.State == "REVOKED" || b.Body.State == "CONFLICT" {
			return base.Authorization{}, core.ErrAuthorizationDenied
		}
		committed = b.Body.State == "ACTIVE" || b.Body.State == "COMMITTING"
	} else if !errors.Is(e, core.ErrNotFound) {
		return base.Authorization{}, e
	}
	if !committed {
		now := identity.MessageTime(s.d.Now().UnixMilli())
		if session.State != base.Authorized {
			return base.Authorization{}, core.ErrAuthenticationExpired
		}
		// The bootstrap permission also ends at the enclosing grant deadline.
		grant, x := tx.OwnerTasks().Pair(ctx, s.d.Instance, pid)
		if x == nil {
			until := grant.Task.ExpiresAt
			if grant.Renewal != nil {
				until = grant.Renewal.Until
			}
			if now >= until {
				return base.Authorization{}, core.ErrAuthenticationExpired
			}
		} else if !errors.Is(x, core.ErrNotFound) {
			return base.Authorization{}, x
		}
		if now >= session.Authorization.ExpiresAt {
			grant, x := tx.OwnerTasks().Pair(ctx, s.d.Instance, pid)
			if x != nil || grant.Renewal == nil || now < grant.Renewal.From || now >= grant.Renewal.Until {
				return base.Authorization{}, core.ErrAuthenticationExpired
			}
		}
		owner, e := tx.Identity().GetActiveOwner(ctx, s.d.Instance)
		if e != nil || uint64(owner.Ref.CredentialVersion) != uint64(ownerVersion) {
			return base.Authorization{}, core.ErrAuthorizationDenied
		}
	}
	return session.Authorization, nil
}
func (s *Sessions) signRecord(ctx context.Context, h identity.DeviceKeyHandle, head model.Head, pid, state string, payload []byte, source identity.MessageDigest, op string) (model.SignedRecord, error) {
	i := h.Identity()
	var a base.Authorization
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		if state == "REVOKED" {
			r, _, x := s.pairAuthority(tx.Context(), tx, pid)
			a = r.Authorization
			return x
		}
		a, e = s.approval(tx.Context(), tx, pid, i)
		return e
	})
	if e != nil {
		return model.SignedRecord{}, e
	}
	return s.signRecordFor(ctx, h, head, a, state, payload, source, op)
}
func (s *Sessions) signRecordFor(ctx context.Context, h identity.DeviceKeyHandle, head model.Head, a base.Authorization, state string, payload []byte, source identity.MessageDigest, op string) (model.SignedRecord, error) {
	i := h.Identity()
	b := model.Record{Instance: s.d.Instance, Environment: s.d.Environment, PairingID: a.PairingID, Kind: head.Kind, ID: head.ID, Version: head.Version + 1, PreviousHash: head.Hash, State: state, Payload: append([]byte(nil), payload...), SourceHash: source, UpdatedAt: identity.MessageTime(s.d.Now().UnixMilli())}
	bh, e := s.d.PeerCodec.HashPeerRecord(b)
	if e != nil {
		return model.SignedRecord{}, e
	}
	target := a.Devices.Policy.Instance
	if i.NodeRole == core.RolePolicy {
		target = a.Devices.Local.Instance
	}
	scope := sha256.Sum256([]byte(string(head.Kind) + "\x00" + head.ID))
	short := hex.EncodeToString(scope[:])
	m := identity.PeerEnvelope{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainPeerEnvelope, Environment: s.d.Environment, Resource: identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: target}, Algorithm: identity.AlgorithmEd25519, KeyID: i.KeyID, CredentialVersion: i.CredentialVersion, BodyType: model.RecordBodyType, BodyHash: bh}, SenderInstanceID: i.InstanceID, SenderDeviceID: i.DeviceID(), SenderRole: i.NodeRole, Replay: identity.SessionReplay{MessageID: "peer-record-" + short + "-" + strconv.FormatUint(uint64(b.Version), 10), SessionID: "peer-record-" + short, Sequence: uint64(b.Version), IssuedAt: b.UpdatedAt, Expiry: b.UpdatedAt + 15*60*1000}, Request: identity.RequestBinding{RequestID: op, IdempotencyKey: hex.EncodeToString(source[:])}}
	p, e := h.SignPeerEnvelope(ctx, m)
	if e != nil {
		return model.SignedRecord{}, e
	}
	return model.SignedRecord{Body: b, Proof: p}, nil
}
func (s *Sessions) peerOwner(ctx context.Context, q model.OwnerRequest, action identity.APIAction) (identity.PrincipalContext, error) {
	if q.Body.Validate() != nil || q.Body.Instance != s.d.Instance || q.Body.Environment != s.d.Environment || q.Proof.Message.Request.RequestID != string(q.Body.OperationID) {
		return nil, core.ErrInvalidArgument
	}
	h, e := s.d.PeerCodec.HashPeerCommand(q.Body)
	if e != nil {
		return nil, e
	}
	return s.owner(ctx, q.Proof, action, h)
}
func (s *Sessions) ownerResult(ctx context.Context, p identity.PrincipalContext, q model.OwnerRequest, effect func(context.Context, storage.TxPorts) error, result model.Result) (model.Result, error) {
	r, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: q.Body.OperationID, BodyType: q.Proof.Message.Header.BodyType, BodyHash: p.BodyHash()}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, p); e != nil {
			return nil, e
		}
		if e := effect(c, tx); e != nil {
			return nil, e
		}
		return json.Marshal(result)
	})
	if e != nil {
		return model.Result{}, e
	}
	var out model.Result
	if json.Unmarshal(r.Operation.Result, &out) != nil {
		return model.Result{}, core.ErrStorageFailure
	}
	return out, nil
}
func (s *Sessions) IssueCertificate(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (out model.Result, err error) {
	if s == nil || ctx == nil || s.d.Materials == nil || s.d.PeerCodec == nil || q.Body.Action != model.CertificateIssue {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPeerCertificate)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	// Check the existing operation before generating a new TLS key.
	var oldResult []byte
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := s.current(tx.Context(), tx, p, h.Identity()); e != nil {
			return e
		}
		op, e := tx.Operations().Get(tx.Context(), core.OperationRef{Scope: core.OperationScope{InstanceID: s.d.Instance}, OperationID: q.Body.OperationID})
		if e == nil {
			oldResult = op.Result
		}
		return e
	})
	if e == nil && len(oldResult) > 0 {
		return s.ownerResult(ctx, p, q, func(context.Context, storage.TxPorts) error { return core.ErrIdempotencyConflict }, out)
	}
	if e != nil && !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	var a base.Authorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = s.approval(tx.Context(), tx, q.Body.PairingID, h.Identity())
		return e
	})
	if e != nil {
		return out, e
	}
	head, e := s.recordHead(ctx, model.CertificateRecord, q.Body.PairingID)
	if e != nil {
		return out, e
	}
	if q.Body.Version != head.Version+1 {
		return out, core.ErrVersionConflict
	}
	cert, envelope, e := s.d.Materials.Create(ctx, lease, a, h.Identity(), q.Proof, uint64(q.Body.Version))
	if e != nil {
		return out, e
	}
	payload, e := json.Marshal(cert)
	if e != nil {
		return out, e
	}
	record, e := s.signRecord(ctx, h, head, q.Body.PairingID, "ACTIVE", payload, p.ProofHash(), string(q.Body.OperationID))
	if e != nil {
		return out, e
	}
	hash, e := s.d.PeerCodec.HashPeerRecord(record.Body)
	if e != nil {
		return out, e
	}
	out = model.Result{State: "CERTIFICATE_READY", Version: record.Body.Version, Hash: "0x" + hex.EncodeToString(hash[:]), Payload: cert.DER}
	return s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return e
		}
		if _, e := s.approval(c, tx, q.Body.PairingID, h.Identity()); e != nil {
			return e
		}
		if _, e := tx.Secrets().Put(c, cert.Secret, nil, envelope); e != nil {
			return e
		}
		return tx.Peering().Append(c, head, record)
	}, out)
}
