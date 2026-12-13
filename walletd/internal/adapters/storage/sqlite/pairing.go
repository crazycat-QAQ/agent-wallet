//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
)

type pairingRepository struct{ scope *transactionScope }

func verifyPairingEvent(ctx context.Context, tx *sql.Tx, e model.Event, running bool) (identity.MessageDigest, error) {
	bad := func() (identity.MessageDigest, error) {
		return identity.MessageDigest{}, core.ErrStorageFailure
	}
	c := e.Checkpoint
	s := c.Session
	if c.Validate() != nil || len(e.RequestBody) == 0 || len(e.RequestBody) > 8192 {
		return bad()
	}
	i, err := requireInstance(ctx, tx, c.Instance)
	if err != nil {
		return identity.MessageDigest{}, err
	}
	if i.Environment != s.Authorization.Environment {
		return bad()
	}
	codec, _ := canonical.NewPairingCodec()
	pc, _ := canonical.New()
	sig, _ := crypt.New(pc)
	var requestHash identity.MessageDigest
	var bodyType identity.BodyType
	if c.Kind == model.DraftCreated {
		b, x := codec.DecodePairingDraft(e.RequestBody)
		if x != nil {
			return bad()
		}
		requestHash, err = codec.HashPairingDraft(b)
		bodyType = "instance.pair.prepare.v1"
		if b.Instance != c.Instance || b.OperationID != core.OperationID(e.OwnerProof.Message.Request.RequestID) || b.Environment != s.Authorization.Environment || b.Devices != s.Authorization.Devices || b.LifetimeSeconds*1000 != uint64(s.Authorization.ExpiresAt-s.Authorization.IssuedAt) {
			return bad()
		}
	} else {
		b, x := codec.DecodePairingAuthorization(e.RequestBody)
		if x != nil {
			return bad()
		}
		requestHash, err = codec.HashPairingAuthorization(b)
		bodyType = "instance.pair.v1"
		if b.PairingID != s.Authorization.PairingID {
			return bad()
		}
		if c.Kind == model.OwnerAuthorized && (b != s.Authorization || s.AuthorizationHash != requestHash) {
			return bad()
		}
		if c.Kind == model.AttemptRejected && b == s.Authorization {
			return bad()
		}
	}
	if err != nil || requestHash != c.RequestHash {
		return bad()
	}
	opMsg := e.OwnerProof.Message
	h := opMsg.Header
	resource := identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: c.Instance}
	if h.Domain != identity.DomainOwnerCommand || h.Resource != resource || h.Environment != i.Environment || h.BodyType != bodyType || h.BodyHash != requestHash {
		return bad()
	}
	owner, err := getOwner(ctx, tx, identity.OwnerCredentialRef{InstanceID: c.Instance, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)})
	if err != nil || owner.Key.KeyID != h.KeyID {
		return bad()
	}
	if running {
		current, x := scanOwner(tx.QueryRowContext(ctx, "SELECT "+ownerColumns+" FROM main.owner_credentials WHERE instance_id=? AND status='ACTIVE'", c.Instance))
		if x != nil || current.Ref != owner.Ref || current.Status != identity.CredentialActive {
			return bad()
		}
	}
	if sig.VerifyOwnerCommand(ctx, owner.Key.PublicKey, e.OwnerProof) != nil {
		return bad()
	}
	ownerRaw, err := pc.EncodeSignedOwnerCommand(e.OwnerProof)
	if err != nil {
		return bad()
	}
	proofHash := identity.MessageDigest(authenticatedEnvelopeHash(identity.DomainOwnerCommand, ownerRaw))
	if proofHash != c.OwnerProofHash {
		return bad()
	}
	rr, err := readReplay(ctx, tx, identity.ReplayRef{Subject: identity.ReplaySubject{InstanceID: c.Instance, Kind: identity.PrincipalOwner, PrincipalID: string(c.Instance), CredentialVersion: owner.Ref.CredentialVersion}, MessageID: opMsg.MessageID})
	sh, x := pc.HashOwnerCommand(opMsg)
	if err != nil || x != nil || rr.OperationID != core.OperationID(opMsg.Request.RequestID) || rr.ProofHash != proofHash || rr.SigningHash != sh || rr.Domain != h.Domain || rr.Proof.Sequence != opMsg.CommandSequence || rr.Proof.PreviousCommandHash != opMsg.PreviousCommandHash || rr.Idempotency.Key != opMsg.Request.IdempotencyKey || rr.RequestID != opMsg.Request.RequestID {
		return bad()
	}
	if s.UpdatedAt > opMsg.Expiry || uint64(s.UpdatedAt)+30000 < uint64(opMsg.IssuedAt) {
		return bad()
	}
	opRef := core.OperationRef{Scope: core.OperationScope{InstanceID: c.Instance}, OperationID: core.OperationID(opMsg.Request.RequestID)}
	op, err := readOperation(ctx, tx, opRef)
	if err != nil {
		return bad()
	}
	if op.Kind != core.OperationAuthenticatedRequest || running && op.State != core.OperationRunning || !running && op.State != core.OperationSucceeded {
		return bad()
	}
	if !running {
		ack, _ := json.Marshal(model.SessionAck{PairingID: s.Authorization.PairingID, Rejection: c.Rejection})
		if !bytes.Equal(ack, op.Result) {
			return bad()
		}
	}
	msg := e.DeviceProof.Message
	target := s.Authorization.Devices.Policy.Instance
	if i.NodeRole == core.RolePolicy {
		target = s.Authorization.Devices.Local.Instance
	}
	peerResource := identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: target}
	dh := msg.Header
	if msg.Validate() != nil || dh.BodyType != model.CheckpointBodyType || dh.Environment != i.Environment || dh.Resource != peerResource || msg.SenderInstanceID != c.Instance || msg.SenderRole != i.NodeRole || msg.Replay.SessionID != "pairing-"+s.Authorization.PairingID || msg.Replay.Sequence != uint64(s.Version) || msg.Replay.IssuedAt != s.UpdatedAt || msg.Request.RequestID != opMsg.Request.RequestID || msg.Request.IdempotencyKey != hex.EncodeToString(proofHash[:]) {
		return bad()
	}
	ch, err := codec.HashPairingCheckpoint(c)
	if err != nil || ch != dh.BodyHash {
		return bad()
	}
	dev, err := getDevice(ctx, tx, identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: c.Instance, DeviceID: msg.SenderDeviceID}, CredentialVersion: identity.CredentialVersion(dh.CredentialVersion)})
	if err != nil || dev.SubjectInstanceID != c.Instance || dev.NodeRole != i.NodeRole || dev.Key.KeyID != dh.KeyID {
		return bad()
	}
	if running {
		active, x := scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM main.device_credentials WHERE instance_id=? AND device_id=? AND status='ACTIVE'", c.Instance, dev.Ref.DeviceID))
		if x != nil || active.Ref != dev.Ref || active.Status != identity.CredentialActive {
			return bad()
		}
	}
	if sig.VerifyPeerEnvelope(ctx, dev.Key.PublicKey, e.DeviceProof) != nil {
		return bad()
	}
	raw, err := pc.EncodeSignedPeerEnvelope(e.DeviceProof)
	if err != nil {
		return bad()
	}
	return model.CheckpointDigest(raw)
}

func readPairing(ctx context.Context, tx *sql.Tx, instance core.InstanceID, id string) (out model.Record, err error) {
	bad := func() (model.Record, error) { return model.Record{}, core.ErrStorageFailure }
	if !instance.Valid() || len(id) != 64 {
		return model.Record{}, core.ErrInvalidArgument
	}
	reads := peerReads(ctx)
	if reads != nil && reads.pair != nil && reads.pair.Instance == instance && reads.pair.Event.Checkpoint.Session.Authorization.PairingID == id {
		return reads.pair.Clone(), nil
	}
	var sessionRaw, head []byte
	var environment, state string
	var version, attempts, issued, expiry, updated int64
	err = tx.QueryRowContext(ctx, "SELECT creation_operation_id,environment,state,version,attempts,issued_at,expires_at,updated_at,session,checkpoint_hash FROM main.pairing_sessions WHERE instance_id=? AND pairing_id=?", instance, id).Scan(&out.Creation, &environment, &state, &version, &attempts, &issued, &expiry, &updated, &sessionRaw, &head)
	if err != nil {
		return model.Record{}, rowError(err)
	}
	if version < 1 || version > model.MaxCheckpoints || len(head) != 32 {
		return bad()
	}
	codec, _ := canonical.NewPairingCodec()
	pc, _ := canonical.New()
	s, err := codec.DecodePairingSession(sessionRaw)
	if err != nil || s.Authorization.PairingID != id || s.Authorization.Environment != environment || string(s.State) != state || int64(s.Version) != version || int64(s.Attempts) != attempts || int64(s.Authorization.IssuedAt) != issued || int64(s.Authorization.ExpiresAt) != expiry || int64(s.UpdatedAt) != updated {
		return bad()
	}
	rows, err := tx.QueryContext(ctx, "SELECT version,operation_id,checkpoint,device_proof,owner_proof,request_body,event_hash FROM main.pairing_session_events WHERE instance_id=? AND pairing_id=? ORDER BY version", instance, id)
	if err != nil {
		return model.Record{}, err
	}
	type stored struct {
		version       int64
		op            string
		c, d, o, r, h []byte
	}
	var entries []stored
	for rows.Next() {
		var v stored
		if err = rows.Scan(&v.version, &v.op, &v.c, &v.d, &v.o, &v.r, &v.h); err != nil {
			rows.Close()
			return bad()
		}
		entries = append(entries, v)
		if len(entries) > model.MaxCheckpoints {
			rows.Close()
			return bad()
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return model.Record{}, err
	}
	if len(entries) != int(version) {
		return bad()
	}
	var previous model.Session
	var previousHash identity.MessageDigest
	for j, v := range entries {
		if v.version != int64(j+1) || len(v.h) != 32 {
			return bad()
		}
		c, x := codec.DecodePairingCheckpoint(v.c)
		if x != nil || c.Instance != instance || c.Session.Authorization.PairingID != id || c.Session.Version != core.StateVersion(v.version) || c.PreviousHash != previousHash {
			return bad()
		}
		d, x := pc.DecodeSignedPeerEnvelope(v.d)
		if x != nil {
			return bad()
		}
		o, x := pc.DecodeSignedOwnerCommand(v.o)
		if x != nil || o.Message.Request.RequestID != v.op {
			return bad()
		}
		e := model.Event{Checkpoint: c, DeviceProof: d, OwnerProof: o, RequestBody: v.r}
		h, x := verifyPairingEvent(ctx, tx, e, false)
		if x != nil || !bytes.Equal(h[:], v.h) {
			return bad()
		}
		if j == 0 {
			if c.Session.Version != 1 || c.Kind != model.DraftCreated && c.Kind != model.OwnerAuthorized || core.OperationID(v.op) != out.Creation {
				return bad()
			}
		} else if model.CheckCheckpointAdvance(previous, c) != nil {
			return bad()
		}
		previous, previousHash = c.Session, h
		out.Event = e
	}
	if previous != s || !bytes.Equal(previousHash[:], head) {
		return bad()
	}
	out.Instance = instance
	out.Hash = previousHash
	if reads != nil {
		saved := out.Clone()
		reads.pair = &saved
	}
	return out, nil
}
func (r *pairingRepository) Get(ctx context.Context, instance core.InstanceID, id string) (out model.Record, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = readPairing(ctx, tx, instance, id)
		return e
	})
	if err != nil {
		out = model.Record{}
	}
	return
}
func (r *pairingRepository) ByOperation(ctx context.Context, ref core.OperationRef) (out model.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil || ref.Scope.WalletID != "" {
			return core.ErrInvalidArgument
		}
		var id string
		e := tx.QueryRowContext(ctx, "SELECT pairing_id FROM main.pairing_session_events WHERE instance_id=? AND operation_id=?", ref.Scope.InstanceID, ref.OperationID).Scan(&id)
		if e != nil {
			return rowError(e)
		}
		out, e = readPairing(ctx, tx, ref.Scope.InstanceID, id)
		return e
	})
	if err != nil {
		out = model.Record{}
	}
	return
}
func (r *pairingRepository) Outstanding(ctx context.Context, instance core.InstanceID, now identity.MessageTime) (out uint64, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, e := requireInstance(ctx, tx, instance); e != nil {
			return e
		}
		return tx.QueryRowContext(ctx, "SELECT count(*) FROM main.pairing_sessions WHERE instance_id=? AND ((state IN ('CREATED','AUTHORIZED','CONNECTING') AND expires_at>?) OR state='COMMITTING')", instance, uint64(now)).Scan(&out)
	})
	if err != nil {
		out = 0
	}
	return
}
func (r *pairingRepository) Append(ctx context.Context, head model.Head, event model.Event) error {
	event = event.Clone()
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		c := event.Checkpoint
		s := c.Session
		if head.Validate() != nil || head.Instance != c.Instance || head.PairingID != s.Authorization.PairingID || head.Version+1 != s.Version {
			return core.ErrInvalidArgument
		}
		if head.Version == 0 {
			var count int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM owner_wallet_tasks WHERE instance_id=? AND pairing_id=? AND establish_pair=1", head.Instance, head.PairingID).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				return core.ErrAlreadyExists
			}
		}
		expected := head.Hash
		h, e := verifyPairingEvent(ctx, tx, event, true)
		if e != nil {
			return e
		}
		old, e := readPairing(ctx, tx, c.Instance, s.Authorization.PairingID)
		if e == nil {
			if expected != old.Hash || c.PreviousHash != old.Hash {
				return core.ErrVersionConflict
			}
			if e = model.CheckCheckpointAdvance(old.Event.Checkpoint.Session, c); e != nil {
				return e
			}
			if c.Kind == model.AttemptRejected && s.Attempts != old.Event.Checkpoint.Session.Attempts+1 {
				return core.ErrInvalidTransition
			}
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		} else {
			if expected != (identity.MessageDigest{}) || s.Version != 1 || c.PreviousHash != (identity.MessageDigest{}) || c.Kind != model.DraftCreated && c.Kind != model.OwnerAuthorized {
				return core.ErrInvalidTransition
			}
			var count int
			if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.pairing_sessions WHERE instance_id=? AND ((state IN ('CREATED','AUTHORIZED','CONNECTING') AND expires_at>?) OR state='COMMITTING')", c.Instance, uint64(s.UpdatedAt)).Scan(&count); e != nil {
				return e
			}
			if count >= model.MaxOutstandingSessions {
				return core.ErrInvalidTransition
			}
		}
		codec, _ := canonical.NewPairingCodec()
		pc, _ := canonical.New()
		sessionRaw, e := codec.EncodePairingSession(s)
		if e != nil {
			return e
		}
		if s.Version == 1 {
			_, e = tx.ExecContext(ctx, "INSERT INTO main.pairing_sessions(instance_id,pairing_id,creation_operation_id,environment,state,version,attempts,issued_at,expires_at,updated_at,session,checkpoint_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", c.Instance, s.Authorization.PairingID, event.OwnerProof.Message.Request.RequestID, s.Authorization.Environment, string(s.State), uint64(s.Version), s.Attempts, uint64(s.Authorization.IssuedAt), uint64(s.Authorization.ExpiresAt), uint64(s.UpdatedAt), sessionRaw, h[:])
		} else {
			var result sql.Result
			result, e = tx.ExecContext(ctx, "UPDATE main.pairing_sessions SET state=?,version=?,attempts=?,updated_at=?,session=?,checkpoint_hash=? WHERE instance_id=? AND pairing_id=? AND version=? AND checkpoint_hash=?", string(s.State), uint64(s.Version), s.Attempts, uint64(s.UpdatedAt), sessionRaw, h[:], c.Instance, s.Authorization.PairingID, uint64(s.Version-1), expected[:])
			if e == nil {
				e = exactlyOne(result)
			}
		}
		if e != nil {
			return core.ErrStorageFailure
		}
		cb, e := codec.EncodePairingCheckpoint(c)
		if e != nil {
			return e
		}
		dp, e := pc.EncodeSignedPeerEnvelope(event.DeviceProof)
		if e != nil {
			return e
		}
		op, e := pc.EncodeSignedOwnerCommand(event.OwnerProof)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.pairing_session_events(instance_id,pairing_id,version,operation_id,checkpoint,device_proof,owner_proof,request_body,event_hash) VALUES(?,?,?,?,?,?,?,?,?)", c.Instance, s.Authorization.PairingID, uint64(s.Version), event.OwnerProof.Message.Request.RequestID, cb, dp, op, event.RequestBody, h[:])
		return e
	})
}
