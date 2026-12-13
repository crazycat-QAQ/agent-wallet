//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type peeringRepository struct{ scope *transactionScope }

type peerReadsKey struct{}

type peerRecordID struct {
	host core.InstanceID
	kind model.Kind
	id   string
}

// These bounded, detached records belong to uninterrupted reads in one
// SQLite transaction. The scope discards them before any potential mutation.
type verifiedPeerReads struct {
	instance     *storagemodel.InstanceMetadata
	wallet       *storagemodel.WalletMetadata
	activeOwner  *identity.OwnerCredential
	activeDevice *identity.DeviceCredential
	active       *verifiedGeneration
	refresh      *ports.RefreshOperation
	pair         *pairing.Record
	heads        map[peerRecordID]model.SignedRecord
}

func peerReads(ctx context.Context) *verifiedPeerReads {
	reads, _ := ctx.Value(peerReadsKey{}).(*verifiedPeerReads)
	return reads
}

// Resolved once for consecutive events of the same pair during a single
// readPeerHistory call. Each row still binds its own body, device generation,
// signature, sequence and previous hash. Nothing survives a write or another read.
type peerRecordScope struct {
	host, target        core.InstanceID
	pairID, environment string
	role                core.NodeRole
}

func loadPeerRecordScope(ctx context.Context, tx *sql.Tx, host core.InstanceID, pid string) (peerRecordScope, error) {
	parent, e := requireInstance(ctx, tx, host)
	if e != nil {
		return peerRecordScope{}, e
	}
	pair, e := readPairing(ctx, tx, host, pid)
	var devices = pair.Event.Checkpoint.Session.Authorization.Devices
	if errors.Is(e, core.ErrNotFound) {
		grant, x := readTaskPair(ctx, tx, host, pid)
		if x != nil {
			return peerRecordScope{}, core.ErrStorageFailure
		}
		devices = grant.Task.Pair.Devices
	} else if e != nil {
		return peerRecordScope{}, core.ErrStorageFailure
	}
	target := devices.Policy.Instance
	if parent.NodeRole == core.RolePolicy {
		target = devices.Local.Instance
	}
	return peerRecordScope{host: host, pairID: pid, target: target, environment: parent.Environment, role: parent.NodeRole}, nil
}

func verifyPeerRecord(ctx context.Context, tx *sql.Tx, r model.SignedRecord, active bool, scope *peerRecordScope) (identity.MessageDigest, error) {
	bad := func() (identity.MessageDigest, error) { return identity.MessageDigest{}, core.ErrStorageFailure }
	b := r.Body
	if b.Validate() != nil || r.Proof.Validate() != nil {
		return bad()
	}
	c, _ := canonical.NewPeeringCodec()
	id, _ := canonical.New()
	sig, _ := crypt.New(id)
	hash, e := c.HashPeerRecord(b)
	if e != nil {
		return bad()
	}
	m := r.Proof.Message
	h := m.Header
	if h.Domain != identity.DomainPeerEnvelope || h.BodyType != model.RecordBodyType || h.BodyHash != hash || h.Environment != b.Environment || m.SenderInstanceID != b.Instance || m.Replay.Sequence != uint64(b.Version) || m.Replay.IssuedAt != b.UpdatedAt {
		return bad()
	}
	if scope.host != b.Instance || scope.pairID != b.PairingID {
		next, e := loadPeerRecordScope(ctx, tx, b.Instance, b.PairingID)
		if e != nil {
			return identity.MessageDigest{}, e
		}
		*scope = next
	}
	if scope.environment != b.Environment || m.SenderRole != scope.role {
		return bad()
	}
	if h.Resource != (identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: scope.target}) {
		return bad()
	}
	d, e := getDevice(ctx, tx, identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: b.Instance, DeviceID: m.SenderDeviceID}, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)})
	if e != nil || d.SubjectInstanceID != b.Instance || d.Key.KeyID != h.KeyID {
		return bad()
	}
	if active && d.Status != identity.CredentialActive {
		return bad()
	}
	if sig.VerifyPeerEnvelope(ctx, d.Key.PublicKey, r.Proof) != nil {
		return bad()
	}
	return hash, nil
}
func readPeerRecord(ctx context.Context, tx *sql.Tx, instance core.InstanceID, kind model.Kind, id string) (model.SignedRecord, error) {
	reads := peerReads(ctx)
	key := peerRecordID{instance, kind, id}
	if reads != nil {
		if head, ok := reads.heads[key]; ok {
			return head.Clone(), nil
		}
	}
	history, err := readPeerHistory(ctx, tx, instance, kind, id)
	if err != nil {
		return model.SignedRecord{}, err
	}
	head := history[len(history)-1]
	if reads != nil && len(reads.heads) < 8 && len(head.Body.Payload) <= 64<<10 {
		if reads.heads == nil {
			reads.heads = make(map[peerRecordID]model.SignedRecord)
		}
		reads.heads[key] = head.Clone()
	}
	return head, nil
}
func readPeerHistory(ctx context.Context, tx *sql.Tx, instance core.InstanceID, kind model.Kind, id string) (out []model.SignedRecord, err error) {
	if !instance.Valid() || !core.ValidToken(id, 128) {
		return out, core.ErrInvalidArgument
	}
	var raw, proof, head []byte
	var version int64
	e := tx.QueryRowContext(ctx, "SELECT version,record,proof,hash FROM main.peer_records WHERE instance_id=? AND kind=? AND record_id=?", instance, string(kind), id).Scan(&version, &raw, &proof, &head)
	if e != nil {
		return out, rowError(e)
	}
	if version < 1 || version > 4096 || len(head) != 32 {
		return out, core.ErrStorageFailure
	}
	c, _ := canonical.NewPeeringCodec()
	pc, _ := canonical.New()
	rows, e := tx.QueryContext(ctx, "SELECT version,record,proof,hash FROM main.peer_record_events WHERE instance_id=? AND kind=? AND record_id=? ORDER BY version", instance, string(kind), id)
	if e != nil {
		return out, e
	}
	type entry struct {
		v       int64
		b, p, h []byte
	}
	var entries []entry
	for rows.Next() {
		var v entry
		if e = rows.Scan(&v.v, &v.b, &v.p, &v.h); e != nil {
			rows.Close()
			return out, e
		}
		entries = append(entries, v)
		if len(entries) > 4096 {
			rows.Close()
			return out, core.ErrStorageFailure
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return out, e
	}
	if len(entries) != int(version) {
		return out, core.ErrStorageFailure
	}
	var previous identity.MessageDigest
	var previousBody model.Record
	var scope peerRecordScope
	for j, v := range entries {
		b, x := c.DecodePeerRecord(v.b)
		if x != nil || b.Instance != instance || b.Kind != kind || b.ID != id || b.Version != core.StateVersion(j+1) || v.v != int64(j+1) || b.PreviousHash != previous {
			return nil, core.ErrStorageFailure
		}
		p, x := pc.DecodeSignedPeerEnvelope(v.p)
		if x != nil {
			return nil, core.ErrStorageFailure
		}
		r := model.SignedRecord{Body: b, Proof: p}
		hash, x := verifyPeerRecord(ctx, tx, r, false, &scope)
		if x != nil || !bytes.Equal(hash[:], v.h) {
			return nil, core.ErrStorageFailure
		}
		if j > 0 && (b.Environment != previousBody.Environment || b.UpdatedAt < previousBody.UpdatedAt) {
			return nil, core.ErrStorageFailure
		}
		previous = hash
		previousBody = b
		out = append(out, r)
	}
	last := entries[len(entries)-1]
	if !bytes.Equal(last.b, raw) || !bytes.Equal(last.p, proof) || !bytes.Equal(previous[:], head) {
		return nil, core.ErrStorageFailure
	}
	return out, nil
}
func (r *peeringRepository) Get(ctx context.Context, instance core.InstanceID, kind model.Kind, id string) (out model.SignedRecord, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = readPeerRecord(ctx, tx, instance, kind, id)
		return e
	})
	if err != nil {
		out = model.SignedRecord{}
	}
	return
}

// History verifies the complete bounded Device-signed chain once, then returns
// immutable public versions in ascending order. Callers cannot supply a head.
func (r *peeringRepository) History(ctx context.Context, instance core.InstanceID, kind model.Kind, id string) (out []model.SignedRecord, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var e error
		out, e = readPeerHistory(c, tx, instance, kind, id)
		return e
	})
	if err != nil {
		out = nil
	}
	return
}
func (r *peeringRepository) GetVersion(ctx context.Context, instance core.InstanceID, kind model.Kind, id string, version core.StateVersion) (out model.SignedRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		head, e := readPeerRecord(ctx, tx, instance, kind, id)
		if e != nil {
			return e
		}
		if version == 0 || version > head.Body.Version {
			return core.ErrNotFound
		}
		var raw, proof []byte
		if e = tx.QueryRowContext(ctx, "SELECT record,proof FROM main.peer_record_events WHERE instance_id=? AND kind=? AND record_id=? AND version=?", instance, string(kind), id, uint64(version)).Scan(&raw, &proof); e != nil {
			return rowError(e)
		}
		c, _ := canonical.NewPeeringCodec()
		pc, _ := canonical.New()
		out.Body, e = c.DecodePeerRecord(raw)
		if e != nil {
			return e
		}
		out.Proof, e = pc.DecodeSignedPeerEnvelope(proof)
		return e
	})
	if err != nil {
		out = model.SignedRecord{}
	}
	return
}
func (r *peeringRepository) Append(ctx context.Context, h model.Head, v model.SignedRecord) error {
	v = v.Clone()
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		b := v.Body
		if h.Instance != b.Instance || h.Kind != b.Kind || h.ID != b.ID || h.Version+1 != b.Version || h.Hash != b.PreviousHash {
			return core.ErrVersionConflict
		}
		hash, e := verifyPeerRecord(ctx, tx, v, true, &peerRecordScope{})
		if e != nil {
			return e
		}
		old, e := readPeerRecord(ctx, tx, b.Instance, b.Kind, b.ID)
		if e == nil {
			c, _ := canonical.NewPeeringCodec()
			oldHash, x := c.HashPeerRecord(old.Body)
			if x != nil || oldHash != h.Hash || old.Body.Version != h.Version {
				return core.ErrVersionConflict
			}
			if b.UpdatedAt < old.Body.UpdatedAt || b.Environment != old.Body.Environment {
				return core.ErrInvalidTransition
			}
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		} else if h.Version != 0 || h.Hash != (identity.MessageDigest{}) {
			return core.ErrVersionConflict
		}
		if b.Version > 4096 {
			return core.ErrInvalidTransition
		}
		c, _ := canonical.NewPeeringCodec()
		pc, _ := canonical.New()
		raw, e := c.EncodePeerRecord(b)
		if e != nil {
			return e
		}
		proof, e := pc.EncodeSignedPeerEnvelope(v.Proof)
		if e != nil {
			return e
		}
		if h.Version == 0 {
			_, e = tx.ExecContext(ctx, "INSERT INTO main.peer_records(instance_id,kind,record_id,pairing_id,version,record,proof,hash) VALUES(?,?,?,?,?,?,?,?)", b.Instance, string(b.Kind), b.ID, b.PairingID, uint64(b.Version), raw, proof, hash[:])
		} else {
			var result sql.Result
			result, e = tx.ExecContext(ctx, "UPDATE main.peer_records SET pairing_id=?,version=?,record=?,proof=?,hash=? WHERE instance_id=? AND kind=? AND record_id=? AND version=? AND hash=?", b.PairingID, uint64(b.Version), raw, proof, hash[:], b.Instance, string(b.Kind), b.ID, uint64(h.Version), h.Hash[:])
			if e == nil {
				e = exactlyOne(result)
			}
		}
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.peer_record_events(instance_id,kind,record_id,version,record,proof,hash) VALUES(?,?,?,?,?,?,?)", b.Instance, string(b.Kind), b.ID, uint64(b.Version), raw, proof, hash[:])
		return e
	})
}
func (r *peeringRepository) List(ctx context.Context, instance core.InstanceID, kind model.Kind, after string, limit uint32) (out []model.SignedRecord, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !instance.Valid() || limit < 1 || limit > 100 || after != "" && !core.ValidToken(after, 128) {
			return core.ErrInvalidArgument
		}
		rows, e := tx.QueryContext(ctx, "SELECT record_id FROM main.peer_records WHERE instance_id=? AND kind=? AND record_id>? ORDER BY record_id LIMIT ?", instance, string(kind), after, limit)
		if e != nil {
			return e
		}
		var ids []string
		for rows.Next() {
			var id string
			if e = rows.Scan(&id); e != nil {
				rows.Close()
				return e
			}
			ids = append(ids, id)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		for _, id := range ids {
			v, e := readPeerRecord(ctx, tx, instance, kind, id)
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		return nil
	})
	if err != nil {
		out = nil
	}
	return
}
func (r *peeringRepository) Receipt(ctx context.Context, instance, source core.InstanceID, id string) (out model.RequestReceipt, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, e := requireInstance(ctx, tx, instance); e != nil {
			return e
		}
		out.Instance, out.Source, out.MessageID = instance, source, id
		var hash []byte
		e := tx.QueryRowContext(ctx, "SELECT request_hash,request,response FROM main.peer_request_receipts WHERE instance_id=? AND source_instance_id=? AND message_id=?", instance, source, id).Scan(&hash, &out.Request, &out.Response)
		if e != nil {
			return rowError(e)
		}
		if len(hash) != 32 {
			return core.ErrStorageFailure
		}
		copy(out.Hash[:], hash)
		return nil
	})
	if err != nil {
		out = model.RequestReceipt{}
	}
	return
}
func (r *peeringRepository) Consume(ctx context.Context, v model.RequestReceipt) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !v.Instance.Valid() || !v.Source.Valid() || v.Instance == v.Source || !core.ValidToken(v.MessageID, 128) || v.Hash == (identity.MessageDigest{}) || len(v.Request) == 0 || len(v.Request) > 131072 || len(v.Response) == 0 || len(v.Response) > 131072 {
			return core.ErrInvalidArgument
		}
		var hash, response []byte
		e := tx.QueryRowContext(ctx, "SELECT request_hash,response FROM main.peer_request_receipts WHERE instance_id=? AND source_instance_id=? AND message_id=?", v.Instance, v.Source, v.MessageID).Scan(&hash, &response)
		if e == nil {
			if !bytes.Equal(hash, v.Hash[:]) || !bytes.Equal(response, v.Response) {
				return core.ErrReplayDetected
			}
			return nil
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.peer_request_receipts(instance_id,source_instance_id,message_id,request_hash,request,response) VALUES(?,?,?,?,?,?)", v.Instance, v.Source, v.MessageID, v.Hash[:], v.Request, v.Response)
		return e
	})
}

// Exclude already delivered and mirrored results before decoding signed record
// histories. Keyset pagination still advances past legacy/ineligible rows.
func (r *peeringRepository) PendingSignReceipts(ctx context.Context, instance core.InstanceID, after string, limit uint32) (out []model.SignedRecord, err error) {
	return r.pendingSign(ctx, instance, after, limit, false)
}
func (r *peeringRepository) PendingQuotaMirrors(callerCtx context.Context, instance core.InstanceID, after string, limit uint32) ([]model.SignedRecord, error) {
	return r.pendingSign(callerCtx, instance, after, limit, true)
}
func (r *peeringRepository) pendingSign(ctx context.Context, instance core.InstanceID, after string, limit uint32, quotaOnly bool) (out []model.SignedRecord, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if !instance.Valid() || limit < 1 || limit > 100 || after != "" && !core.ValidToken(after, 128) {
			return core.ErrInvalidArgument
		}
		query := `SELECT r.record_id FROM peer_records r WHERE r.instance_id=? AND r.kind=? AND r.record_id>?
 AND NOT EXISTS(SELECT 1 FROM mpc_result_dispositions d JOIN peer_records mirror ON mirror.instance_id=d.instance_id AND mirror.record_id=d.request_id AND mirror.kind=?
 JOIN transaction_jobs_v2 j ON j.instance_id=d.instance_id AND j.request_id=d.request_id AND j.state='SIGNED'
 WHERE d.instance_id=r.instance_id AND d.request_id=r.record_id)
 AND NOT EXISTS(SELECT 1 FROM mpc_remote_quota_closures d WHERE d.instance_id=r.instance_id AND d.request_id=r.record_id AND d.outcome='RELEASED')
 ORDER BY r.record_id LIMIT ?`
		args := []any{instance, model.SpendAuthorization, after, model.ExposureMirror, limit}
		if quotaOnly {
			query = `SELECT r.record_id FROM peer_records r WHERE r.instance_id=? AND r.kind=? AND r.record_id>? AND NOT EXISTS(SELECT 1 FROM mpc_remote_quota_closures d WHERE d.instance_id=r.instance_id AND d.request_id=r.record_id) ORDER BY r.record_id LIMIT ?`
			args = []any{instance, model.SpendAuthorization, after, limit}
		}
		rows, e := tx.QueryContext(c, query, args...)
		if e != nil {
			return e
		}
		var ids []string
		for rows.Next() {
			var id string
			if e = rows.Scan(&id); e != nil {
				rows.Close()
				return e
			}
			ids = append(ids, id)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		for _, id := range ids {
			row, e := readPeerRecord(c, tx, instance, model.SpendAuthorization, id)
			if e != nil {
				return e
			}
			out = append(out, row)
		}
		return nil
	})
	return
}
