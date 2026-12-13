package pairing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// The creation adapter proves encrypted local Config and verified backup
// from its own storage, and switch material inside the receipt transaction.
// Saved receipts can be replayed after an original start deadline.
type CreationEvidence interface {
	Verified(context.Context, storage.TxPorts, m.Record) (CreationMaterial, error)
	Activate(context.Context, storage.TxPorts, m.Record, CreationMaterial) error
}
type CreationMaterial = wm.CreationMaterial
type creationStatement = wm.CreationStatement

const (
	CreateReady      = "CREATE_READY"
	CreateCommitting = "CREATE_COMMITTING"
	CreateCommitted  = "CREATE_COMMITTED"
)

func (n *TaskParticipant) completed(ctx context.Context, tx storage.TxPorts, id core.OperationID) (p.TaskRecord, m.Record, error) {
	s := n.s
	r, e := tx.OwnerTasks().Get(ctx, s.d.Instance, id)
	if e != nil {
		return r, m.Record{}, e
	}
	if r.SessionID == "" || r.Task.Kind == p.WalletBind || r.Phase != p.TaskWalletConfirmed {
		return r, m.Record{}, core.ErrInvalidTransition
	}
	old, e := tx.MPCSessions().Get(ctx, r.SessionID)
	if e != nil {
		return r, m.Record{}, e
	}
	d := old.Record.Descriptor
	if old.Record.State != m.Completed {
		if old.Record.State != m.Unknown || !r.Task.Protected() {
			return r, m.Record{}, core.ErrInvalidTransition
		}
		v, x := tx.MPCConfigs().Candidate(ctx, r.SessionID)
		if x != nil || v.Descriptor != old.Record.DescriptorHash {
			return r, m.Record{}, core.ErrWalletCreationUncertain
		}
	}
	if d.Scope.Operation.WalletCreationID != string(id) || d.Scope.WalletID != r.Task.Wallet.WalletID {
		return r, m.Record{}, core.ErrInvalidTransition
	}
	// Recovery is read/commit of existing material. The old start deadline does
	// not authorize more rounds, nor does it erase an already committed result.
	if e = s.CheckMPCBinding(ctx, tx, r.Task.Pair.PairingID, d); e != nil {
		return r, m.Record{}, e
	}
	return r, old.Record, nil
}
func (n *TaskParticipant) CompletedTask(ctx context.Context, id core.OperationID) (out p.TaskRecord, err error) {
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { var x error; out, _, x = n.completed(tx.Context(), tx, id); return x })
	return
}
func (n *TaskParticipant) PrepareCreation(ctx context.Context, id core.OperationID, source CreationEvidence) error {
	prepare, ok := source.(interface {
		PrepareBackup(context.Context, m.Record) error
	})
	if !ok {
		return nil
	}
	var r m.Record
	e := n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { var e error; _, r, e = n.completed(tx.Context(), tx, id); return e })
	if e != nil {
		return e
	}
	return prepare.PrepareBackup(ctx, r)
}
func parseCreation(r peer.SignedRecord, task p.TaskRecord, old m.Record) (creationStatement, error) {
	var v creationStatement
	e := json.Unmarshal(r.Body.Payload, &v)
	if e != nil || r.Body.Kind != peer.CreationRecord || r.Body.ID != string(task.Task.ID) || r.Body.PairingID != task.Task.Pair.PairingID || r.Body.SourceHash != task.Proof.Message.Header.BodyHash || v.SessionID != old.Descriptor.Scope.SessionID || v.Descriptor != old.DescriptorHash || v.Material.Config == (identity.MessageDigest{}) || v.Material.Backup == (identity.MessageDigest{}) {
		return v, core.ErrScopeMismatch
	}
	if task.Task.Protected() && ((v.Material.Public.Root[0] != 2 && v.Material.Public.Root[0] != 3) || v.Material.Public.Chain == (identity.MessageDigest{}) || v.Material.Public.Parties != old.Descriptor.Scope.ParticipantSet) {
		return v, core.ErrScopeMismatch
	}
	return v, nil
}
func (n *TaskParticipant) CreationReceipt(ctx context.Context, id core.OperationID, state string, remote []byte, source CreationEvidence) ([]byte, error) {
	if source == nil {
		return nil, core.ErrAuthorizationUnavailable
	}
	s := n.s
	h, e := n.device(ctx)
	if e != nil {
		return nil, e
	}
	defer h.Destroy()
	var task p.TaskRecord
	var old m.Record
	var material CreationMaterial
	var saved *peer.SignedRecord
	var version core.StateVersion
	switch state {
	case CreateReady:
		version = 1
		if len(remote) != 0 {
			return nil, core.ErrInvalidArgument
		}
	case CreateCommitting:
		if s.d.Role != core.RoleLocal {
			return nil, core.ErrAuthorizationDenied
		}
		version = 2
	case CreateCommitted:
		version = 2
		if s.d.Role == core.RoleLocal {
			version = 3
		}
	default:
		return nil, core.ErrInvalidArgument
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		var x error
		task, old, x = n.completed(c, tx, id)
		if x != nil {
			return x
		}
		found, x := tx.Peering().GetVersion(c, s.d.Instance, peer.CreationRecord, string(id), version)
		if x == nil {
			data, x := parseCreation(found, task, old)
			if x != nil || found.Body.State != state || !bytes.Equal(data.Remote, remote) {
				return core.ErrIdempotencyConflict
			}
			saved = &found
			return nil
		}
		if !errors.Is(x, core.ErrNotFound) {
			return x
		}
		material, x = source.Verified(c, tx, old)
		if x != nil {
			return x
		}
		if material.Config == (identity.MessageDigest{}) || material.Backup == (identity.MessageDigest{}) {
			return core.ErrWalletCreationUncertain
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	if saved != nil {
		return encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, *saved)
	}
	if state != CreateReady {
		r, x := s.verifyRemoteRecord(ctx, task.Task.Pair, remote, peer.CreationRecord, string(id))
		if x != nil {
			return nil, x
		}
		st, x := parseCreation(r, task, old)
		if x != nil || !st.Material.SameConfig(material) {
			return nil, core.ErrScopeMismatch
		}
		expected := CreateReady
		expectedVersion := core.StateVersion(1)
		if state == CreateCommitted {
			expectedVersion = 2
			if s.d.Role == core.RolePolicy {
				expected = CreateCommitting
			} else {
				expected = CreateCommitted
			}
		}
		if r.Body.State != expected || r.Body.Version != expectedVersion {
			return nil, core.ErrScopeMismatch
		}
		// Every non-READY peer message acknowledges our exact preceding signed receipt.
		if expected != CreateReady {
			prev, x := s.record(ctx, peer.CreationRecord, string(id))
			if x != nil {
				return nil, x
			}
			raw, x := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, prev)
			if x != nil || !bytes.Equal(raw, st.Remote) {
				return nil, core.ErrScopeMismatch
			}
		}
	}
	head, e := s.recordHead(ctx, peer.CreationRecord, string(id))
	if e != nil {
		return nil, e
	}
	if head.Version+1 != version {
		return nil, core.ErrInvalidTransition
	}
	payload, e := json.Marshal(creationStatement{SessionID: task.SessionID, Descriptor: old.DescriptorHash, Material: material, Remote: remote})
	if e != nil {
		return nil, e
	}
	record, e := s.signRecord(ctx, h, head, task.Task.Pair.PairingID, state, payload, task.Proof.Message.Header.BodyHash, string(id))
	if e != nil {
		return nil, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := s.deviceCurrent(c, tx, h.Identity()); e != nil {
			return e
		}
		_, current, x := n.completed(c, tx, id)
		if x != nil || current != old {
			return core.ErrInvalidTransition
		}
		facts, x := source.Verified(c, tx, old)
		if x != nil {
			return x
		}
		if facts != material {
			return core.ErrVersionConflict
		}
		if state != CreateReady {
			ready, x := tx.Peering().GetVersion(c, s.d.Instance, peer.CreationRecord, string(id), 1)
			if x != nil {
				return x
			}
			v, x := parseCreation(ready, task, old)
			if x != nil || v.Material != material {
				return core.ErrScopeMismatch
			}
		}
		if x = tx.Peering().Append(c, head, record); x != nil {
			return x
		}
		if state == CreateCommitting {
			if real, ok := source.(interface {
				BeginCommit(context.Context, storage.TxPorts, m.Record) error
			}); ok {
				if x = real.BeginCommit(c, tx, old); x != nil {
					return x
				}
			}
		}
		if state == CreateCommitted {
			if x = source.Activate(c, tx, old, material); x != nil {
				return x
			}
		}
		return tx.OwnerTasks().CreationEvent(c, s.d.Instance, id, state)
	})
	if e != nil {
		return nil, e
	}
	s.keygenProgress(id, state)
	return encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, record)
}
func (n *TaskParticipant) CheckPeerReady(ctx context.Context, id core.OperationID, raw, local []byte) error {
	return n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		task, old, e := n.completed(tx.Context(), tx, id)
		if e != nil {
			return e
		}
		other, e := n.s.verifyRemoteRecord(ctx, task.Task.Pair, raw, peer.CreationRecord, string(id))
		if e != nil {
			return e
		}
		ours, e := decodeSignedPeerRecord(n.s.d.PeerCodec, n.s.d.Identity, local)
		if e != nil {
			return e
		}
		a, e := parseCreation(other, task, old)
		if e != nil {
			return e
		}
		b, e := parseCreation(ours, task, old)
		if e != nil || other.Body.State != CreateReady || other.Body.Version != 1 || !a.Material.SameConfig(b.Material) {
			return core.ErrScopeMismatch
		}
		return nil
	})
}
