package pairing

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) taskCurrent(ctx context.Context, tx storage.TxPorts, r p.TaskRecord, own identity.DeviceIdentity) error {
	if e := s.checkDevices(r.Task.Pair.Devices, own); e != nil {
		return e
	}
	d, e := tx.Identity().GetActiveDevice(ctx, identity.DeviceSubjectRef{InstanceID: s.d.Instance, DeviceID: own.DeviceID()})
	if e != nil || d.Key.KeyID != own.KeyID || uint64(d.Ref.CredentialVersion) != uint64(own.CredentialVersion) {
		return core.ErrAuthenticationFailed
	}
	o, e := tx.Identity().GetActiveOwner(ctx, s.d.Instance)
	h := r.Proof.Message.Header
	if e != nil || o.Key.KeyID != h.KeyID || uint64(o.Ref.CredentialVersion) != uint64(h.CredentialVersion) {
		return core.ErrAuthorizationDenied
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	from, until, e := s.taskWindow(ctx, tx, r)
	if e != nil {
		return e
	}
	if now < from || now >= until {
		return core.ErrAuthenticationExpired
	}
	return nil
}
func (s *Sessions) taskWindow(ctx context.Context, tx storage.TxPorts, r p.TaskRecord) (identity.MessageTime, identity.MessageTime, error) {
	if r.Renewal != nil && (r.SessionID == "" || r.SessionID == r.Renewal.PreviousID) {
		return r.Renewal.From, r.Renewal.Until, nil
	}
	if r.SessionID != "" {
		stored, e := tx.MPCSessions().Get(ctx, r.SessionID)
		if e != nil {
			return 0, 0, e
		}
		d := stored.Record.Descriptor
		if d.Scope.Operation.WalletCreationID != string(r.Task.ID) || d.Scope.WalletID != r.Task.Wallet.WalletID {
			return 0, 0, core.ErrScopeMismatch
		}
		return d.CreatedAt, d.ExpiresAt, nil
	}
	return r.Task.IssuedAt, r.Task.ExpiresAt, nil
}

// Verify the current Owner before disclosing an existing task or wallet.
func (s *Sessions) verifyTaskOwner(ctx context.Context, tx storage.TxPorts, proof identity.SignedOwnerCommand) error {
	owner, e := tx.Identity().GetActiveOwner(ctx, s.d.Instance)
	hdr := proof.Message.Header
	if e != nil || owner.Key.KeyID != hdr.KeyID || uint64(owner.Ref.CredentialVersion) != uint64(hdr.CredentialVersion) {
		return core.ErrAuthenticationFailed
	}
	return s.d.Signatures.VerifyOwnerCommand(ctx, owner.Key.PublicKey, proof)
}
func (s *Sessions) SubmitTask(ctx context.Context, lease secret.InstanceUnlockLease, q p.SignedTask) (p.TaskRecord, error) {
	ctx = storage.PeerAdmission(ctx)
	hash, e := s.d.Codec.HashOwnerTask(q.Task)
	if e != nil || q.CheckProofScope(hash) != nil {
		return p.TaskRecord{}, core.ErrAuthenticationFailed
	}
	if e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return s.verifyTaskOwner(tx.Context(), tx, q.Proof) }); e != nil {
		return p.TaskRecord{}, e
	}
	return s.submitAfterOwnerCheck(ctx, lease, q)
}

// Both ingress paths authenticate the public Owner proof before decrypting a
// Device or recipient key. Recheck the current credential in the write UOW.
func (s *Sessions) submitAfterOwnerCheck(ctx context.Context, lease secret.InstanceUnlockLease, q p.SignedTask) (p.TaskRecord, error) {
	if e := s.enter(ctx); e != nil {
		return p.TaskRecord{}, e
	}
	defer s.leave()
	if q.Task.Protected() && (s.d.Keygen == nil || !s.d.Keygen.SupportsBackup(q.Task.BackupFor(s.d.Role))) {
		return p.TaskRecord{}, core.ErrAuthorizationUnavailable
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return p.TaskRecord{}, e
	}
	defer h.Destroy()
	var r p.TaskRecord
	issue := true
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		hash, x := s.d.Codec.HashOwnerTask(q.Task)
		if x != nil || q.CheckProofScope(hash) != nil {
			return core.ErrAuthenticationFailed
		}
		if x = s.verifyTaskOwner(c, tx, q.Proof); x != nil {
			return x
		}

		old, e := tx.OwnerTasks().Get(c, s.d.Instance, q.Task.ID)
		if e == nil {
			if old.SignedTask != q {
				return core.ErrIdempotencyConflict
			}
			if x = s.deviceCurrent(c, tx, h.Identity()); x != nil {
				return x
			}
			if x = s.checkDevices(old.Task.Pair.Devices, h.Identity()); x != nil {
				return x
			}
			from, until, x := s.taskWindow(c, tx, old)
			if x != nil {
				return x
			}
			now := identity.MessageTime(s.d.Now().UnixMilli())
			issue = now >= from && now < until
			r = old
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if e := s.taskCurrent(c, tx, p.TaskRecord{SignedTask: q}, h.Identity()); e != nil {
			return e
		}
		if e = s.checkTaskAdmission(c, tx, q.Task, h); e != nil {
			return e
		}
		r, e = tx.OwnerTasks().Register(c, s.d.Instance, q)
		return e
	})
	if e != nil {
		return p.TaskRecord{}, e
	}
	if issue {
		if e = s.ensureTaskCertificate(ctx, lease, h, r); e != nil {
			return p.TaskRecord{}, e
		}
	}
	return r, nil
}

func (s *Sessions) checkTaskAdmission(c context.Context, tx storage.TxPorts, t p.OwnerTask, h identity.DeviceKeyHandle) error {
	if !t.EstablishPair {
		a, e := s.approval(c, tx, t.Pair.PairingID, h.Identity())
		if e != nil || a != t.Pair {
			return core.ErrAuthorizationDenied
		}
		rec, e := tx.Peering().Get(c, s.d.Instance, peer.InstanceBinding, a.PairingID)
		if e != nil || rec.Body.State != "ACTIVE" {
			return core.ErrAuthorizationDenied
		}
	}
	w, e := tx.Wallets().Get(c, core.WalletRef{InstanceID: s.d.Instance, WalletID: t.Wallet.WalletID})
	if t.Kind == p.KeygenOnly {
		_, st, x := s.activeWallet(c, tx, t.Pair.PairingID, t.Wallet.WalletID)
		if x != nil || st.Binding != t.Wallet || e != nil || w.Mode != core.WalletMPC2of2 || w.State != core.WalletRecoveryLocked {
			return core.ErrAuthorizationDenied
		}
	} else if !errors.Is(e, core.ErrNotFound) {
		if e != nil {
			return e
		}
		return core.ErrAlreadyExists
	}
	return nil
}

// Issue a TLS identity only for the pairing capability in a locally verified task.
// Lost responses reuse the signed certificate and encrypted key in the same SQLite tx.
func (s *Sessions) ensureTaskCertificate(ctx context.Context, lease secret.InstanceUnlockLease, h identity.DeviceKeyHandle, r p.TaskRecord) error {
	pid := r.Task.Pair.PairingID
	head, e := s.recordHead(ctx, peer.CertificateRecord, pid)
	if e != nil {
		return e
	}
	if head.Version != 0 {
		previous, x := s.record(ctx, peer.CertificateRecord, pid)
		if x != nil {
			return x
		}
		var cert peer.Certificate
		if previous.Body.State != "ACTIVE" || json.Unmarshal(previous.Body.Payload, &cert) != nil || cert.Validate() != nil {
			return core.ErrStorageFailure
		}
		if identity.MessageTime(s.d.Now().UnixMilli()) < cert.Statement.NotAfter {
			return nil
		}
	}
	cert, env, e := s.d.Materials.Create(ctx, lease, r.Task.Pair, h.Identity(), r.Proof, uint64(head.Version)+1)
	if e != nil {
		return e
	}
	payload, e := json.Marshal(cert)
	if e != nil {
		return e
	}
	rec, e := s.signRecord(ctx, h, head, pid, "ACTIVE", payload, r.Proof.Message.Header.BodyHash, string(r.Task.ID))
	if e != nil {
		return e
	}
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := s.taskCurrent(c, tx, r, h.Identity()); e != nil {
			return e
		}
		if _, e := s.approval(c, tx, pid, h.Identity()); e != nil {
			return e
		}
		if _, e := tx.Secrets().Put(c, cert.Secret, nil, env); e != nil {
			return e
		}
		return tx.Peering().Append(c, head, rec)
	})
}

// A fresh, task-scoped time window can replace only an expired, unspent grant.
// If A allocated S1 before B received its ID, B reconstructs that exact
// unstarted record in the renewal transaction so it can sign the same stop.
func (s *Sessions) renewTask(ctx context.Context, lease secret.InstanceUnlockLease, q peer.OwnerRequest) (peer.Result, error) {
	ctx = storage.PeerAdmission(ctx)
	id, previous, oldID, e := peer.RenewalPayload(q.Body.Payload)
	if e != nil {
		return peer.Result{}, e
	}
	if e = s.enter(ctx); e != nil {
		return peer.Result{}, e
	}
	defer s.leave()
	h, e := s.device(ctx, lease)
	if e != nil {
		return peer.Result{}, e
	}
	defer h.Destroy()
	var current p.TaskRecord
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		declared, x := s.d.PeerCodec.HashPeerCommand(q.Body)
		if x != nil || q.Proof.Message.Header.BodyType != peer.TaskRenewBodyType || declared != q.Proof.Message.Header.BodyHash {
			return core.ErrAuthenticationFailed
		}
		if x = s.verifyTaskOwner(c, tx, q.Proof); x != nil {
			return x
		}
		r, x := tx.OwnerTasks().Get(c, s.d.Instance, id)
		if errors.Is(x, core.ErrNotFound) && len(q.Body.Possession) > 0 {
			raw := q.Body.Possession
			if len(raw) < 5 {
				return core.ErrInvalidMessageEncoding
			}
			size := int(binary.BigEndian.Uint32(raw))
			if size < 1 || size >= len(raw)-4 {
				return core.ErrInvalidMessageEncoding
			}
			original, e := s.d.Codec.DecodeOwnerTask(raw[4 : 4+size])
			if e != nil || original.ID != id {
				return core.ErrScopeMismatch
			}
			proof, e := s.d.Identity.DecodeSignedOwnerCommand(raw[4+size:])
			if e != nil {
				return e
			}
			if e = s.checkTaskAdmission(c, tx, original, h); e != nil {
				return e
			}
			r, x = tx.OwnerTasks().Register(c, s.d.Instance, p.SignedTask{Task: original, Proof: proof})
		}
		if x != nil {
			return x
		}
		if x = s.deviceCurrent(c, tx, h.Identity()); x != nil {
			return x
		}
		if x = s.checkDevices(r.Task.Pair.Devices, h.Identity()); x != nil {
			return x
		}
		if r.SessionID == "" && oldID != "" {
			if r.Phase != p.TaskWalletConfirmed || r.Renewal != nil && oldID != r.Renewal.NextID {
				return core.ErrInvalidTransition
			}
			d, x := (&TaskParticipant{s: s}).descriptor(r.Task, oldID, r.ProofHash)
			if x != nil {
				return x
			}
			if r.Renewal != nil {
				d.CreatedAt, d.ExpiresAt = r.Renewal.From, r.Renewal.Until
			}
			if x = s.CheckMPCBinding(c, tx, r.Task.Pair.PairingID, d); x != nil {
				return x
			}
			if x = tx.OwnerTasks().AssignSession(c, s.d.Instance, id, oldID); x != nil {
				return x
			}
			if _, x = tx.MPCSessions().Create(c, d, d.ExpiresAt); x != nil {
				return x
			}
		}
		input := peer.RenewalRequest{TaskID: id, PreviousGrant: previous, PreviousID: oldID, NextID: string(q.Body.OperationID), IncludeOriginal: len(q.Body.Possession) != 0, Proof: q.Proof}
		if x = tx.OwnerTasks().Renew(c, s.d.Instance, input, identity.MessageTime(s.d.Now().UnixMilli())); x != nil {
			return x
		}
		current, x = tx.OwnerTasks().Get(c, s.d.Instance, id)
		return x
	})
	if e != nil {
		return peer.Result{}, e
	}
	if e = s.ensureTaskCertificate(ctx, lease, h, current); e != nil {
		return peer.Result{}, e
	}
	return peer.Result{State: "AUTHORIZATION_RENEWED", Version: core.StateVersion(current.Renewal.Generation), Hash: hex.EncodeToString(current.Renewal.SigningHash[:])}, nil
}
