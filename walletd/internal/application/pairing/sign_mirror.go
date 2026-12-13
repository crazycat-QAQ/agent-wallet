package pairing

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type exposureEvidence struct {
	Exposure, Audit []byte
	AuditKey        identity.IdentityPublicKey
}

func (n *TaskParticipant) evidence(c context.Context, tx storage.TxPorts, g SignAuthorization) (p.Result, error) {
	s := n.s
	gate, e := tx.Quota().Exposure(c, g.Entry.Ref)
	if errors.Is(e, core.ErrNotFound) {
		return p.Result{State: "NO_EXPOSURE", Version: 1}, nil
	}
	if e != nil {
		return p.Result{}, e
	}
	ref := g.Entry.Ref
	chain := audit.Chain{Wallet: ref.Wallet, Environment: ref.Environment, Actor: core.RolePolicy}
	event, e := tx.Audits().Get(c, chain, quota.EventID(ref, "gate"))
	if e != nil {
		return p.Result{}, e
	}
	x, e := s.d.ExposureCodec.EncodeSignedExposure(gate.Exposure)
	if e != nil {
		return p.Result{}, e
	}
	a, e := s.d.AuditCodec.EncodeSignedAudit(event)
	if e != nil {
		return p.Result{}, e
	}
	// The pinned policy Device signs this response, attesting its distinct
	// provisioned Audit public key together with the exact two envelopes.
	id, e := tx.InstanceIdentity().GetIdentity(c, s.d.Instance)
	if e != nil {
		return p.Result{}, e
	}
	raw, e := json.Marshal(exposureEvidence{x, a, id.AuditPublicKey})
	return p.Result{State: "EXPOSURE_EVIDENCE", Version: 1, Payload: raw}, e
}

// Pull B's original signed evidence independently of signature/result delivery.
func (n *TaskParticipant) MirrorExposure(ctx context.Context, ref job.JobRef) error {
	return n.mirrorExposure(ctx, ref, nil)
}
func (n *TaskParticipant) mirrorExposure(ctx context.Context, ref job.JobRef, ch port.ResultChannel) error {
	s := n.s
	if s.d.AuditCodec == nil || s.d.AuditSignatures == nil || s.d.ExposureCodec == nil || s.d.ExposureSignatures == nil {
		return core.ErrAuthorizationUnavailable
	}
	dialer, ok := s.caller.(port.ResultDialer)
	if !ok {
		return core.ErrAuthorizationUnavailable
	}
	h, e := n.device(ctx)
	if e != nil {
		return fmt.Errorf("mirror device: %w", e)
	}
	defer h.Destroy()
	pair, e := n.resultPair(ctx, h, ref)
	if e != nil {
		return fmt.Errorf("mirror pair: %w", e)
	}
	var d m.Descriptor
	var grant SignAuthorization
	var hash identity.MessageDigest
	var have bool
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		rec, err := tx.Peering().Get(c, s.d.Instance, p.ExposureMirror, ref.RequestID)
		if err == nil {
			have = rec.Body.State == "MIRRORED"
			if !have {
				return core.ErrStorageFailure
			}
			return nil
		}
		if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		d, grant, err = n.rebuiltSign(c, tx, ref.RequestID)
		if err != nil {
			return err
		}
		sess, err := tx.MPCSessions().Get(c, d.Scope.SessionID)
		if err != nil {
			return err
		}
		hash = sess.Record.DescriptorHash
		return s.CheckMPCBinding(c, tx, pair.PairingID, d)
	})
	if e != nil || have {
		return e
	}
	if ch == nil {
		ch, e = dialer.DialResult(ctx, pair.PairingID, string(pair.Devices.Policy.Instance), ref.RequestID)
		if e != nil {
			return e
		}
		defer ch.Close()
	}
	scope := resultScopeFor(d, pair.PairingID)
	if core.WalletID(scope.Wallet) != ref.Wallet.WalletID {
		return core.ErrScopeMismatch
	}
	raw, _ := json.Marshal(resultQuery{Scope: scope, EvidenceOnly: true})
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	res, request, e := s.callUsing(ctx, ch, h, pair, p.Command{WalletID: ref.Wallet.WalletID, Version: grant.Binding, OperationID: core.OperationID(hex.EncodeToString(nonce[:]))}, p.ResultStatus, raw, now, now+60000)
	if e != nil {
		return fmt.Errorf("mirror response: %w", e)
	}
	if res.State != "EXPOSURE_EVIDENCE" {
		return core.ErrSigningUncertain
	}
	var ev exposureEvidence
	if json.Unmarshal(res.Payload, &ev) != nil {
		return core.ErrInvalidMessageEncoding
	}
	x, e := s.d.ExposureCodec.DecodeSignedExposure(ev.Exposure)
	if e != nil {
		return e
	}
	a, e := s.d.AuditCodec.DecodeSignedAudit(ev.Audit)
	if e != nil {
		return e
	}
	remote := pair.Devices.Policy
	key := remote.Key.PublicKey
	if e = s.d.ExposureSignatures.VerifyExposure(ctx, key, x); e != nil {
		return fmt.Errorf("verify exposure: %w", e)
	}
	if e = s.d.AuditSignatures.VerifyAudit(ctx, ev.AuditKey, a); e != nil {
		return fmt.Errorf("verify audit: %w", e)
	}
	digest, e := s.d.HashExposure(x)
	if e != nil {
		return e
	}
	authority := x.Receipt.Authority
	if authority.Actor != core.RolePolicy || authority.InstanceID != remote.Instance || authority.DeviceID != remote.DeviceID || authority.Version != core.StateVersion(remote.CredentialVersion) || authority.KeyID != remote.Key.KeyID {
		return core.ErrScopeMismatch
	}
	q := x.Receipt.Request
	if q.Mode != core.WalletMPC2of2 || q.MPC == nil || q.MPC.SessionID != scope.Session || q.MPC.Hash != [32]byte(hash) || q.MPC.ActiveConfigID != scope.Config || q.AuthorizationHash != quota.Hash(scope.Authorization) || q.PlanHash != grant.Entry.Plan.Hash || q.Ref != grant.Entry.Ref || !quota.SameReservation(grant.Entry, x.Receipt.Reservation) || q.ReservationID != grant.Entry.ID || q.SigningAttemptID != signing.MPCAttemptID(ref.RequestID) {
		return core.ErrScopeMismatch
	}
	if a.Event.Chain != (audit.Chain{Wallet: q.Ref.Wallet, Environment: ref.Environment, Actor: core.RolePolicy}) || a.Event.EventID != quota.EventID(q.Ref, "gate") || a.Event.Fact != (audit.Fact{Kind: audit.ExposureLocked, SubjectID: q.Ref.RequestID, Version: x.Receipt.Sequence, StateHash: [32]byte(digest)}) {
		return core.ErrScopeMismatch
	}
	head := p.Head{Instance: s.d.Instance, Kind: p.ExposureMirror, ID: ref.RequestID}
	requestBody, e := s.d.PeerCodec.EncodePeerCommand(request.Body)
	if e != nil {
		return e
	}
	requestProof, e := s.d.Identity.EncodeSignedPeerEnvelope(request.Proof)
	if e != nil {
		return e
	}
	// The signed response attests the audit public key. Retain it together with
	// the initiating device proof so a later verifier can recheck provenance.
	type attestation struct{ Evidence, Command, Proof, Response []byte }
	rawMirror, e := json.Marshal(attestation{res.Payload, requestBody, requestProof, res.Receipt})
	if e != nil {
		return e
	}
	mirror, e := s.signRecordFor(ctx, h, head, pair, "MIRRORED", rawMirror, identity.MessageDigest(digest), ref.RequestID)
	if e != nil {
		return fmt.Errorf("sign mirror: %w", e)
	}
	lease, e := n.lease(ctx)
	if e != nil {
		return e
	}
	auditor, e := s.d.BeginSpendAudit(ctx, lease)
	if e != nil {
		return e
	}
	defer auditor.Close()
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := s.CheckMPCBinding(c, tx, pair.PairingID, d); e != nil {
			return e
		}
		old, e := tx.Peering().Get(c, s.d.Instance, p.ExposureMirror, ref.RequestID)
		if e == nil {
			var prior attestation
			if json.Unmarshal(old.Body.Payload, &prior) != nil || old.Body.SourceHash != mirror.Body.SourceHash || !bytes.Equal(prior.Evidence, res.Payload) {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if e = tx.Peering().Append(c, head, mirror); e != nil {
			return e
		}
		chain := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RoleLocal}
		id := quota.EventID(ref, "mirror")
		if e = auditor.Append(c, tx, audit.Request{Chain: chain, EventID: id, Fact: audit.Fact{Kind: audit.ExposureMirrored, SubjectID: ref.RequestID, Version: 1, StateHash: [32]byte(digest)}}); e != nil {
			return e
		}
		return tx.Outbox().Enqueue(c, chain, id, []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, s.d.Now())
	})
}
