package pairing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) TLSIdentity(ctx context.Context, lease secret.InstanceUnlockLease, pid string) (peerport.TLSIdentity, error) {
	if s == nil || s.d.Materials == nil {
		return nil, core.ErrIdentityUnavailable
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return nil, e
	}
	defer h.Destroy()
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { _, e := s.approval(tx.Context(), tx, pid, h.Identity()); return e })
	if e != nil {
		return nil, e
	}
	r, e := s.record(ctx, model.CertificateRecord, pid)
	var cert model.Certificate
	if e == nil {
		if r.Body.State != "ACTIVE" || json.Unmarshal(r.Body.Payload, &cert) != nil || cert.Validate() != nil {
			return nil, core.ErrStorageFailure
		}
	} else if !errors.Is(e, core.ErrNotFound) {
		return nil, e
	}
	if e != nil || identity.MessageTime(s.d.Now().UnixMilli()) >= cert.Statement.NotAfter {
		// Recover a crash between task admission and certificate publication. A
		// legacy pairing with no such signed task still uses certificate.issue.
		var grant base.TaskRecord
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var x error
			grant, x = tx.OwnerTasks().RecentForPair(tx.Context(), s.d.Instance, pid)
			if x != nil {
				return x
			}
			return s.taskCurrent(tx.Context(), tx, grant, h.Identity())
		})
		if e != nil {
			return nil, e
		}
		if e = s.ensureTaskCertificate(ctx, lease, h, grant); e != nil {
			return nil, e
		}
		r, e = s.record(ctx, model.CertificateRecord, pid)
		if e != nil || json.Unmarshal(r.Body.Payload, &cert) != nil {
			return nil, core.ErrIdentityUnavailable
		}
	}
	return s.d.Materials.Open(ctx, lease, cert)
}
func (s *Sessions) VerifyTLS(ctx context.Context, lease secret.InstanceUnlockLease, der []byte) (model.CertificateStatement, error) {
	if s == nil || s.d.Materials == nil {
		return model.CertificateStatement{}, core.ErrIdentityUnavailable
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return model.CertificateStatement{}, e
	}
	defer h.Destroy()
	statement, e := s.d.Materials.Inspect(ctx, der)
	if e != nil {
		return model.CertificateStatement{}, e
	}
	var a base.Authorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = s.approval(tx.Context(), tx, statement.PairingID, h.Identity())
		return e
	})
	if e != nil {
		return model.CertificateStatement{}, e
	}
	return s.d.Materials.Verify(ctx, der, a, h.Identity())
}

type peerPrincipal struct {
	pair    base.Authorization
	remote  base.Device
	request model.PeerRequest
	hash    identity.MessageDigest
}

func (s *Sessions) authenticatePeer(ctx context.Context, lease secret.InstanceUnlockLease, transport peerport.TransportIdentity, q model.PeerRequest) (peerPrincipal, identity.DeviceKeyHandle, error) {
	bad := func(e error) (peerPrincipal, identity.DeviceKeyHandle, error) { return peerPrincipal{}, nil, e }
	if transport == nil || q.Body.Validate() != nil || q.Proof.Validate() != nil || q.Body.Instance != s.d.Instance || q.Body.Environment != s.d.Environment || q.Body.OperationID != core.OperationID(q.Proof.Message.Request.RequestID) {
		return bad(core.ErrAuthenticationFailed)
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return bad(e)
	}
	var a base.Authorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = s.approval(tx.Context(), tx, q.Body.PairingID, h.Identity())
		return e
	})
	if e != nil {
		h.Destroy()
		return bad(e)
	}
	remote := a.Devices.Policy
	if s.d.Role == core.RolePolicy {
		remote = a.Devices.Local
	}
	statement := transport.Statement()
	if statement.PairingID != a.PairingID || statement.Devices != a.Devices || statement.Issuer != remote.Instance || statement.Environment != a.Environment {
		h.Destroy()
		return bad(core.ErrAuthenticationFailed)
	}
	m := q.Proof.Message
	bh, e := s.d.PeerCodec.HashPeerCommand(q.Body)
	if e != nil || m.Header.BodyHash != bh || m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: s.d.Instance}) || m.Header.Environment != s.d.Environment || m.Header.KeyID != remote.Key.KeyID || uint64(m.Header.CredentialVersion) != uint64(remote.CredentialVersion) || m.SenderInstanceID != remote.Instance || m.SenderDeviceID != remote.DeviceID || m.SenderRole != remote.Role {
		h.Destroy()
		return bad(core.ErrAuthenticationFailed)
	}
	expectedBody := identity.BodyType("peer.control." + string(q.Body.Action) + ".v1")
	if q.Body.Action == model.PairClaim {
		expectedBody = "pairing.claim.v1"
	}
	sidHash := sha256.Sum256([]byte(q.Body.OperationID))
	sid := "control-" + hex.EncodeToString(sidHash[:])
	if m.Replay.MessageID != sid || m.Replay.SessionID != sid || m.Request.IdempotencyKey != sid {
		h.Destroy()
		return bad(core.ErrAuthenticationFailed)
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	if m.Header.BodyType != expectedBody || m.Replay.Sequence != 1 || m.Replay.IssuedAt > now+30000 || now >= m.Replay.Expiry {
		h.Destroy()
		return bad(core.ErrAuthenticationExpired)
	}
	if e = s.d.Signatures.VerifyPeerEnvelope(ctx, remote.Key.PublicKey, q.Proof); e != nil {
		h.Destroy()
		return bad(e)
	}
	raw, e := s.d.Identity.EncodeSignedPeerEnvelope(q.Proof)
	if e != nil {
		h.Destroy()
		return bad(e)
	}
	hash := identity.MessageDigest(sha256.Sum256(append([]byte("agent-wallet/peer-request/v1\x00"), raw...)))
	return peerPrincipal{a, remote, q, hash}, h, nil
}
func (s *Sessions) Handle(ctx context.Context, lease secret.InstanceUnlockLease, transport peerport.TransportIdentity, q model.PeerRequest) (model.Result, error) {
	if s == nil || ctx == nil {
		return model.Result{}, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return model.Result{}, e
	}
	defer s.leave()
	if q.Body.Action == model.AuditExchange || q.Body.Action == model.AuditAck {
		ctx = storage.WorkerAdmission(ctx)
	}
	p, h, e := s.authenticatePeer(ctx, lease, transport, q)
	if e != nil {
		return model.Result{}, e
	}
	defer h.Destroy()
	var old model.RequestReceipt
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		if e := s.peerWalletCurrent(tx.Context(), tx, q.Body); e != nil {
			return e
		}
		old, e = tx.Peering().Receipt(tx.Context(), s.d.Instance, p.remote.Instance, q.Proof.Message.Replay.MessageID)
		return e
	})
	if e == nil {
		if old.Hash != p.hash {
			return model.Result{}, core.ErrReplayDetected
		}
		var out model.Result
		if json.Unmarshal(old.Response, &out) != nil {
			return out, core.ErrStorageFailure
		}
		return out, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return model.Result{}, e
	}
	if s.d.Role != core.RolePolicy {
		return model.Result{}, core.ErrAuthorizationDenied
	}
	var effects []recordEffect
	var out model.Result
	switch q.Body.Action {
	case model.PairClaim, model.PairCommit, model.PairAck:
		effects, out, e = s.planInstancePeer(ctx, p, h)
	case model.WalletClaim, model.WalletCommit, model.WalletAck:
		effects, out, e = s.planWalletPeer(ctx, p, h)
	case model.AuditExchange, model.AuditAck:
		out, e = s.receiveAudit(ctx, p)
	case model.QuotaRead:
		out, e = s.quotaView(ctx, p)
	case model.PaymentReceipt:
		record, err := s.record(ctx, model.SpendAuthorization, string(q.Body.Payload))
		if err != nil {
			return model.Result{}, err
		}
		var grant SignAuthorization
		if record.Body.PairingID != p.pair.PairingID || json.Unmarshal(record.Body.Payload, &grant) != nil || grant.Entry.Ref.Wallet.WalletID != q.Body.WalletID {
			return model.Result{}, core.ErrScopeMismatch
		}
		out.State = "RESERVATION_RECORDED"
		out.Payload, e = encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, record)
	case model.RecoverPayment:
		out, e = s.fencePayment(ctx, p, h)
	case model.LeaseProbe:
		if s.d.ReadWalletLease == nil {
			return model.Result{}, core.ErrAuthorizationUnavailable
		}
		ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: q.Body.WalletID}
		view := PeerPaymentView{NodeLeaseView: s.d.ReadWalletLease(ctx, ref)}
		out.State = "OBSERVED"
		if len(q.Body.Payload) > 0 {
			e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				c := tx.Context()
				if err := tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); err != nil {
					return err
				}
				row, err := tx.Peering().Get(c, s.d.Instance, model.SpendAuthorization, string(q.Body.Payload))
				if errors.Is(err, core.ErrNotFound) {
					out.State = "NO_RESERVATION"
					return nil
				}
				if err != nil {
					return err
				}
				var grant SignAuthorization
				if row.Body.PairingID != p.pair.PairingID || json.Unmarshal(row.Body.Payload, &grant) != nil || grant.Entry.Ref.Wallet != ref {
					return core.ErrScopeMismatch
				}
				view.Finality = s.d.FinalityRules[grant.Entry.Slot.Account.Chain.Reference]
				view.ReservedFee, _ = grant.Entry.EVM.MaximumGasCost.Decimal()
				session, readErr := tx.MPCSessions().Get(c, signSessionID(row.Proof.Message.Header.BodyHash))
				if readErr != nil && !errors.Is(readErr, core.ErrNotFound) {
					return readErr
				}
				if readErr == nil && session.Record.State == mpcsession.Completed && session.RunningSinceMS > 0 {
					if elapsed := int64(session.Record.UpdatedAt) - session.RunningSinceMS; elapsed >= 0 {
						view.SigningMS = &elapsed
					}
				}
				out.State = "RESERVATION_RECORDED"
				return nil
			})
			if e != nil {
				return model.Result{}, e
			}
		}
		out.Payload, e = json.Marshal(view)
	case model.ReadyProbe:
		out, e = s.checkPeerReadiness(ctx, q.Body)
	case model.PolicyHead:
		out, e = s.policyHead(ctx, p)
	case model.PolicyDeliver:
		out, e = s.policyDelivery(ctx, p)
	case model.WalletState:
		out, e = s.walletStateResult(ctx, p)
	case model.TaskPeerState:
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var x error
			out, _, x = s.taskObservation(tx.Context(), tx, q.Body)
			return x
		})
	case model.KeygenPeerState:
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var err error
			out, err = s.keygenObservation(tx.Context(), tx, q.Body)
			return err
		})
	default:
		return model.Result{}, core.ErrAuthorizationDenied
	}
	if e != nil {
		return model.Result{}, e
	}
	payload, _ := json.Marshal(out)
	head := model.Head{Instance: s.d.Instance, Kind: model.PairRuntime, ID: q.Body.PairingID}
	receipt, e := s.signRecord(ctx, h, head, q.Body.PairingID, out.State, payload, p.hash, string(q.Body.OperationID))
	if e != nil {
		return model.Result{}, e
	}
	raw, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, receipt)
	if e != nil {
		return model.Result{}, e
	}
	out.Receipt = raw
	response, _ := json.Marshal(out)
	request, _ := json.Marshal(q)
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, e := s.approval(tx.Context(), tx, q.Body.PairingID, h.Identity()); e != nil {
			return e
		}
		if e := s.peerWalletCurrent(tx.Context(), tx, q.Body); e != nil {
			return e
		}
		if e := s.uniqueInstance(tx.Context(), tx, p.pair); e != nil {
			return e
		}
		if e := s.applyEffects(tx.Context(), tx, effects); e != nil {
			return e
		}
		for _, effect := range effects {
			if effect.Record.Body.Kind == model.WalletBinding && effect.Record.Body.State == "CONFLICT" {
				ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: q.Body.WalletID}
				w, e := tx.Wallets().Get(tx.Context(), ref)
				if e != nil {
					return e
				}
				if _, e = tx.Peering().LockWallet(tx.Context(), ref, w.Version, s.d.Now().UTC()); e != nil {
					return e
				}
			}
		}
		// Head is read-only and bound to a fresh Device nonce. Repeating a poll
		// may re-read the head but cannot mutate policy or create unbounded receipts.
		if q.Body.Action == model.PaymentReceipt || q.Body.Action == model.RecoverPayment || q.Body.Action == model.LeaseProbe || q.Body.Action == model.ReadyProbe || q.Body.Action == model.AuditExchange || q.Body.Action == model.AuditAck || q.Body.Action == model.PolicyHead || q.Body.Action == model.QuotaRead {
			return nil
		}
		return tx.Peering().Consume(tx.Context(), model.RequestReceipt{Instance: s.d.Instance, Source: p.remote.Instance, MessageID: q.Proof.Message.Replay.MessageID, Hash: p.hash, Request: request, Response: response})
	})
	if e != nil {
		return model.Result{}, e
	}
	return out, nil
}
