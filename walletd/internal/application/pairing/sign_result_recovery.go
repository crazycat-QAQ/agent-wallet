package pairing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type resultFlight struct {
	done chan struct{}
	err  error
}

// One in-flight lookup per original request on A. Each waiting caller keeps
// its own cancellation; a later retry can start after the leader exits.
func (n *TaskParticipant) RecoverSign(ctx context.Context, ref job.JobRef) (err error) {
	if n == nil || ctx == nil || ref.Validate() != nil || ref.Wallet.InstanceID != n.s.d.Instance || n.s.d.Role != core.RoleLocal {
		return core.ErrScopeMismatch
	}
	s := n.s
	s.resultMu.Lock()
	if prior := s.resultFlights[ref]; prior != nil {
		s.resultMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-prior.done:
			return prior.err
		}
	}
	if s.resultFlights == nil {
		s.resultFlights = make(map[job.JobRef]*resultFlight)
	}
	flight := &resultFlight{done: make(chan struct{}), err: core.ErrSigningUncertain}
	s.resultFlights[ref] = flight
	s.resultMu.Unlock()
	defer func() { s.resultMu.Lock(); delete(s.resultFlights, ref); close(flight.done); s.resultMu.Unlock() }()
	flight.err = n.recoverOriginal(ctx, ref)
	return flight.err
}
func (n *TaskParticipant) recoverOriginal(ctx context.Context, ref job.JobRef) error {
	s := n.s
	dialer, ok := s.caller.(port.ResultDialer)
	if !ok {
		return core.ErrAuthorizationUnavailable
	}
	h, e := n.device(ctx)
	if e != nil {
		return e
	}
	defer h.Destroy()
	pair, e := n.resultPair(ctx, h, ref)
	if e != nil {
		return e
	}
	d, e := n.SignDescriptor(ctx, ref.RequestID)
	if e != nil {
		return e
	}
	if d.Scope.WalletID != ref.Wallet.WalletID || d.Local.Device != pair.Devices.Local {
		return core.ErrScopeMismatch
	}
	scope := resultScopeFor(d, pair.PairingID)
	var g SignAuthorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { _, v, e := n.resultAuthority(tx.Context(), tx, scope); g = v; return e })
	if e != nil {
		return e
	}
	if g.Recipient == nil {
		return core.ErrSigningUncertain
	}
	if g.Recipient.Version != s.d.RecipientVersion {
		return core.ErrScopeMismatch
	}
	ch, e := dialer.DialResult(ctx, pair.PairingID, string(pair.Devices.Policy.Instance), ref.RequestID)
	if e != nil {
		return e
	}
	defer ch.Close()
	query := resultQuery{Scope: scope}
	call := func(action p.Action) (p.Result, error) {
		var nonce [16]byte
		if _, e := rand.Read(nonce[:]); e != nil {
			return p.Result{}, e
		}
		raw, e := json.Marshal(query)
		if e != nil {
			return p.Result{}, e
		}
		now := identity.MessageTime(s.d.Now().UnixMilli())
		res, _, e := s.callUsing(ctx, ch, h, pair, p.Command{WalletID: ref.Wallet.WalletID, Version: g.Binding, OperationID: core.OperationID(hex.EncodeToString(nonce[:]))}, action, raw, now, now+60000)
		return res, e
	}
	res, e := call(p.ResultStatus)
	if e != nil {
		return e
	}
	if res.State != "READY" && res.State != "RECEIVED" {
		return core.ErrSigningUncertain
	}
	var v delivery
	if json.Unmarshal(res.Payload, &v) != nil || v.Scope != scope || v.Expected == (identity.MessageDigest{}) || v.BoxHash == (identity.MessageDigest{}) || v.Exposure == (identity.MessageDigest{}) {
		return core.ErrScopeMismatch
	}
	query.Expected, query.BoxHash = v.Expected, v.BoxHash
	payload, e := n.SignedPayload(ctx, ref.Wallet, ref.RequestID)
	if errors.Is(e, core.ErrNotFound) {
		if s.d.OpenResult == nil || s.d.RestoreSignature == nil || s.d.Assemble == nil {
			return core.ErrAuthorizationUnavailable
		}
		if e = n.mirrorExposure(ctx, ref, ch); e != nil {
			return e
		}
		res, e = call(p.ResultFetch)
		if e != nil {
			return e
		}
		var fetched delivery
		if json.Unmarshal(res.Payload, &fetched) != nil || fetched.Scope != scope || fetched.Expected != v.Expected || fetched.Exposure != v.Exposure || sha256.Sum256(fetched.Box) != v.BoxHash {
			return core.ErrScopeMismatch
		}
		l, e := n.lease(ctx)
		if e != nil {
			return e
		}
		e = s.d.OpenResult(ctx, l, base.RecipientRef{Version: g.Recipient.Version, KeyID: base.OwnerRecipientID(g.Recipient.Public)}, v.info(*g.Recipient), fetched.Box, func(b []byte) error {
			if len(b) != 130 {
				return core.ErrInvalidMessageEncoding
			}
			cp := signing.SignatureCheckpoint{Wallet: ref.Wallet, RequestID: ref.RequestID, SessionID: d.Scope.SessionID, PlanHash: [32]byte(scope.Plan)}
			copy(cp.PublicKey[:], b)
			copy(cp.Signature[:], b[33:98])
			defer clear(cp.Signature[:])
			copy(cp.SigningDigest[:], b[98:])
			e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				c := tx.Context()
				if _, _, err := n.resultAuthority(c, tx, scope); err != nil {
					return err
				}
				plan, h, err := storage.LocalSignPlan(c, tx, ref)
				if err != nil {
					return err
				}

				if h != cp.PlanHash {
					return core.ErrScopeMismatch
				}
				verified, err := s.d.Assemble(c, plan, cp)
				if err != nil {
					return err
				}
				hash, err := verified.ExpectedTxHash().Bytes32()
				if err != nil || hash != [32]byte(v.Expected) {
					return core.ErrSigningInputMismatch
				}
				return nil
			})
			if e != nil {
				return e
			}
			return s.d.RestoreSignature(ctx, cp, d.Scope.KeyRef, scope.Config, func(c context.Context, tx storage.TxPorts) error {
				_, _, err := n.resultAuthority(c, tx, scope)
				if err != nil {
					return err
				}
				mirror, err := tx.Peering().Get(c, s.d.Instance, p.ExposureMirror, ref.RequestID)
				if err != nil {
					return err
				}
				if mirror.Body.SourceHash != v.Exposure || mirror.Body.State != "MIRRORED" {
					return core.ErrScopeMismatch
				}
				return nil
			})
		})
		if e != nil {
			return e
		}
		payload, e = n.SignedPayload(ctx, ref.Wallet, ref.RequestID)
	}
	if e != nil {
		return e
	}
	hash, e := payload.ExpectedTxHash().Bytes32()
	if e != nil || hash != [32]byte(v.Expected) {
		return core.ErrSigningInputMismatch
	}
	if d.Scope.Operation.AuthorizationKind != signing.AuthorizationOwnerRecovery {
		if _, e = n.PublishSign(ctx, ref); e != nil {
			return e
		}
	}
	op.Event(ctx, op.Delivery, op.Started, ref.RequestID)
	res, e = call(p.ResultAck)
	if e != nil {
		return e
	}
	if res.State != "RECEIVED" {
		return core.ErrInvalidTransition
	}
	var response delivery
	if json.Unmarshal(res.Payload, &response) != nil || response.Scope != scope || response.Expected != query.Expected || response.BoxHash != query.BoxHash {
		return core.ErrScopeMismatch
	}
	evidence, err := s.verifyRemoteRecord(ctx, pair, response.Ack, p.ResultReceived, ref.RequestID)
	if err != nil {
		return err
	}
	var acked signedDeliveryAck
	if evidence.Body.State != "RECEIVED" || json.Unmarshal(evidence.Body.Payload, &acked) != nil || acked.resultQuery != query {
		return core.ErrScopeMismatch
	}
	raw, err := json.Marshal(signedDeliveryAck{resultQuery: query, Proof: response.Ack})
	if err != nil {
		return err
	}
	head := p.Head{Instance: s.d.Instance, Kind: p.ResultReceived, ID: ref.RequestID}
	rec, e := s.signRecordFor(ctx, h, head, pair, "RECEIVED", raw, sha256.Sum256(res.Receipt), ref.RequestID)
	if e != nil {
		return e
	}
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, _, err := n.resultAuthority(c, tx, scope); err != nil {
			return err
		}
		old, err := tx.Peering().Get(c, head.Instance, p.ResultReceived, ref.RequestID)
		if err == nil {
			var prior signedDeliveryAck
			if json.Unmarshal(old.Body.Payload, &prior) != nil || prior.resultQuery != query {
				return core.ErrIdempotencyConflict
			}
		} else if errors.Is(err, core.ErrNotFound) {
			if err = tx.Peering().Append(c, head, rec); err != nil {
				return err
			}
		} else {
			return err
		}
		return tx.MPCSessions().ResolveDeliveredSign(c, ref.Wallet, ref.RequestID, scope.Session)
	})
}

// PendingResults scans the durable A-side receipt mirrors in stable pages. A
// process can die before scheduling a retry; the session row survives it.
func (n *TaskParticipant) PendingResults(ctx context.Context, after string, pageSize int) (out []job.JobRef, next string, err error) {
	if n.s.d.Role != core.RoleLocal {
		return nil, "", core.ErrScopeMismatch
	}
	lease, e := n.lease(ctx)
	if e != nil || lease.Validate() != nil {
		return nil, "", core.ErrInstanceSealed
	}
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		rows, e := tx.Peering().PendingSignReceipts(c, n.s.d.Instance, after, uint32(pageSize))
		if e != nil {
			return e
		}
		for _, row := range rows {
			next = row.Body.ID
			receipt, e := decodeSignedPeerRecord(n.s.d.PeerCodec, n.s.d.Identity, row.Body.Payload)
			if e != nil {
				return e
			}
			var g SignAuthorization
			if json.Unmarshal(receipt.Body.Payload, &g) != nil {
				return core.ErrStorageFailure
			}
			// The recovery cancellation worker owns both initial execution and delivery.
			if g.Entry.Source == quota.SourceRecoveryCancel {
				continue
			}
			_, e = tx.Peering().Get(c, n.s.d.Instance, p.ResultReceived, next)
			acked := e == nil
			if e != nil && !errors.Is(e, core.ErrNotFound) {
				return e
			}
			_, e = tx.Peering().Get(c, n.s.d.Instance, p.ExposureMirror, next)
			if e != nil && !errors.Is(e, core.ErrNotFound) {
				return e
			}
			if e == nil && (g.Recipient == nil || acked) {
				ref := job.JobRef{Environment: n.s.d.Environment, Wallet: core.WalletRef{InstanceID: n.s.d.Instance, WalletID: g.Entry.Ref.Wallet.WalletID}, RequestID: next}
				j, x := n.LocalSignJob(c, tx, ref)
				if x != nil {
					return x
				}
				if j.State == job.Signed {
					continue
				}
				_, x = tx.MPCSessions().Commitment(c, ref.Wallet, next)
				if errors.Is(x, core.ErrNotFound) {
					continue
				}
				if x != nil {
					return x
				}
			}
			session, e := tx.MPCSessions().Get(c, signSessionID(receipt.Proof.Message.Header.BodyHash))
			if errors.Is(e, core.ErrNotFound) {
				continue
			}
			if e != nil {
				return e
			}
			if session.Record.State != m.Completed && session.Record.State != m.Unknown {
				continue
			}
			out = append(out, job.JobRef{Environment: n.s.d.Environment, Wallet: core.WalletRef{InstanceID: n.s.d.Instance, WalletID: g.Entry.Ref.Wallet.WalletID}, RequestID: next})
		}
		if len(rows) < pageSize {
			next = ""
		}
		return nil
	})
	return
}
