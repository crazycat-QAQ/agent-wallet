package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (svc *Service) HandleSignResult(ctx context.Context, t port.TransportIdentity, request string, q p.PeerRequest) (p.Result, error) {
	if svc == nil || svc.d.Sessions == nil || ctx == nil {
		return p.Result{}, core.ErrInvalidArgument
	}
	s := svc.d.Sessions
	l, e := svc.mpcLease(ctx)
	if e != nil {
		return p.Result{}, e
	}
	peer, h, e := s.authenticatePeer(ctx, l, t, q)
	if e != nil {
		return p.Result{}, e
	}
	defer h.Destroy()
	var query resultQuery
	if s.d.Role != core.RolePolicy || !q.Body.Action.IsSignResult() || json.Unmarshal(q.Body.Payload, &query) != nil || query.Scope.Request != request || query.Scope.Pair != peer.pair.PairingID || query.Scope.Wallet != string(q.Body.WalletID) || query.Scope.Binding != q.Body.Version {
		return p.Result{}, core.ErrScopeMismatch
	}
	canonicalQuery, err := json.Marshal(query)
	if err != nil || !bytes.Equal(canonicalQuery, q.Body.Payload) {
		return p.Result{}, core.ErrInvalidMessageEncoding
	}
	n := svc.TaskParticipant()
	out := p.Result{State: "PENDING", Version: 1}
	var received p.SignedRecord
	if q.Body.Action == p.ResultAck {
		command, x := s.d.PeerCodec.EncodePeerCommand(q.Body)
		if x != nil {
			return p.Result{}, x
		}
		proof, x := s.d.Identity.EncodeSignedPeerEnvelope(q.Proof)
		if x != nil {
			return p.Result{}, x
		}
		ackBody, x := json.Marshal(signedDeliveryAck{resultQuery: query, Command: command, Proof: proof})
		if x != nil {
			return p.Result{}, x
		}
		received, e = s.signRecordFor(ctx, h, p.Head{Instance: s.d.Instance, Kind: p.ResultReceived, ID: request}, peer.pair, "RECEIVED", ackBody, peer.hash, request)
		if e != nil {
			return p.Result{}, e
		}
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if !query.QuotaOnly && (query.Plan != "" || query.Start != 0) {
			return core.ErrScopeMismatch
		}
		if query.EvidenceOnly || query.QuotaOnly {
			if q.Body.Action != p.ResultStatus {
				return core.ErrScopeMismatch
			}
			d, g, e := n.rebuiltSign(c, tx, request)
			if e != nil {
				return e
			}
			if resultScopeFor(d, peer.pair.PairingID) != query.Scope || d.Local.Device != peer.remote {
				return core.ErrScopeMismatch
			}
			if e = s.CheckMPCBinding(c, tx, peer.pair.PairingID, d); e != nil {
				return e
			}
			if query.QuotaOnly {
				if query.EvidenceOnly {
					return core.ErrScopeMismatch
				}
				if len(query.Plan) > 0 {
					raw, e := base64.StdEncoding.Strict().DecodeString(query.Plan)
					if e != nil {
						return core.ErrInvalidMessageEncoding
					}
					plan, e := s.d.Plans.DecodePlan(raw)
					if e != nil {
						return e
					}
					if e = tx.Quota().SaveMPCPlan(c, g.Entry.Ref, plan, query.Start); e != nil {
						return e
					}
				}
				resolution, e := tx.Quota().MPCResolution(c, g.Entry.Ref)
				if errors.Is(e, core.ErrNotFound) {
					_, e = tx.Quota().MPCPlan(c, g.Entry.Ref)
					if errors.Is(e, core.ErrNotFound) {
						out.State = "PLAN_REQUIRED"
						return nil
					}
					return e
				}
				if e != nil {
					return e
				}
				out.State = "SETTLED"
				if resolution.Final == nil {
					// A current signed release would let A reuse the nonce. Leave the
					// historical record readable on B even when it can no longer attest it.
					if e := tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); e != nil {
						return e
					}
					out.State = "RELEASED"
				}
				out.Payload, e = json.Marshal(resolution)
				return e
			}
			out, e = n.evidence(c, tx, g)
			return e
		}
		resolve := n.resultBinding
		if q.Body.Action == p.ResultFetch {
			resolve = n.resultAuthority
		}
		d, grant, e := resolve(c, tx, query.Scope)
		if e != nil {
			return e
		}
		if d.Local.Device != peer.remote {
			return core.ErrScopeMismatch
		}
		row, e := tx.Peering().Get(c, s.d.Instance, p.ResultDelivery, request)
		if errors.Is(e, core.ErrNotFound) && q.Body.Action == p.ResultStatus {
			session, x := tx.MPCSessions().Get(c, d.Scope.SessionID)
			if x != nil {
				return x
			}
			if session.Record.State.Terminal() {
				out.State = "OUTCOME_UNKNOWN"
				ref := job.JobRef{Environment: s.d.Environment, Wallet: core.WalletRef{InstanceID: s.d.Instance, WalletID: d.Scope.WalletID}, RequestID: request}
				gate, err := tx.Quota().Exposure(c, ref)
				if err == nil {
					out.State = "UNKNOWN_LOCKED"
					out.Payload, err = json.Marshal(delivery{Scope: query.Scope, Exposure: identity.MessageDigest(gate.ExposureHash)})
					return err
				}
				if !errors.Is(err, core.ErrNotFound) {
					return err
				}
			} else {
				out.State = "IN_PROGRESS"
			}
			return nil
		}
		if e != nil {
			return e
		}
		var v delivery
		if json.Unmarshal(row.Body.Payload, &v) != nil || v.Scope != query.Scope || v.Expected == (identity.MessageDigest{}) {
			return core.ErrStorageFailure
		}
		gate, err := tx.Quota().Exposure(c, grant.Entry.Ref)
		if err != nil {
			return err
		}
		req := gate.Exposure.Receipt.Request
		if identity.MessageDigest(gate.ExposureHash) != v.Exposure || req.MPC == nil || req.MPC.SessionID != query.Scope.Session || req.PlanHash != grant.Entry.Plan.Hash {
			return core.ErrStorageFailure
		}
		if len(v.Box) > 0 && v.BoxHash != sha256.Sum256(v.Box) {
			return core.ErrStorageFailure
		}
		if q.Body.Action != p.ResultStatus && (query.Expected != v.Expected || query.BoxHash != v.BoxHash || len(v.Box) == 0) {
			return core.ErrScopeMismatch
		}
		out.State = "READY"
		if len(v.Box) == 0 {
			out.State = "HASH_ONLY"
		}
		if q.Body.Action != p.ResultFetch {
			v.Box = nil
		}
		ack, e := tx.Peering().Get(c, s.d.Instance, p.ResultReceived, request)
		if e == nil {
			var original resultQuery
			if json.Unmarshal(ack.Body.Payload, &original) != nil || original.Scope != v.Scope || original.Expected != v.Expected || original.BoxHash != v.BoxHash {
				return core.ErrStorageFailure
			}
			out.State = "RECEIVED"
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		} else if q.Body.Action == p.ResultAck {
			if e = tx.Peering().Append(c, p.Head{Instance: s.d.Instance, Kind: p.ResultReceived, ID: request}, received); e != nil {
				return e
			}
			out.State = "RECEIVED"
			ack = received
		}
		if out.State == "RECEIVED" {
			v.Ack, e = encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, ack)
			if e != nil {
				return e
			}
		}
		if q.Body.Action == p.ResultAck {
			if err := tx.MPCSessions().ResolveDeliveredSign(c, core.WalletRef{InstanceID: s.d.Instance, WalletID: d.Scope.WalletID}, request, d.Scope.SessionID); err != nil {
				return err
			}
		}
		out.Payload, e = json.Marshal(v)
		return e
	})
	if e != nil {
		return p.Result{}, e
	}
	body, e := json.Marshal(out)
	if e != nil {
		return p.Result{}, e
	}
	signed, e := s.signRecordFor(ctx, h, p.Head{Instance: s.d.Instance, Kind: p.PairRuntime, ID: query.Scope.Pair}, peer.pair, out.State, body, peer.hash, string(q.Body.OperationID))
	if e != nil {
		return p.Result{}, e
	}
	out.Receipt, e = encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, signed)
	return out, e
}
