package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"io"
	"strconv"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) policyHead(ctx context.Context, p peerPrincipal) (out peer.Result, err error) {
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		q := p.request.Body
		if e := s.peerWalletCurrent(c, tx, q); e != nil {
			return e
		}
		r, e := tx.Peering().Get(c, s.d.Instance, peer.PolicyRecord, string(q.WalletID))
		if errors.Is(e, core.ErrNotFound) {
			out.State = "NO_POLICY"
			return nil
		}
		if e != nil {
			return e
		}
		var st policyState
		if json.Unmarshal(r.Body.Payload, &st) != nil || st.Authority != core.RolePolicy {
			return core.ErrStorageFailure
		}
		signed, e := s.d.Policies.DecodeSignedManifest(st.Manifest)
		if e != nil {
			return e
		}
		hash, e := s.d.Policies.HashManifest(signed.Manifest)
		if e != nil {
			return e
		}
		out = peer.Result{State: "POLICY_HEAD", Version: signed.Manifest.Fields().PolicyVersion, Hash: hex.EncodeToString(hash[:])}
		return nil
	})
	return
}

type PolicyTarget struct {
	PairID         string
	WalletID       core.WalletID
	PolicyInstance core.InstanceID
}

// A obtains the authoritative head with a fresh challenge and then verifies
// each Owner-signed Manifest. An expired/historical head grants no permission.
func (n *TaskParticipant) EnsurePolicyCurrent(ctx context.Context, pid string, w core.WalletID, profile string) error {
	return n.ensurePolicy(ctx, pid, w, profile, n.s.caller)
}
func (n *TaskParticipant) ensurePolicy(ctx context.Context, pid string, w core.WalletID, profile string, caller peerport.Caller) (err error) {
	s := n.s
	if s.d.Role != core.RoleLocal {
		return core.ErrAuthorizationDenied
	}
	blocker := "LOCAL_POLICY_CHECK_PENDING"
	defer func() {
		if err != nil {
			s.observationMu.Lock()
			obs := s.discoveryHeads[w]
			obs.blocker = blocker
			s.discoveryHeads[w] = obs
			s.observationMu.Unlock()
		}
	}()
	h, e := n.device(ctx)
	if e != nil {
		return e
	}
	defer h.Destroy()
	var pair base.Authorization
	var binding walletState
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		var x error
		pair, x = s.approval(c, tx, pid, h.Identity())
		if x != nil {
			return x
		}
		_, binding, x = s.activeWallet(c, tx, pid, w)
		return x
	})
	if e != nil {
		return e
	}
	bh, e := s.d.Codec.HashWalletBinding(binding.Binding)
	if e != nil {
		return e
	}
	var nonce [32]byte
	if _, e = io.ReadFull(s.d.Entropy, nonce[:]); e != nil {
		return e
	}
	op := core.OperationID(hex.EncodeToString(nonce[:]))
	issued := identity.MessageTime(s.d.Now().UnixMilli())
	q := peer.Command{Environment: s.d.Environment, Instance: s.d.Instance, PairingID: pid, WalletID: w, Profile: profile, Version: binding.Binding.Version, OperationID: op}
	blocker = "PEER_HEAD_UNVERIFIED"
	head, _, e := s.callUsing(ctx, caller, h, pair, q, peer.PolicyHead, nil, issued, issued+60000)
	if e != nil {
		return e
	}
	if head.State == "NO_POLICY" {
		blocker = "PEER_HAS_NO_POLICY"
		return core.ErrPolicySyncPending
	}
	if head.State != "POLICY_HEAD" || head.Version == 0 {
		return core.ErrAuthorizationDenied
	}
	blocker = "LOCAL_POLICY_CHECK_PENDING"
	local, e := s.recordHead(ctx, peer.PolicyRecord, string(w))
	if e != nil {
		return e
	}
	if head.Version < local.Version {
		return core.ErrVersionConflict
	}
	// Bound one network operation. Background scans continue a long catch-up;
	// callers about to sign must wait until the exact head is installed.
	limit := local.Version + 16
	for v := local.Version + 1; v <= head.Version && v <= limit; v++ {
		q.Version = v
		q.OperationID = core.OperationID(string(op) + "-" + strconv.FormatUint(uint64(v), 10))
		resp, _, x := s.callUsing(ctx, caller, h, pair, q, peer.PolicyDeliver, nil, issued, issued+60000)
		if x != nil {
			return x
		}
		var st policyState
		if json.Unmarshal(resp.Payload, &st) != nil || resp.State != "POLICY_DELIVERED" || resp.Version != v || st.Authority != core.RolePolicy || st.VerifiedAt == 0 || st.BindingHash != bh {
			return core.ErrScopeMismatch
		}
		if v == head.Version && resp.Hash != "0x"+head.Hash {
			return core.ErrVersionConflict
		}
		receipt, x := decodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, resp.Receipt)
		if x != nil {
			return x
		}
		_, x = s.installVerifiedPolicy(ctx, h, q, st.Manifest, st.Possession, st.VerifiedAt, true, receipt.Body.SourceHash, func(effect policyEffect, out peer.Result) (peer.Result, error) {
			x := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				if _, e := s.approval(tx.Context(), tx, pid, h.Identity()); e != nil {
					return e
				}
				_, b, e := s.activeWallet(tx.Context(), tx, pid, w)
				if e != nil || b.Binding != binding.Binding {
					return core.ErrScopeMismatch
				}
				return effect(tx.Context(), tx)
			})
			return out, x
		})
		if x != nil {
			return x
		}
	}
	var verifiedKey identity.SigningKeyID
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.approval(c, tx, pid, h.Identity()); e != nil {
			return e
		}
		_, b, e := s.activeWallet(c, tx, pid, w)
		if e != nil || b.Binding != binding.Binding {
			return core.ErrScopeMismatch
		}
		last, e := tx.Peering().Get(c, s.d.Instance, peer.PolicyRecord, string(w))
		if e != nil {
			return e
		}
		if last.Body.Version != head.Version || last.Body.State != "ACTIVE" {
			return core.ErrAuthorizationDenied
		}
		var st policyState
		if json.Unmarshal(last.Body.Payload, &st) != nil || st.Authority != core.RoleLocal {
			return core.ErrStorageFailure
		}
		signed, e := s.d.Policies.DecodeSignedManifest(st.Manifest)
		if e != nil {
			return e
		}
		fields := signed.Manifest.Fields()
		hash, e := s.d.Policies.HashManifest(signed.Manifest)
		owner, x := tx.Identity().GetActiveOwner(c, s.d.Instance)
		now := identity.MessageTime(s.d.Now().UnixMilli())
		if e != nil || x != nil || owner.Key.KeyID != fields.OwnerKeyID || owner.Ref.CredentialVersion != fields.OwnerCredentialVersion || now < fields.NotBefore || now >= fields.ExpiresAt || fields.PolicyVersion != head.Version || hex.EncodeToString(hash[:]) != head.Hash {
			return core.ErrAuthorizationDenied
		}
		verifiedKey = fields.Agent.Key.KeyID
		return nil
	})
	if err == nil {
		s.observationMu.Lock()
		s.discoveryHeads[w] = observedHead{key: verifiedKey, version: head.Version, hash: head.Hash, at: s.d.Now()}
		s.observationMu.Unlock()
	}
	return err
}
