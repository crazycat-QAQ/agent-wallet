package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	quotaapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"
	"slices"
)

type quotaReadProof struct{ Body, Proof []byte }

func (n *TaskParticipant) LiveQuota(ctx context.Context, b evm.QueryBody, proof identity.SignedAgentRequest) (evm.QuotaView, error) {
	var out evm.QuotaView
	s := n.s
	if s.d.Role != core.RoleLocal || s.caller == nil {
		return out, core.ErrAuthorizationUnavailable
	}
	ctx = storage.PeerAdmission(ctx)
	h, e := n.device(ctx)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	pair, e := n.signingPair(ctx, h, b.Wallet)
	if e != nil {
		return out, e
	}
	var version core.StateVersion
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, w, x := s.activeWallet(tx.Context(), tx, pair.PairingID, b.Wallet.WalletID)
		version = w.Binding.Version
		return x
	})
	if e != nil {
		return out, e
	}
	body, e := s.d.Queries.EncodeQuery(b)
	if e != nil {
		return out, e
	}
	signed, e := s.d.Identity.EncodeSignedAgentRequest(proof)
	if e != nil {
		return out, e
	}
	raw, e := json.Marshal(quotaReadProof{body, signed})
	if e != nil {
		return out, e
	}
	var nonce [32]byte
	if _, e = io.ReadFull(s.d.Entropy, nonce[:]); e != nil {
		return out, e
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	profile := string(pair.Devices.Policy.Instance)
	if resolver, ok := s.caller.(interface{ ProfileFor(string) string }); ok {
		profile = resolver.ProfileFor(profile)
	}
	cmd := p.Command{WalletID: b.Wallet.WalletID, Version: version, Profile: profile, OperationID: core.OperationID(hex.EncodeToString(nonce[:]))}
	reply, _, e := s.callWithin(ctx, h, pair, cmd, p.QuotaRead, raw, now, now+60000)
	if e != nil {
		return out, e
	}
	if reply.State != "QUOTA_READ" || json.Unmarshal(reply.Payload, &out) != nil || out.PolicyVersion != reply.Version || out.AsOf.IsZero() {
		return evm.QuotaView{}, core.ErrInvalidMessageEncoding
	}
	return out, nil
}
func (s *Sessions) quotaView(ctx context.Context, pn peerPrincipal) (out p.Result, err error) {
	var wire quotaReadProof
	if json.Unmarshal(pn.request.Body.Payload, &wire) != nil {
		return out, core.ErrInvalidMessageEncoding
	}
	b, e := s.d.Queries.DecodeQuery(wire.Body)
	if e != nil {
		return out, e
	}
	proof, e := s.d.Identity.DecodeSignedAgentRequest(wire.Proof)
	if e != nil {
		return out, e
	}
	hash, e := s.d.Queries.HashQuery(b)
	if e != nil {
		return out, e
	}
	msg := proof.Message
	ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: pn.request.Body.WalletID}
	if b.Action != identity.ActionTransactionQuota || b.Wallet != (core.WalletRef{InstanceID: pn.remote.Instance, WalletID: ref.WalletID}) || b.Environment != s.d.Environment || msg.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Wallet.InstanceID, WalletID: b.Wallet.WalletID}) || msg.Header.BodyType != "transaction.quota.v1" || msg.Request.RequestID != string(b.OperationID) || msg.Header.BodyHash != hash || msg.Header.Environment != b.Environment {
		return out, core.ErrScopeMismatch
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		f, _, e := s.walletPolicy(c, tx, ref)
		if e != nil {
			return e
		}
		now := s.d.Now().UTC()
		ms := identity.MessageTime(now.UnixMilli())
		if msg.Replay.IssuedAt > ms+30000 || msg.Replay.Expiry <= ms || msg.AgentID != f.Agent.AgentID || msg.Header.KeyID != f.Agent.Key.KeyID || msg.Header.CredentialVersion != core.StateVersion(f.Agent.CredentialVersion) || !slices.Contains(f.Agent.Scopes, string(b.Action)) {
			return core.ErrAuthorizationDenied
		}
		if e = s.d.Signatures.VerifyAgentRequest(c, f.Agent.Key.PublicKey, proof); e != nil {
			return e
		}
		view, e := quotaapp.ReadView(c, tx, quota.Scope{Wallet: ref, Environment: s.d.Environment}, f, now)
		if e != nil {
			return e
		}
		raw, e := json.Marshal(view)
		if e == nil {
			out = p.Result{State: "QUOTA_READ", Version: f.PolicyVersion, Payload: raw}
		}
		return e
	})
	return
}
