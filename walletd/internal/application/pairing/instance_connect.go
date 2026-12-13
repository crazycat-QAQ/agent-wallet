package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) connectInstance(ctx context.Context, lease secret.InstanceUnlockLease, p identity.PrincipalContext, h identity.DeviceKeyHandle, a base.Authorization, q model.OwnerRequest) (model.Result, error) {
	if e := s.requireLegacyPair(ctx, a.PairingID); e != nil {
		return model.Result{}, e
	}
	b, bh, e := s.instanceDeclaration(a)
	if e != nil {
		return model.Result{}, e
	}
	hashText := "0x" + hex.EncodeToString(bh[:])
	existing, st, e := s.instanceRecord(ctx, a.PairingID)
	missing := errors.Is(e, core.ErrNotFound)
	if e != nil && !missing {
		return model.Result{}, e
	}
	var effects []recordEffect
	if missing {
		effect, e := s.prepareInstanceRecord(ctx, h, a, "COMMITTING", nil, p.ProofHash(), string(q.Body.OperationID))
		if e != nil {
			return model.Result{}, e
		}
		effects = append(effects, effect)
	} else if st.Binding != b || existing.Body.State == "REVOKED" || existing.Body.State == "CONFLICT" {
		return model.Result{}, core.ErrInvalidTransition
	}
	// The Owner receipt accepts a durable intent, not the distributed outcome.
	_, e = s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return e
		}
		if e := s.uniqueInstance(c, tx, a); e != nil {
			return e
		}
		return s.applyEffects(c, tx, effects)
	}, model.Result{State: "PAIR_CONNECT_ACCEPTED", Hash: hashText, Version: b.Version})
	if e != nil {
		return model.Result{}, e
	}
	local, _, e := s.instanceRecord(ctx, a.PairingID)
	if e != nil {
		return model.Result{}, e
	}
	if local.Body.State == "ACTIVE" {
		active, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, local)
		if e != nil {
			return model.Result{}, e
		}
		live, _, e := s.call(ctx, h, a, q, model.PairAck, active)
		if e != nil {
			return model.Result{}, e
		}
		remote, e := s.verifyRemoteRecord(ctx, a, live.Payload, model.InstanceBinding, a.PairingID)
		if e != nil || remote.Body.State != "ACTIVE" {
			return model.Result{}, core.ErrAuthorizationDenied
		}
		return model.Result{State: "PAIRED", Hash: hashText, Version: b.Version}, nil
	}
	declaration, e := s.d.Codec.EncodeInstanceBinding(b)
	if e != nil {
		return model.Result{}, e
	}
	ready, _, e := s.call(ctx, h, a, q, model.PairClaim, declaration)
	if e != nil {
		return model.Result{}, e
	}
	remote, e := s.verifyRemoteRecord(ctx, a, ready.Payload, model.InstanceBinding, a.PairingID)
	if e != nil {
		return model.Result{}, e
	}
	var remoteState instanceState
	if json.Unmarshal(remote.Body.Payload, &remoteState) != nil || remoteState.Binding != b {
		return model.Result{}, core.ErrVersionConflict
	}
	localRaw, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, local)
	if e != nil {
		return model.Result{}, e
	}
	committed, _, e := s.call(ctx, h, a, q, model.PairCommit, localRaw)
	if e != nil {
		return model.Result{}, e
	}
	remote, e = s.verifyRemoteRecord(ctx, a, committed.Payload, model.InstanceBinding, a.PairingID)
	if e != nil {
		return model.Result{}, e
	}
	if remote.Body.State != "ACTIVE" || json.Unmarshal(remote.Body.Payload, &remoteState) != nil || remoteState.Binding != b {
		return model.Result{}, core.ErrVersionConflict
	}
	effect, e := s.prepareInstanceRecord(ctx, h, a, "ACTIVE", committed.Payload, p.ProofHash(), string(q.Body.OperationID))
	if e != nil {
		return model.Result{}, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := s.current(tx.Context(), tx, p, h.Identity()); e != nil {
			return e
		}
		if e := s.uniqueInstance(tx.Context(), tx, a); e != nil {
			return e
		}
		return s.applyEffects(tx.Context(), tx, []recordEffect{effect})
	})
	if e != nil {
		return model.Result{}, e
	}
	activeRaw, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, effect.Record)
	if e != nil {
		return model.Result{}, e
	}
	if _, _, e = s.call(ctx, h, a, q, model.PairAck, activeRaw); e != nil {
		return model.Result{}, e
	}
	return model.Result{State: "PAIRED", Hash: hashText, Version: b.Version}, nil
}
