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
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type instanceState struct {
	Binding       base.InstancePeerBinding
	RemoteReceipt []byte
}
type recordEffect struct {
	Head   model.Head
	Record model.SignedRecord
}

func (s *Sessions) instanceDeclaration(a base.Authorization) (base.InstancePeerBinding, identity.MessageDigest, error) {
	h, e := s.d.Codec.HashPairingAuthorization(a)
	if e != nil {
		return base.InstancePeerBinding{}, identity.MessageDigest{}, e
	}
	b := base.InstancePeerBinding{Environment: a.Environment, PairingID: a.PairingID, Devices: a.Devices, AuthorizationHash: h, Version: 1}
	hash, e := s.d.Codec.HashInstanceBinding(b)
	return b, hash, e
}
func (s *Sessions) instanceRecord(ctx context.Context, pid string) (model.SignedRecord, instanceState, error) {
	r, e := s.record(ctx, model.InstanceBinding, pid)
	if e != nil {
		return r, instanceState{}, e
	}
	var state instanceState
	if json.Unmarshal(r.Body.Payload, &state) != nil || state.Binding.Validate() != nil || state.Binding.PairingID != pid {
		return model.SignedRecord{}, instanceState{}, core.ErrStorageFailure
	}
	return r, state, nil
}
func (s *Sessions) verifyRemoteRecord(ctx context.Context, a base.Authorization, raw []byte, kind model.Kind, id string) (model.SignedRecord, error) {
	r, e := decodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, raw)
	if e != nil {
		return r, e
	}
	remote := a.Devices.Policy
	if s.d.Role == core.RolePolicy {
		remote = a.Devices.Local
	}
	bh, e := s.d.PeerCodec.HashPeerRecord(r.Body)
	m := r.Proof.Message
	if e != nil || r.Body.Instance != remote.Instance || r.Body.Environment != a.Environment || r.Body.PairingID != a.PairingID || r.Body.Kind != kind || r.Body.ID != id || m.Replay.Sequence != uint64(r.Body.Version) || m.Replay.IssuedAt != r.Body.UpdatedAt || m.Request.IdempotencyKey != hex.EncodeToString(r.Body.SourceHash[:]) || m.Header.BodyType != model.RecordBodyType || m.Header.BodyHash != bh || m.Header.Environment != a.Environment || m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: s.d.Instance}) || m.SenderInstanceID != remote.Instance || m.SenderDeviceID != remote.DeviceID || m.SenderRole != remote.Role || m.Header.KeyID != remote.Key.KeyID || uint64(m.Header.CredentialVersion) != uint64(remote.CredentialVersion) {
		return model.SignedRecord{}, core.ErrAuthenticationFailed
	}
	if e = s.d.Signatures.VerifyPeerEnvelope(ctx, remote.Key.PublicKey, r.Proof); e != nil {
		return model.SignedRecord{}, e
	}
	return r, nil
}
func (s *Sessions) prepareInstanceRecord(ctx context.Context, h identity.DeviceKeyHandle, a base.Authorization, state string, remote []byte, source identity.MessageDigest, op string) (recordEffect, error) {
	head, e := s.recordHead(ctx, model.InstanceBinding, a.PairingID)
	if e != nil {
		return recordEffect{}, e
	}
	b, _, e := s.instanceDeclaration(a)
	if e != nil {
		return recordEffect{}, e
	}
	payload, e := json.Marshal(instanceState{b, append([]byte(nil), remote...)})
	if e != nil {
		return recordEffect{}, e
	}
	r, e := s.signRecord(ctx, h, head, a.PairingID, state, payload, source, op)
	return recordEffect{head, r}, e
}
func (s *Sessions) uniqueInstance(ctx context.Context, tx storage.TxPorts, a base.Authorization) error {
	rows, e := peerRecords(ctx, tx.Peering(), s.d.Instance, model.InstanceBinding)
	if e != nil {
		return e
	}
	known, effective := false, 0
	for _, r := range rows {
		if r.Body.ID == a.PairingID {
			known = true
			continue
		}
		if r.Body.State == "REVOKED" || r.Body.State == "CONFLICT" {
			continue
		}
		effective++
		var st instanceState
		if json.Unmarshal(r.Body.Payload, &st) != nil {
			return core.ErrStorageFailure
		}
		if st.Binding.Devices.Local.Instance == a.Devices.Local.Instance && st.Binding.Devices.Policy.Instance == a.Devices.Policy.Instance && st.Binding.Devices.Local.Key == a.Devices.Local.Key && st.Binding.Devices.Policy.Key == a.Devices.Policy.Key {
			return core.ErrAlreadyExists
		}
	}
	if !known && effective >= 64 {
		return core.ErrInvalidTransition
	}
	return nil
}
func (s *Sessions) applyEffects(ctx context.Context, tx storage.TxPorts, effects []recordEffect) error {
	for _, e := range effects {
		if err := tx.Peering().Append(ctx, e.Head, e.Record); err != nil {
			return err
		}
	}
	return nil
}

// A bilateral task must finish its own proof exchange. Legacy per-instance
// commands retain their previous authority only for legacy pairings.
func (s *Sessions) requireLegacyPair(ctx context.Context, pid string) error {
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, e := tx.OwnerTasks().Pair(tx.Context(), s.d.Instance, pid)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		return core.ErrAuthorizationDenied
	})
}

func (s *Sessions) planInstancePeer(ctx context.Context, p peerPrincipal, h identity.DeviceKeyHandle) ([]recordEffect, model.Result, error) {
	q := p.request.Body
	if e := s.requireLegacyPair(ctx, p.pair.PairingID); e != nil {
		return nil, model.Result{}, e
	}
	a := p.pair
	b, hash, e := s.instanceDeclaration(a)
	if e != nil {
		return nil, model.Result{}, e
	}
	hashText := "0x" + hex.EncodeToString(hash[:])
	r, state, e := s.instanceRecord(ctx, a.PairingID)
	missing := errors.Is(e, core.ErrNotFound)
	if e != nil && !missing {
		return nil, model.Result{}, e
	}
	if !missing && state.Binding != b {
		return nil, model.Result{}, core.ErrVersionConflict
	}
	var effects []recordEffect
	desired := "COMMITTING"
	resultState := "PAIR_PREPARED"
	switch q.Action {
	case model.PairClaim:
		candidate, e := s.d.Codec.DecodeInstanceBinding(q.Payload)
		if e != nil || candidate != b {
			return nil, model.Result{}, core.ErrScopeMismatch
		}
		if !missing && r.Body.State == "ACTIVE" {
			desired = "ACTIVE"
			resultState = "PAIRED"
		}
	case model.PairCommit, model.PairAck:
		if missing {
			return nil, model.Result{}, core.ErrInvalidTransition
		}
		remote, e := s.verifyRemoteRecord(ctx, a, q.Payload, model.InstanceBinding, a.PairingID)
		if e != nil {
			return nil, model.Result{}, e
		}
		var remoteState instanceState
		if json.Unmarshal(remote.Body.Payload, &remoteState) != nil || remoteState.Binding != b {
			return nil, model.Result{}, core.ErrVersionConflict
		}
		if q.Action == model.PairAck && remote.Body.State != "ACTIVE" || q.Action == model.PairCommit && remote.Body.State != "COMMITTING" && remote.Body.State != "ACTIVE" {
			return nil, model.Result{}, core.ErrInvalidTransition
		}
		desired = "ACTIVE"
		resultState = "PAIRED"
	default:
		return nil, model.Result{}, core.ErrAuthorizationDenied
	}
	if missing || r.Body.State != desired || q.Action == model.PairAck && len(state.RemoteReceipt) == 0 {
		effect, e := s.prepareInstanceRecord(ctx, h, a, desired, q.Payload, p.hash, string(q.OperationID))
		if e != nil {
			return nil, model.Result{}, e
		}
		effects = append(effects, effect)
		r = effect.Record
	}
	payload, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, r)
	if e != nil {
		return nil, model.Result{}, e
	}
	return effects, model.Result{State: resultState, Hash: hashText, Version: b.Version, Payload: payload}, nil
}
