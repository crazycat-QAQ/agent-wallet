package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) InstallPeerCaller(c peerport.Caller) error {
	if s == nil || c == nil || s.d.Role != core.RoleLocal || s.caller != nil {
		return core.ErrInvalidArgument
	}
	s.caller = c
	return nil
}
func (s *Sessions) call(ctx context.Context, h identity.DeviceKeyHandle, a base.Authorization, q model.OwnerRequest, action model.Action, payload []byte) (model.Result, model.PeerRequest, error) {
	return s.callWithin(ctx, h, a, q.Body, action, payload, q.Proof.Message.IssuedAt, q.Proof.Message.Expiry)
}
func (s *Sessions) callWithin(ctx context.Context, h identity.DeviceKeyHandle, a base.Authorization, q model.Command, action model.Action, payload []byte, issued, expiry identity.MessageTime) (model.Result, model.PeerRequest, error) {
	return s.callUsing(ctx, s.caller, h, a, q, action, payload, issued, expiry)
}
func (s *Sessions) callUsing(ctx context.Context, caller peerport.Caller, h identity.DeviceKeyHandle, a base.Authorization, q model.Command, action model.Action, payload []byte, issued, expiry identity.MessageTime) (model.Result, model.PeerRequest, error) {
	if caller == nil {
		return model.Result{}, model.PeerRequest{}, core.ErrIdentityUnavailable
	}
	i := h.Identity()
	target := a.Devices.Policy.Instance
	opHash := sha256.Sum256([]byte(string(q.OperationID) + "\x00" + string(action)))
	op := hex.EncodeToString(opHash[:])
	b := model.Command{Action: action, Environment: s.d.Environment, Instance: target, PairingID: a.PairingID, OperationID: core.OperationID(op), WalletID: q.WalletID, Version: q.Version, Payload: append([]byte(nil), payload...)}
	bh, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return model.Result{}, model.PeerRequest{}, e
	}
	sidHash := sha256.Sum256([]byte(op))
	sid := "control-" + hex.EncodeToString(sidHash[:])
	bt := identity.BodyType("peer.control." + string(action) + ".v1")
	if action == model.PairClaim {
		bt = "pairing.claim.v1"
	}
	m := identity.PeerEnvelope{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainPeerEnvelope, Environment: s.d.Environment, Resource: identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: target}, Algorithm: identity.AlgorithmEd25519, KeyID: i.KeyID, CredentialVersion: i.CredentialVersion, BodyType: bt, BodyHash: bh}, SenderInstanceID: i.InstanceID, SenderDeviceID: i.DeviceID(), SenderRole: i.NodeRole, Replay: identity.SessionReplay{MessageID: sid, SessionID: sid, Sequence: 1, IssuedAt: issued, Expiry: expiry}, Request: identity.RequestBinding{RequestID: op, IdempotencyKey: sid}}
	p, e := h.SignPeerEnvelope(ctx, m)
	if e != nil {
		return model.Result{}, model.PeerRequest{}, e
	}
	request := model.PeerRequest{Body: b, Proof: p}
	out, e := caller.Call(ctx, a.PairingID, q.Profile, request)
	if e != nil {
		return model.Result{}, request, e
	}
	if _, e = s.verifyResponse(ctx, a, request, out); e != nil {
		if action == model.SignReserve {
			return model.Result{}, request, errors.Join(core.ErrCommitUnknown, e)
		}
		return model.Result{}, request, e
	}
	return out, request, nil
}
func (s *Sessions) verifyResponse(ctx context.Context, a base.Authorization, q model.PeerRequest, out model.Result) (model.SignedRecord, error) {
	r, e := decodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, out.Receipt)
	if e != nil {
		return r, e
	}
	raw, e := s.d.Identity.EncodeSignedPeerEnvelope(q.Proof)
	if e != nil {
		return model.SignedRecord{}, e
	}
	source := identity.MessageDigest(sha256.Sum256(append([]byte("agent-wallet/peer-request/v1\x00"), raw...)))
	expected := out
	expected.Receipt = nil
	encoded, e := json.Marshal(expected)
	if e != nil || !bytes.Equal(encoded, r.Body.Payload) || r.Body.State != out.State {
		return model.SignedRecord{}, core.ErrAuthenticationFailed
	}
	remote := a.Devices.Policy
	bh, e := s.d.PeerCodec.HashPeerRecord(r.Body)
	m := r.Proof.Message
	if e != nil || r.Body.Instance != remote.Instance || r.Body.Environment != a.Environment || r.Body.PairingID != a.PairingID || r.Body.SourceHash != source || m.Header.BodyHash != bh || m.Header.BodyType != model.RecordBodyType || m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: s.d.Instance}) || m.Header.Environment != a.Environment || r.Body.Kind != model.PairRuntime || r.Body.ID != a.PairingID || r.Body.Version != 1 || m.Replay.Sequence != uint64(r.Body.Version) || m.Replay.IssuedAt != r.Body.UpdatedAt || m.Request.RequestID != string(q.Body.OperationID) || m.Request.IdempotencyKey != hex.EncodeToString(r.Body.SourceHash[:]) || m.SenderInstanceID != remote.Instance || m.SenderRole != remote.Role || m.SenderDeviceID != remote.DeviceID || m.Header.KeyID != remote.Key.KeyID || uint64(m.Header.CredentialVersion) != uint64(remote.CredentialVersion) {
		return model.SignedRecord{}, core.ErrAuthenticationFailed
	}
	if e = s.d.Signatures.VerifyPeerEnvelope(ctx, remote.Key.PublicKey, r.Proof); e != nil {
		return model.SignedRecord{}, e
	}
	return r, nil
}
func (s *Sessions) Connect(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (out model.Result, err error) {
	if s == nil || ctx == nil || s.d.Role != core.RoleLocal || q.Body.Action != model.PairConnect {
		return out, core.ErrAuthorizationDenied
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPeerConnect)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	var a base.Authorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = s.approval(tx.Context(), tx, q.Body.PairingID, h.Identity())
		return e
	})
	if e != nil {
		return out, e
	}
	return s.connectInstance(ctx, lease, p, h, a, q)

}
