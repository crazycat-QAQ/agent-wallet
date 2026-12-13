package keyruntime

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type roundSigner struct {
	devices deviceKeyService
	sig     protocol.MPCEnvelopeSignatures
}

func NewMPCRoundSigner(r *KeyRuntime, sig protocol.MPCEnvelopeSignatures) (keys.MPCRoundSigner, error) {
	if r == nil || r.identity == nil || sig == nil {
		return nil, core.ErrInvalidArgument
	}
	return &roundSigner{deviceKeyService{r}, sig}, nil
}
func (s *roundSigner) SignRound(ctx context.Context, lease secret.InstanceUnlockLease, h m.Header, p []byte) (m.Envelope, error) {
	var zero m.Envelope
	if ctx == nil || h.Validate() != nil {
		return zero, core.ErrInvalidArgument
	}
	handle, e := s.devices.openHandle(ctx, lease)
	if e != nil {
		return zero, e
	}
	defer handle.Destroy()
	i := handle.Identity()
	if h.Sender.InstanceID != i.InstanceID || h.Sender.DeviceID != i.DeviceID() || h.Sender.Role != i.NodeRole || h.Sender.KeyID != i.KeyID || core.StateVersion(h.Sender.CredentialVersion) != i.CredentialVersion || h.Scope.Environment != i.Environment {
		return zero, core.ErrScopeMismatch
	}
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(handle.life.ctx, cancel)
	defer stop()
	seed, e := handle.life.Derive(secret.PurposeDeviceAudit)
	defer seed.Destroy()
	if e != nil {
		return zero, e
	}
	out, e := s.sig.SignMPCEnvelope(op, seed, h, p)
	if e == nil {
		e = handle.check(op)
	}
	if e != nil {
		out.Destroy()
		return zero, e
	}
	return out, nil
}
