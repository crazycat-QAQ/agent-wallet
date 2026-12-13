package tauruscmp

import (
	"context"
	"crypto/sha256"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"time"
)

type signer struct {
	role      core.NodeRole
	configs   mpc.ConfigSource
	approvals mpc.SignSource
	gate      mpc.BeforeSignatureCapable
	deliver   mpc.SignedResult
}

// Policy composition supplies the quota final gate. An HTTP request cannot
// provide approval facts or a gate by itself.
func NewDirectSign(role core.NodeRole, configs mpc.ConfigSource, approvals mpc.SignSource, gate mpc.BeforeSignatureCapable, deliver mpc.SignedResult) (mpc.Protocol, error) {
	if !role.Valid() || configs == nil || approvals == nil || deliver == nil {
		return nil, core.ErrInvalidArgument
	}
	if role == core.RolePolicy && gate == nil {
		return nil, core.ErrAuthorizationUnavailable
	}
	return &signer{role, configs, approvals, gate, deliver}, nil
}
func (s *signer) Execute(c context.Context, d m.Descriptor, w mpc.MessageIO) (mpc.Result, error) {
	if c == nil || w == nil || d.Validate() != nil || d.Scope.Operation.Kind != m.Sign {
		return mpc.Result{}, core.ErrInvalidArgument
	}
	if e := d.ValidateAt(identity.MessageTime(time.Now().UnixMilli())); e != nil {
		return mpc.Result{}, e
	}
	c, cancel := context.WithDeadline(c, time.UnixMilli(int64(d.ExpiresAt)))
	defer cancel()
	p, e := s.approvals(c, d)
	if e != nil {
		return mpc.Result{}, e
	}
	sig, e := directSign(c, d, s.role, p, s.configs, w, s.gate)
	if e != nil {
		return mpc.Result{}, e
	}
	// Once CMP has returned a signature, saving B's encrypted delivery must
	// survive A closing the round socket. This does not open another round.
	if s.role == core.RolePolicy {
		var done context.CancelFunc
		c, done = context.WithTimeout(context.WithoutCancel(c), 15*time.Second)
		defer done()
	}
	if e = c.Err(); e != nil {
		return mpc.Result{}, e
	}
	if e = s.deliver(c, d, sig); e != nil {
		return mpc.Result{}, e
	}
	return mpc.Result{State: m.Completed, Evidence: sha256.Sum256(sig.Signature[:])}, nil
}
