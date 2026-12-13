package signing

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	signingports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
)

// Only constructed after a checked known commit. Generic codecs cannot mint it.
// Copies share closure/context; fact getters return values, never mutable claims.
type execution struct {
	ctx    context.Context
	cancel context.CancelFunc
	closed atomic.Bool
	gate   signingports.SignatureGate
	state  signingmodel.ApprovedSigningState
	commit signingmodel.SignatureGateCommit
	now    func() time.Time
}

var _ signingmodel.Execution = (*execution)(nil)

func newExecution(ctx context.Context, gate signingports.SignatureGate, state signingmodel.ApprovedSigningState, commit signingmodel.SignatureGateCommit, now func() time.Time) *execution {
	ctx, cancel := context.WithCancel(ctx)
	return &execution{ctx: ctx, cancel: cancel, gate: gate, state: state, commit: commit, now: now}
}

func (e *execution) Input() signingmodel.ApprovedSigningInput     { return e.state.Input }
func (e *execution) GateCommit() signingmodel.SignatureGateCommit { return e.commit }
func (e *execution) Context() context.Context                     { return e.ctx }

func (e *execution) Check(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if e.closed.Load() || e.ctx.Err() != nil {
		return domaincore.ErrSigningUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A caller cannot extend this execution by passing Background. Revocation
	// must also cancel a gate read that is already in progress, not just checks
	// before/after it returns.
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(e.ctx, cancel)
	defer func() { stop(); cancel() }()
	if !e.now().Before(e.state.ExpiresAt) || e.commit.ValidateFor(e.state, e.commit.SigningAttemptID, e.now()) != nil {
		return domaincore.ErrSigningInputMismatch
	}
	if err := e.gate.Current(ctx, e.state, e.commit); err != nil {
		return signingError(err)
	}
	if e.closed.Load() || e.ctx.Err() != nil {
		return domaincore.ErrSigningUnavailable
	}
	// Current may wait on storage. Recheck the deadline after that wait rather
	// than relying on asynchronous context timer delivery before private work.
	now := e.now()
	if !now.Before(e.state.ExpiresAt) || e.commit.ValidateFor(e.state, e.commit.SigningAttemptID, now) != nil {
		return domaincore.ErrSigningInputMismatch
	}
	return ctx.Err()
}

func (e *execution) close()                       { e.closed.Store(true); e.cancel() }
func (*execution) Format(s fmt.State, _ rune)     { _, _ = s.Write([]byte("[REDACTED SIGNING EXECUTION]")) }
func (*execution) LogValue() slog.Value           { return slog.StringValue("[REDACTED SIGNING EXECUTION]") }
func (*execution) MarshalJSON() ([]byte, error)   { return nil, domaincore.ErrSecretEncoding }
func (*execution) MarshalText() ([]byte, error)   { return nil, domaincore.ErrSecretEncoding }
func (*execution) MarshalBinary() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }
func (*execution) GobEncode() ([]byte, error)     { return nil, domaincore.ErrSecretEncoding }
