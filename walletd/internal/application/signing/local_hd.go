package signing

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	signingports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
)

const signingTimeout = 30 * time.Second

// Runtime is consumer-owned. Check verifies a real Seed-purpose wallet grant
// without decrypting Seed. WithRoot rechecks the ACTIVE wallet/root snapshot and
// retains runtime ownership until private work and cleanup have drained.
type Runtime interface {
	Check(context.Context, signingmodel.LocalHDSigningRequest, signingmodel.ApprovedSigningState) error
	WithRoot(context.Context, signingmodel.LocalHDSigningRequest, signingmodel.ApprovedSigningState, func(walletmodel.RootKeyHandle) error) error
}

type LocalHD struct {
	source  signingports.ApprovalSource
	gate    signingports.SignatureGate
	runtime Runtime
	signer  signingports.PlanSigner
	now     func() time.Time
}

var _ signingports.LocalHDSigningService = (*LocalHD)(nil)

// NewLocalHD accepts trusted server dependencies, never request-selected ports
// or a runtime skip-authorization option. Production uses the fixed unavailable
// composition until real approval and gate implementations are installed.
func NewLocalHD(source signingports.ApprovalSource, gate signingports.SignatureGate, runtime Runtime, signer signingports.PlanSigner) (*LocalHD, error) {
	if source == nil || gate == nil || runtime == nil || signer == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &LocalHD{source: source, gate: gate, runtime: runtime, signer: signer, now: time.Now}, nil
}

func (s *LocalHD) SignApprovedPlan(ctx context.Context, q signingmodel.LocalHDSigningRequest) (result signingmodel.SignatureResult, err error) {
	gateStarted, mayHaveCommitted := false, false
	defer func() {
		if recover() != nil {
			if gateStarted {
				mayHaveCommitted = true
			}
			err = domaincore.ErrSigningUnavailable
		}
		err = signingError(err)
		if err != nil {
			result = signingmodel.SignatureResult{}
			if mayHaveCommitted {
				err = domaincore.ErrSigningUncertain
			}
		}
	}()
	if s == nil || s.source == nil || s.gate == nil || s.runtime == nil || s.signer == nil || s.now == nil || ctx == nil || q.Validate() != nil {
		return result, domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, signingTimeout)
	defer cancel()
	if err = ctx.Err(); err != nil {
		return result, err
	}
	state, err := s.source.Resolve(ctx, signingmodel.SigningReference{Wallet: q.Input.Root.Ref, RequestID: q.Input.RequestID})
	if err != nil {
		return result, err
	}
	state = state.CanonicalTime()
	if state.Validate() != nil || state.Input != q.Input {
		return result, domaincore.ErrSigningInputMismatch
	}
	if !s.now().Before(state.ExpiresAt) {
		return result, domaincore.ErrAuthorizationDenied
	}
	ctx, cancelExpiry := context.WithDeadline(ctx, state.ExpiresAt)
	defer cancelExpiry()
	// A forged/expired lease must fail before any risk is committed. This does
	// not open Seed or derive a private key; those happen only after the gate.
	if err = s.runtime.Check(ctx, q, state); err != nil {
		return result, err
	}
	if err = s.source.Current(ctx, state); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	gateStarted = true
	commit, err := s.gate.Commit(ctx, state, q.SigningAttemptID)
	if err != nil {
		mayHaveCommitted = errors.Is(err, domaincore.ErrCommitUnknown) || errors.Is(err, domaincore.ErrSigningUncertain) || errors.Is(err, domaincore.ErrAlreadyExists)
		return result, err
	}
	mayHaveCommitted = true
	if err = commit.ValidateFor(state, q.SigningAttemptID, s.now()); err != nil {
		return result, err
	}
	if err = s.gate.Current(ctx, state, commit); err != nil {
		return result, err
	}
	execution := newExecution(ctx, s.gate, state, commit, s.now)
	defer execution.close()
	if err = execution.Check(ctx); err != nil {
		return result, err
	}
	var invoked, reentered atomic.Bool
	err = s.runtime.WithRoot(ctx, q, state, func(root walletmodel.RootKeyHandle) error {
		if !invoked.CompareAndSwap(false, true) {
			reentered.Store(true)
			return domaincore.ErrSigningUncertain
		}
		if root == nil || root.RootBinding() != state.Input.Root {
			return domaincore.ErrScopeMismatch
		}
		if e := execution.Check(ctx); e != nil {
			return e
		}
		var e error
		result, e = s.signer.SignApprovedPlan(ctx, root, execution)
		if e != nil {
			return e
		}
		if e = result.ValidateFor(state.Input); e != nil {
			return e
		}
		return execution.Check(ctx)
	})
	if err != nil {
		return result, err
	}
	if !invoked.Load() || reentered.Load() || result.ValidateFor(state.Input) != nil {
		return result, domaincore.ErrSigningInputMismatch
	}
	if err = execution.Check(ctx); err != nil {
		return result, err
	}
	return result, ctx.Err()
}

func signingError(err error) error {
	if err == nil {
		return nil
	}
	for _, e := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, e) {
			return e
		}
	}
	var public domaincore.ErrorCode
	if errors.As(err, &public) && public.Valid() {
		return public
	}
	var secret domaincore.SecretErrorCode
	if errors.As(err, &secret) && secret.Valid() {
		return secret
	}
	return domaincore.ErrSigningUnavailable
}
