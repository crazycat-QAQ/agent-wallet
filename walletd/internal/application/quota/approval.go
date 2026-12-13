package quota

import (
	"context"
	"fmt"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"

	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

var _ ports.ApprovalSource = (*Service)(nil)

func (s *Service) resolve(ctx context.Context, tx storage.TxPorts, ref job.JobRef, attempt string) (out signing.ApprovedSigningState, decision policy.Decision, err error) {
	if err = tx.AuthorityStateRecoveryGuard().CheckSigning(ctx, core.RoleLocal); err != nil {
		return
	}
	var d policy.Decision
	if attempt == "" {
		d, err = s.d.Policy.EvaluateInTransaction(ctx, tx, ref)
	} else {
		p, ok := s.d.Policy.(GatePolicyEvaluator)
		if !ok {
			return out, d, core.ErrSigningUnavailable
		}
		d, err = p.EvaluateForGateInTransaction(ctx, tx, ref, attempt)
	}
	if err != nil {
		return out, d, err
	}
	if !d.PassedStaticRules() {
		return out, d, core.ErrAuthorizationDenied
	}
	auth, e := tx.Quota().Authorization(ctx, ref)
	if e != nil {
		return out, d, e
	}
	entry, e := tx.Quota().Get(ctx, ref)
	if e != nil {
		return out, d, e
	}
	a := auth.Receipt
	state := model.Reserved
	if attempt != "" {
		state = model.Exposed
	}
	now := s.d.Now()
	if entry.State != state || !core.ValidTime(now) || now.Before(entry.UpdatedAt) || !now.Before(entry.ValidUntil) || entry.PolicyHash != d.Policy.Head.Hash || entry.PolicyVersion != d.Policy.Head.Version || entry.Plan != d.Plan || entry.ProofHash != d.ConfirmationProofHash || !model.SameUsage(entry.EVM, d.EVM.Rules.Usage) || a.Agent != d.Agent || a.AgentRecordVersion != d.AgentRecordVersion || a.WalletVersion != d.WalletVersion {
		return out, d, core.ErrAuthorizationDenied
	}
	device, e := tx.Identity().GetDevice(ctx, identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: a.Authority.InstanceID, DeviceID: a.Authority.DeviceID}, CredentialVersion: identity.CredentialVersion(a.Authority.Version)})
	if e != nil || device.Status != identity.CredentialActive || device.Key.KeyID != a.Authority.KeyID {
		return out, d, core.ErrAuthorizationDenied
	}
	instance, e := tx.Instances().Get(ctx, ref.Wallet.InstanceID)
	if e != nil {
		return out, d, e
	}
	w, e := tx.Wallets().Get(ctx, ref.Wallet)
	if e != nil {
		return out, d, e
	}
	root, e := tx.LocalHD().GetRoot(ctx, ref.Wallet)
	if e != nil {
		return out, d, e
	}
	p, e := tx.Transactions().GetPrepared(ctx, ref)
	if e != nil {
		return out, d, e
	}
	path, e := wallet.ParseDerivationPath(p.Job.Binding.DerivationPath)
	if e != nil {
		return out, d, e
	}
	digest, e := s.d.Unsigned.BuildSigningDigest(ctx, p.Plan)
	if e != nil {
		return out, d, e
	}
	rawDigest, e := digest.Bytes32()
	if e != nil {
		return out, d, e
	}
	hash, e := s.d.Codec.HashSignedAuthorization(auth)
	if e != nil {
		return out, d, e
	}
	out = signing.ApprovedSigningState{Input: signing.ApprovedSigningInput{Root: root.Creation.Binding, BackendID: root.BackendID, RequestID: ref.RequestID, PlanHash: [32]byte(entry.Plan.Hash), SigningDigest: rawDigest, DerivationPath: path, ChainID: entry.Plan.Binding.Selection.Chain.Reference, AuthorizationKind: signing.AuthorizationAgent, RequestProofHash: entry.ProofHash, AuthorizationReceiptHash: [32]byte(hash), ReservationID: entry.ID}, Instance: instance, Wallet: w, Root: root, PolicyVersion: entry.PolicyVersion, AuthorizationVersion: core.StateVersion(a.Version), ReservationVersion: a.Reservation.Version, ExpiresAt: entry.ValidUntil}.CanonicalTime()
	if out.Validate() != nil {
		return signing.ApprovedSigningState{}, d, core.ErrSigningInputMismatch
	}
	return out, d, nil
}
func (s *Service) Resolve(ctx context.Context, ref signing.SigningReference) (out signing.ApprovedSigningState, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = signing.ApprovedSigningState{}
		}
	}()
	if s == nil || ctx == nil || ref.Wallet.Validate() != nil || !core.ValidToken(ref.RequestID, core.MaxIdentifierBytes) {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		i, e := tx.Instances().Get(tx.Context(), ref.Wallet.InstanceID)
		if e != nil {
			return e
		}
		var d policy.Decision
		out, d, e = s.resolve(tx.Context(), tx, job.JobRef{Environment: i.Environment, Wallet: ref.Wallet, RequestID: ref.RequestID}, "")
		_ = d
		return e
	})
	return
}
func (s *Service) Current(ctx context.Context, expected signing.ApprovedSigningState) error {
	if expected.Validate() != nil {
		return core.ErrSigningInputMismatch
	}
	got, e := s.Resolve(ctx, signing.SigningReference{Wallet: expected.Input.Root.Ref, RequestID: expected.Input.RequestID})
	if e != nil {
		return e
	}
	if got.CanonicalTime() != expected.CanonicalTime() {
		return core.ErrSigningInputMismatch
	}
	return nil
}

type localHDGate struct {
	s     *Service
	lease secret.InstanceUnlockLease
}

var _ ports.SignatureGate = (*localHDGate)(nil)

func (s *Service) LocalHDGate(lease secret.InstanceUnlockLease) (ports.SignatureGate, error) {
	if s == nil || lease.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return &localHDGate{s, lease}, nil
}
func (g *localHDGate) Commit(ctx context.Context, state signing.ApprovedSigningState, attempt string) (out signing.SignatureGateCommit, err error) {
	if state.Validate() != nil || g.lease.InstanceID != state.Input.Root.Ref.InstanceID {
		return out, core.ErrSigningInputMismatch
	}
	q := model.LockExposureRequest{Ref: job.JobRef{Environment: state.Instance.Environment, Wallet: state.Input.Root.Ref, RequestID: state.Input.RequestID}, ReservationID: state.Input.ReservationID, AuthorizationHash: model.Hash(state.Input.AuthorizationReceiptHash), PlanHash: state.Input.PlanHash, SigningAttemptID: attempt, Mode: core.WalletLocalHD}
	record, e := g.s.lock(ctx, g.lease, q, &state)
	if e != nil {
		return out, e
	}
	out = signing.SignatureGateCommit{Approved: state.CanonicalTime(), SigningAttemptID: attempt, ExposureReceiptHash: [32]byte(record.ExposureHash), JournalHeadHash: record.JournalHash, Version: record.Version, CommittedAt: record.Exposure.Receipt.LockedAt}
	if e = out.ValidateFor(state, attempt, g.s.d.Now()); e != nil || !g.s.d.Now().Before(state.ExpiresAt) {
		return signing.SignatureGateCommit{}, core.ErrSigningUncertain
	}
	return out, nil
}
func (g *localHDGate) Current(ctx context.Context, state signing.ApprovedSigningState, commit signing.SignatureGateCommit) error {
	if g == nil || ctx == nil || commit.ValidateFor(state, commit.SigningAttemptID, g.s.d.Now()) != nil {
		return core.ErrSigningInputMismatch
	}
	if e := g.s.enter(ctx); e != nil {
		return e
	}
	defer g.s.leave()
	return g.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		ref := job.JobRef{Environment: state.Instance.Environment, Wallet: state.Input.Root.Ref, RequestID: state.Input.RequestID}
		record, e := tx.Quota().Exposure(tx.Context(), ref)
		if e != nil {
			return e
		}
		if record.ExposureHash != model.Hash(commit.ExposureReceiptHash) || record.JournalHash != commit.JournalHeadHash || record.Version != commit.Version || record.Exposure.Receipt.Request.SigningAttemptID != commit.SigningAttemptID || !record.Exposure.Receipt.LockedAt.Equal(commit.CommittedAt) {
			return core.ErrSigningInputMismatch
		}
		got, _, e := g.s.resolve(tx.Context(), tx, ref, commit.SigningAttemptID)
		if e != nil {
			return e
		}
		if got.CanonicalTime() != state.CanonicalTime() {
			return core.ErrSigningInputMismatch
		}
		return tx.Context().Err()
	})
}
func (*localHDGate) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED SIGNING GATE]")) }
func (*localHDGate) LogValue() slog.Value         { return slog.StringValue("[REDACTED SIGNING GATE]") }
func (*localHDGate) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*localHDGate) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }
