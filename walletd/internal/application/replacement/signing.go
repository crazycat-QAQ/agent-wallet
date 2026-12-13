package replacement

import (
	"context"
	"fmt"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
)

var _ ports.ApprovalSource = (*Service)(nil)

func (s *Service) resolve(ctx context.Context, tx storage.TxPorts, ref job.JobRef, attempt string) (out signing.ApprovedSigningState, a model.Assessment, r model.Record, auth model.Certificate, err error) {
	if err = tx.AuthorityStateRecoveryGuard().CheckSigning(ctx, core.RoleLocal); err != nil {
		return
	}
	r, err = tx.Replacements().Get(ctx, ref)
	if err != nil {
		return
	}
	want := model.Authorized
	if attempt != "" {
		want = model.Exposed
	}
	if r.State != want {
		err = core.ErrAuthorizationDenied
		return
	}
	a, err = s.assess(ctx, tx, r, false)
	if err != nil {
		return
	}
	auth, err = tx.Replacements().Certificate(ctx, ref, "AUTHORIZATION")
	if err != nil {
		return
	}
	entry, e := tx.Quota().Get(ctx, ref)
	if e != nil {
		err = e
		return
	}
	wantEntry := quota.Reserved
	if attempt != "" {
		wantEntry = quota.Exposed
	}
	if entry.State != wantEntry {
		err = core.ErrAuthorizationDenied
		return
	}
	b := auth.Body
	now := s.d.Now()
	if !core.ValidTime(now) || now.Before(b.CreatedAt) || !now.Before(b.Reservation.ValidUntil) || a.WalletVersion != b.WalletVersion || a.AgentVersion != b.AgentVersion || a.OwnerVersion != b.OwnerVersion || a.Policy.Hash != b.Reservation.PolicyHash || a.Policy.Version != b.Reservation.PolicyVersion || !quota.SameUsage(a.Usage, b.Reservation.EVM) {
		err = core.ErrAuthorizationDenied
		return
	}
	device := auth.Device.Record
	credential, e := tx.Identity().GetDevice(ctx, identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: ref.Wallet.InstanceID, DeviceID: device.DeviceID}, CredentialVersion: identity.CredentialVersion(device.KeyVersion)})
	if e != nil || credential.Status != identity.CredentialActive || credential.Key.KeyID != device.KeyID {
		err = core.ErrAuthorizationDenied
		return
	}
	i, e := tx.Instances().Get(ctx, ref.Wallet.InstanceID)
	if e != nil {
		err = e
		return
	}
	w, e := tx.Wallets().Get(ctx, ref.Wallet)
	if e != nil {
		err = e
		return
	}
	root, e := tx.LocalHD().GetRoot(ctx, ref.Wallet)
	if e != nil {
		err = e
		return
	}
	path, e := wallet.ParseDerivationPath(r.Plan.Header().Binding.DerivationPath)
	if e != nil {
		err = e
		return
	}
	digest, e := s.d.Unsigned.BuildSigningDigest(ctx, r.Plan)
	if e != nil {
		err = e
		return
	}
	rawDigest, e := digest.Bytes32()
	if e != nil {
		err = e
		return
	}
	hash, e := s.d.Codec.HashCertificate(auth)
	if e != nil {
		err = e
		return
	}
	kind := signing.AuthorizationAgent
	if !r.Request.Body.Kind.UsesWalletPolicy() {
		kind = signing.AuthorizationRepairAgent
		if r.Request.Proof.Owner != nil {
			kind = signing.AuthorizationRepairOwner
		}
	}
	out = signing.ApprovedSigningState{Input: signing.ApprovedSigningInput{Root: root.Creation.Binding, BackendID: root.BackendID, RequestID: ref.RequestID, PlanHash: r.PlanHash, SigningDigest: rawDigest, DerivationPath: path, ChainID: r.Plan.Header().Binding.Selection.Chain.Reference, AuthorizationKind: kind, RequestProofHash: r.ConfirmationHash, AuthorizationReceiptHash: hash, ReservationID: ref.RequestID}, Instance: i, Wallet: w, Root: root, PolicyVersion: a.Policy.Version, AuthorizationVersion: 1, ReservationVersion: 1, ExpiresAt: b.Reservation.ValidUntil}.CanonicalTime()
	if out.Validate() != nil {
		out = signing.ApprovedSigningState{}
		err = core.ErrSigningInputMismatch
	}
	return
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
		out, _, _, _, e = s.resolve(tx.Context(), tx, job.JobRef{Environment: i.Environment, Wallet: ref.Wallet, RequestID: ref.RequestID}, "")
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

type localGate struct {
	s       *Service
	lease   secret.InstanceUnlockLease
	journal protocol.CriticalCodec
}

func (s *Service) LocalHDGate(lease secret.InstanceUnlockLease, codec protocol.CriticalCodec) (ports.SignatureGate, error) {
	if s == nil || lease.Validate() != nil || codec == nil {
		return nil, core.ErrInvalidArgument
	}
	return &localGate{s, lease, codec}, nil
}
func (g *localGate) Commit(ctx context.Context, state signing.ApprovedSigningState, attempt string) (out signing.SignatureGateCommit, err error) {
	if state.Validate() != nil || state.Input.Root.Ref.InstanceID != g.lease.InstanceID {
		return out, core.ErrSigningInputMismatch
	}
	ref := job.JobRef{Environment: state.Instance.Environment, Wallet: state.Input.Root.Ref, RequestID: state.Input.RequestID}
	receipt, e := g.s.lock(ctx, g.lease, ref, attempt, &state)
	if e != nil {
		return out, e
	}
	hash, e := g.s.d.Codec.HashCertificate(receipt)
	if e != nil {
		return out, core.ErrSigningUncertain
	}
	jh, e := g.journal.HashSignedCritical(receipt.Device)
	if e != nil {
		return out, core.ErrSigningUncertain
	}
	out = signing.SignatureGateCommit{Approved: state.CanonicalTime(), SigningAttemptID: attempt, ExposureReceiptHash: hash, JournalHeadHash: [32]byte(jh), Version: 1, CommittedAt: receipt.Body.CreatedAt}
	if e = out.ValidateFor(state, attempt, g.s.d.Now()); e != nil || !g.s.d.Now().Before(state.ExpiresAt) {
		return signing.SignatureGateCommit{}, core.ErrSigningUncertain
	}
	return out, nil
}
func (g *localGate) Current(ctx context.Context, state signing.ApprovedSigningState, commit signing.SignatureGateCommit) error {
	if g == nil || ctx == nil || commit.ValidateFor(state, commit.SigningAttemptID, g.s.d.Now()) != nil {
		return core.ErrSigningInputMismatch
	}
	if e := g.s.enter(ctx); e != nil {
		return e
	}
	defer g.s.leave()
	return g.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		ref := job.JobRef{Environment: state.Instance.Environment, Wallet: state.Input.Root.Ref, RequestID: state.Input.RequestID}
		receipt, e := tx.Replacements().Certificate(tx.Context(), ref, "EXPOSURE")
		if e != nil {
			return e
		}
		hash, e := g.s.d.Codec.HashCertificate(receipt)
		if e != nil || hash != commit.ExposureReceiptHash || receipt.Body.AttemptID != commit.SigningAttemptID || !receipt.Body.CreatedAt.Equal(commit.CommittedAt) {
			return core.ErrSigningInputMismatch
		}
		jh, e := g.journal.HashSignedCritical(receipt.Device)
		if e != nil || [32]byte(jh) != commit.JournalHeadHash {
			return core.ErrSigningInputMismatch
		}
		got, _, _, _, e := g.s.resolve(tx.Context(), tx, ref, commit.SigningAttemptID)
		if e != nil {
			return e
		}
		if got.CanonicalTime() != state.CanonicalTime() {
			return core.ErrSigningInputMismatch
		}
		return nil
	})
}
func (*localGate) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED REPLACEMENT GATE]")) }
func (*localGate) LogValue() slog.Value         { return slog.StringValue("[REDACTED REPLACEMENT GATE]") }
func (*localGate) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*localGate) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }
