package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strconv"
	"time"
)

// ReplayGuard owns the transaction so a failed effect cannot consume a proof or
// leave a partial result. Only authenticated in-process principals are accepted.
// It is not a transport handler, API authorizer, business policy, or signer.
type ReplayGuard struct {
	store storageports.UnitOfWork
	opts  AuthenticationOptions
	now   func() time.Time
}

var _ authports.ReplayGuard = (*ReplayGuard)(nil)

func NewReplayGuard(store storageports.UnitOfWork, opts AuthenticationOptions) (*ReplayGuard, error) {
	if store == nil || !opts.InstanceID.Valid() || !opts.NodeRole.Valid() {
		return nil, domaincore.ErrInvalidArgument
	}
	return &ReplayGuard{store: store, opts: opts, now: time.Now}, nil
}

func replayError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var code domaincore.ErrorCode
	if errors.As(err, &code) && code.Valid() {
		return code
	}
	return domaincore.ErrReplayUnavailable
}

// Caller identity and stable request commitments are separate from SigningHash.
// All strings are validated tokens without NUL; fixed domain prefixes and NUL
// separators make these v1 encodings unambiguous. No CBOR/wire format changes.
func replayCaller(subject identitymodel.ReplaySubject, d identitymodel.MessageDomain) string {
	h := sha256.New()
	for _, part := range []string{"agent-wallet/replay-caller/v1", string(subject.InstanceID), string(subject.WalletID), string(subject.Kind), subject.PrincipalID, strconv.FormatUint(uint64(subject.CredentialVersion), 10), string(d)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return "replay-v1-" + hex.EncodeToString(h.Sum(nil))
}

func (p *principalContext) replayKeys() (identitymodel.ReplaySubject, storagemodel.IdempotencyRef) {
	subject := identitymodel.ReplaySubject{InstanceID: p.registry, Kind: p.kind, PrincipalID: p.id, CredentialVersion: p.credential}
	if p.kind == identitymodel.PrincipalAgent {
		subject.WalletID = p.resource.WalletID
	}
	return subject, storagemodel.IdempotencyRef{
		Scope:    domaincore.OperationScope{InstanceID: p.resource.InstanceID, WalletID: p.resource.WalletID},
		CallerID: replayCaller(subject, p.header.Domain),
		Kind:     domaincore.OperationAuthenticatedRequest,
		Key:      p.request.IdempotencyKey,
	}
}

// CheckNewOwnerCommand rejects known conflicts before draining a runtime lease.
// Call only after handling a committed retry. This read reserves nothing, so
// ReplayGuard.Execute still checks and consumes the command at commit.
func CheckNewOwnerCommand(ctx context.Context, tx storageports.TxPorts, principal identitymodel.PrincipalContext) error {
	if ctx == nil || tx == nil {
		return domaincore.ErrInvalidArgument
	}
	p, ok := principal.(*principalContext)
	if !ok || p == nil || p.kind != identitymodel.PrincipalOwner || p.header.Domain != identitymodel.DomainOwnerCommand {
		return domaincore.ErrAuthenticationFailed
	}
	head, err := tx.Replay().GetOwnerHead(ctx, p.registry)
	if err != nil {
		return err
	}
	if err = validateOwnerChainPrincipal(ctx, tx, head, p); err != nil {
		return err
	}
	if head.Sequence >= domaincore.MaxVersion || uint64(head.Version) >= domaincore.MaxVersion ||
		p.replay.Sequence != head.Sequence+1 || p.replay.PreviousCommandHash != head.CommandHash {
		return domaincore.ErrReplayDetected
	}
	subject, ref := p.replayKeys()
	if _, err = tx.Replay().Get(ctx, identitymodel.ReplayRef{Subject: subject, MessageID: p.replay.MessageID}); err == nil {
		return domaincore.ErrReplayDetected
	} else if !errors.Is(err, domaincore.ErrNotFound) {
		return err
	}
	if _, err = tx.Idempotency().Get(ctx, ref); err == nil {
		return domaincore.ErrIdempotencyConflict
	} else if !errors.Is(err, domaincore.ErrNotFound) {
		return err
	}
	op := domaincore.OperationRef{Scope: ref.Scope, OperationID: domaincore.OperationID(p.request.RequestID)}
	if _, err = tx.Operations().Get(ctx, op); err == nil {
		return domaincore.ErrAlreadyExists
	} else if !errors.Is(err, domaincore.ErrNotFound) {
		return err
	}
	return nil
}

func replayRequestHash(p *principalContext) identitymodel.MessageDigest {
	h := sha256.New()
	for _, part := range []string{"agent-wallet/replay-request/v1", string(p.header.Domain), p.header.Environment, string(p.resource.Kind), string(p.resource.InstanceID), string(p.resource.WalletID), string(p.header.BodyType), p.request.RequestID} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	h.Write(p.header.BodyHash[:])
	return identitymodel.MessageDigest(h.Sum(nil))
}

// revalidate returns the durable timestamp of the current Owner chain head.
func (s *ReplayGuard) revalidate(ctx context.Context, tx storageports.TxPorts, p *principalContext) (time.Time, error) {
	if _, err := validateCurrentPrincipal(ctx, tx, p, s.opts, s.now); err != nil {
		return time.Time{}, err
	}
	if p.kind != identitymodel.PrincipalOwner {
		return time.Time{}, ctx.Err()
	}
	// Even a result-only retry must not conceal a missing/corrupt chain head.
	head, err := tx.Replay().GetOwnerHead(ctx, s.opts.InstanceID)
	if err != nil {
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		return time.Time{}, domaincore.ErrReplayUnavailable
	}
	if err = validateOwnerChainPrincipal(ctx, tx, head, p); err != nil {
		return time.Time{}, err
	}
	return head.UpdatedAt, ctx.Err()
}

func replayMatches(a, b identitymodel.ReplayRecord) bool {
	// A retry may propose another operation ID, but cannot change ANY proof or
	// stable request field. The committed record supplies the original ID/time.
	a.OperationID, a.CreatedAt = b.OperationID, b.CreatedAt
	return a == b
}

func replayOperation(ctx context.Context, tx storageports.TxPorts, record storagemodel.IdempotencyRecord) (storagemodel.OperationRecord, error) {
	if record.Validate() != nil || record.Ref.Kind != domaincore.OperationAuthenticatedRequest {
		return storagemodel.OperationRecord{}, domaincore.ErrReplayUnavailable
	}
	op, err := tx.Operations().Get(ctx, domaincore.OperationRef{Scope: record.Ref.Scope, OperationID: record.OperationID})
	if err != nil {
		if errors.Is(err, domaincore.ErrNotFound) {
			return storagemodel.OperationRecord{}, domaincore.ErrReplayUnavailable
		}
		return storagemodel.OperationRecord{}, err
	}
	if op.Validate() != nil || op.Ref.Scope != record.Ref.Scope || op.Ref.OperationID != record.OperationID || op.Kind != record.Ref.Kind || op.State != domaincore.OperationSucceeded {
		return storagemodel.OperationRecord{}, domaincore.ErrReplayUnavailable
	}
	op.Result = bytes.Clone(op.Result)
	return op, nil
}

func (s *ReplayGuard) Execute(ctx context.Context, principal identitymodel.PrincipalContext, input identitymodel.ReplayExecution, effect authports.ReplayEffect) (identitymodel.ReplayResult, error) {
	return s.execute(ctx, principal, input, effect, nil)
}

// Private lifecycle seam: only the Owner rotation use case can supply its
// exact post-transition check. No wire flag or public bypass is exposed.
func (s *ReplayGuard) execute(ctx context.Context, principal identitymodel.PrincipalContext, input identitymodel.ReplayExecution, effect authports.ReplayEffect, transitionCheck func(context.Context, storageports.TxPorts, *principalContext) error) (result identitymodel.ReplayResult, err error) {
	defer func() {
		err = replayError(err)
		if err != nil {
			result = identitymodel.ReplayResult{}
		}
	}()
	if ctx == nil {
		return result, domaincore.ErrInvalidArgument
	}
	if s == nil || s.store == nil || s.now == nil {
		return result, domaincore.ErrReplayUnavailable
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	p, ok := principal.(*principalContext)
	if !ok || p == nil {
		return result, domaincore.ErrAuthenticationFailed
	}
	if effect == nil || !input.OperationID.Valid() || !input.BodyType.Valid() || input.BodyHash == (identitymodel.MessageDigest{}) {
		return result, domaincore.ErrInvalidArgument
	}
	if input.BodyType != p.header.BodyType || input.BodyHash != p.header.BodyHash {
		return result, domaincore.ErrAuthenticationFailed
	}
	subject, ref := p.replayKeys()
	record := identitymodel.ReplayRecord{Subject: subject, Proof: p.replay, Domain: p.header.Domain, Idempotency: ref, RequestID: p.request.RequestID, RequestHash: replayRequestHash(p), SigningHash: p.signing, ProofHash: p.proof, OperationID: input.OperationID, IssuedAt: p.issued, Expiry: p.expiry, CreatedAt: s.now().UTC()}
	if record.Validate() != nil {
		return result, domaincore.ErrAuthenticationFailed
	}
	ctx, cancel := context.WithTimeout(ctx, authenticationTimeout)
	defer cancel()
	var resumeAt time.Time
	apply := func(tx storageports.TxPorts) error {
		c := tx.Context()
		headAt, e := s.revalidate(c, tx, p)
		if e != nil {
			return e
		}
		old, e := tx.Replay().Get(c, record.Ref())
		if e == nil {
			if old.Validate() != nil {
				return domaincore.ErrReplayUnavailable
			}
			if !replayMatches(old, record) {
				return domaincore.ErrReplayDetected
			}
			idem, e := tx.Idempotency().Get(c, ref)
			if e != nil {
				if errors.Is(e, domaincore.ErrNotFound) {
					return domaincore.ErrReplayUnavailable
				}
				return e
			}
			if idem.Ref != ref || idem.BodyHash != [32]byte(record.RequestHash) || idem.OperationID != old.OperationID {
				return domaincore.ErrReplayUnavailable
			}
			op, e := replayOperation(c, tx, idem)
			if e != nil {
				return e
			}
			result = identitymodel.ReplayResult{Operation: op, Replayed: true}
			_, e = s.revalidate(c, tx, p)
			return e
		}
		if !errors.Is(e, domaincore.ErrNotFound) {
			return e
		}
		// A corrected wall clock can precede the prior Owner command. Leave the
		// write transaction before waiting. No proof or effect was consumed.
		if record.CreatedAt.Before(headAt) {
			resumeAt = headAt
			return domaincore.ErrAuthenticationUnavailable
		}
		idem, e := tx.Idempotency().Get(c, ref)
		fresh := errors.Is(e, domaincore.ErrNotFound)
		if e != nil && !fresh {
			return e
		}
		var op storagemodel.OperationRecord
		if !fresh {
			if idem.Validate() != nil || idem.Ref != ref {
				return domaincore.ErrReplayUnavailable
			}
			if idem.BodyHash != [32]byte(record.RequestHash) {
				return domaincore.ErrIdempotencyConflict
			}
			op, e = replayOperation(c, tx, idem)
			if e != nil {
				return e
			}
			record.OperationID = op.Ref.OperationID
		} else {
			op = storagemodel.OperationRecord{Ref: domaincore.OperationRef{Scope: ref.Scope, OperationID: input.OperationID}, Kind: ref.Kind, State: domaincore.OperationPending, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: record.CreatedAt, UpdatedAt: record.CreatedAt}}
			if e = tx.Operations().Create(c, op); e != nil {
				return e
			}
			candidate := storagemodel.IdempotencyRecord{Ref: ref, BodyHash: [32]byte(record.RequestHash), OperationID: op.Ref.OperationID, CreatedAt: record.CreatedAt}
			idem, e = tx.Idempotency().CreateOrGet(c, candidate)
			if e != nil {
				return e
			}
			if idem != candidate {
				return domaincore.ErrReplayUnavailable
			}
		}
		if e = tx.Replay().Consume(c, record); e != nil {
			return e
		}
		if fresh {
			op.State, op.Version = domaincore.OperationRunning, 2
			if e = tx.Operations().CompareAndSet(c, 1, op); e != nil {
				return e
			}
			public, e := effect(c, tx, op.Ref)
			if e != nil {
				return e
			}
			op.Result = bytes.Clone(public)
			if len(op.Result) == 0 || len(op.Result) > domaincore.MaxOperationResultBytes {
				return domaincore.ErrInvalidArgument
			}
			op.State, op.Version, op.UpdatedAt = domaincore.OperationSucceeded, 3, s.now().UTC()
			if op.UpdatedAt.Before(op.CreatedAt) {
				return domaincore.ErrReplayUnavailable
			}
			if e = tx.Operations().CompareAndSet(c, 2, op); e != nil {
				return e
			}
		}
		if fresh && transitionCheck != nil {
			e = transitionCheck(c, tx, p)
		} else {
			_, e = s.revalidate(c, tx, p)
		}
		if e != nil {
			return e
		}
		result = identitymodel.ReplayResult{Operation: op, Replayed: !fresh}
		return nil
	}
	err = s.store.WithinTransaction(ctx, apply)
	if !resumeAt.IsZero() && errors.Is(err, domaincore.ErrAuthenticationUnavailable) {
		delay := resumeAt.Sub(s.now())
		if deadline, ok := ctx.Deadline(); ok && delay >= time.Until(deadline) {
			return result, err
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				return result, ctx.Err()
			}
		}
		record.CreatedAt = s.now().UTC()
		err = s.store.WithinTransaction(ctx, apply)
	}
	return result, err
}
