package management

import (
	"context"
	"encoding/json"
	"errors"
	authapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageModel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func (s *Service) Lock(ctx context.Context, q model.Request) (out model.Result, err error) {
	if s == nil || ctx == nil || q.Body.Action != identity.ActionWalletLock {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	var prior model.Record
	var replay bool
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		// A LocalHD management response requires a LocalHD wallet. Check before
		// revoking its lease or persisting a lock that this route cannot reopen.
		w, e := tx.Wallets().Get(tx.Context(), q.Body.WalletRef())
		if e != nil {
			return e
		}
		if w.Mode != core.WalletLocalHD {
			return core.ErrAuthorizationDenied
		}
		prior, e = tx.Management().Get(tx.Context(), q.Body.Ref())
		if e == nil {
			replay = true
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		// A rejected command must not drain a later unlock. Check the
		// preconditions before revocation and enforce them again at commit.
		if w.Version != q.Body.ExpectedVersion {
			return core.ErrVersionConflict
		}
		if w.State != core.WalletActive && w.State != core.WalletLocked {
			return core.ErrInvalidTransition
		}
		return authapp.CheckNewOwnerCommand(tx.Context(), tx, p)
	})
	if e != nil {
		return out, e
	}
	if replay {
		if prior.BodyHash != hash {
			return out, core.ErrIdempotencyConflict
		}
		if _, e = s.accept(ctx, q, p, hash, nil); e != nil {
			return out, e
		}
		// A historical lock receipt cannot revoke a later successful unlock.
		return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
	}
	if e = s.d.WalletLocker.Lock(ctx, q.Body.WalletRef()); e != nil {
		return out, e
	}
	delete(s.wallets, q.Body.WalletRef())
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	_, e = s.accept(ctx, q, p, hash, func(c context.Context, tx storage.TxPorts) (core.StateVersion, error) {
		w, e := tx.Wallets().Get(c, q.Body.WalletRef())
		if e != nil {
			return 0, e
		}
		if w.State != core.WalletActive && w.State != core.WalletLocked {
			return 0, core.ErrInvalidTransition
		}
		v, e := changeWallet(c, tx, w.Ref, q.Body.ExpectedVersion, core.WalletLocked, s.d.Now())
		if e != nil {
			return 0, e
		}
		return v, s.fact(c, tx, ss, w.Ref, model.Event("mgmt-lock-", q.Body.Operation), audit.WalletLocked, v, [32]byte(hash))
	})
	if e != nil {
		return out, e
	}
	return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
}
func (s *Service) Unlock(ctx context.Context, q model.Request, input model.Input) (out model.Result, err error) {
	if s == nil || ctx == nil || q.Body.Action != identity.ActionWalletUnlock || input.Validate(q.Body.Action) != nil {
		return out, core.ErrInvalidArgument
	}
	if !s.remoteLocked(ctx) {
		if e := s.enter(ctx); e != nil {
			return out, e
		}
		defer s.leave()
	}
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	policy := secret.UnlockPolicy{Duration: time.Duration(q.Body.DurationSeconds) * time.Second, Purposes: []secret.SecretPurpose{secret.PurposeSeed, secret.PurposeRawTransaction}}
	expected := q.Body.ExpectedVersion
	var prior model.Record
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		prior, e = tx.Management().Get(tx.Context(), q.Body.Ref())
		return e
	})
	if e == nil {
		if prior.BodyHash != hash {
			return out, core.ErrIdempotencyConflict
		}
		expected = prior.TargetVersion
	} else if !errors.Is(e, core.ErrNotFound) {
		return out, e
	} else if e = s.d.WalletLocker.ValidatePolicy(policy); e != nil {
		return out, e
	}
	if e = s.d.Passwords.VerifyWalletPassword(ctx, q.Body.WalletRef(), expected, input.Password); e != nil {
		return out, e
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	fresh := false
	record, e := s.accept(ctx, q, p, hash, func(c context.Context, tx storage.TxPorts) (core.StateVersion, error) {
		fresh = true
		w, e := tx.Wallets().Get(c, q.Body.WalletRef())
		if e != nil {
			return 0, e
		}
		if w.Version != q.Body.ExpectedVersion {
			return 0, core.ErrVersionConflict
		}
		if w.State != core.WalletActive && w.State != core.WalletLocked {
			return 0, core.ErrInvalidTransition
		}
		v := w.Version
		if w.State == core.WalletLocked {
			v, e = changeWallet(c, tx, w.Ref, w.Version, core.WalletActive, s.d.Now())
			if e != nil {
				return 0, e
			}
		}
		return v, s.fact(c, tx, ss, w.Ref, model.Event("mgmt-unlock-", q.Body.Operation), audit.WalletUnlocked, v, [32]byte(hash))
	})
	if e != nil {
		return out, e
	}
	// No lease is published for an unknown commit or a receipt superseded by Lock.
	check := func() error {
		return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); e != nil {
				return e
			}
			w, e := tx.Wallets().Get(tx.Context(), q.Body.WalletRef())
			if e != nil {
				return e
			}
			if w.State != core.WalletActive || w.Version != record.TargetVersion {
				return core.ErrVersionConflict
			}
			return nil
		})
	}
	if e = check(); e != nil {
		return out, e
	}
	// The accepted operation can publish a lease only once. A lost reply,
	// expired lease or restart must not turn its receipt into a new unlock.
	if !fresh {
		return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
	}
	lease, e := s.d.WalletLocker.Unlock(ctx, q.Body.WalletRef(), secret.UnlockRequest{Password: input.Password, Policy: policy})
	if e != nil {
		return out, e
	}
	if e = check(); e != nil {
		_ = s.d.WalletLocker.Lock(context.Background(), q.Body.WalletRef())
		return out, e
	}
	s.wallets[q.Body.WalletRef()] = lease
	if s.remoteLocked(ctx) {
		status, x := s.d.WalletLocker.Status(ctx, q.Body.WalletRef())
		if x != nil {
			e = x
		} else if !status.Unlocked || status.ExpiresAt.IsZero() {
			e = core.ErrInvalidLease
		} else {
			e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				if err := tx.Management().CompleteRemoteAction(tx.Context(), q.Body.Ref()); err != nil {
					return err
				}
				return tx.Management().SaveUnlockExpiry(tx.Context(), q.Body.Ref(), status.ExpiresAt.UnixMilli())
			})
		}
		if e != nil {
			delete(s.wallets, q.Body.WalletRef())
			_ = s.d.WalletLocker.Lock(context.Background(), q.Body.WalletRef())
			return out, e
		}
	}
	return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
}
func (s *Service) OwnerRead(ctx context.Context, q model.Request) (out model.Result, err error) {
	if s == nil || ctx == nil || q.Body.Action != model.AdminRead && q.Body.Action != model.AdminList && q.Body.Action != identity.ActionPolicyRead {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, h, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	if _, e = s.accept(ctx, q, p, h, nil); e != nil {
		return out, e
	}
	if q.Body.Action == identity.ActionPolicyRead {
		out.OperationID = q.Body.Operation
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); e != nil {
				return e
			}
			record, e := tx.Policies().GetCurrent(tx.Context(), q.Body.WalletRef())
			if e != nil {
				return e
			}
			out.Policy, e = s.d.Policies.EncodeSignedManifest(record.Signed)
			return e
		})
		if e != nil {
			return model.Result{}, e
		}
		return out, nil
	}
	if q.Body.Action == model.AdminRead {
		return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
	}
	out.OperationID = q.Body.Operation
	out.Wallets = []model.WalletView{}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); e != nil {
			return e
		}
		rows, e := tx.Wallets().List(tx.Context(), storageModel.WalletQuery{InstanceID: s.d.Instance, Page: storageModel.PageRequest{AfterID: q.Body.AfterID, Limit: q.Body.Limit}})
		if e != nil {
			return e
		}
		for _, w := range rows {
			if w.Mode != core.WalletLocalHD {
				continue
			}
			v, e := s.view(tx.Context(), tx, w.Ref, true)
			if e != nil {
				return e
			}
			out.Wallets = append(out.Wallets, v)
		}
		if len(rows) == int(q.Body.Limit) {
			out.NextCursor = string(rows[len(rows)-1].Ref.WalletID)
		}
		return nil
	})
	if e != nil {
		return model.Result{}, e
	}
	for i := range out.Wallets {
		status, e := s.d.WalletLocker.Status(ctx, core.WalletRef{InstanceID: s.d.Instance, WalletID: out.Wallets[i].WalletID})
		if e != nil {
			return model.Result{}, e
		}
		out.Wallets[i].Unlocked = status.Unlocked
	}
	return out, nil
}
func (s *Service) AgentRead(ctx context.Context, b model.Body, proof identity.SignedAgentRequest) (out model.Result, err error) {
	if s == nil || ctx == nil || b.Validate() != nil || b.Action != identity.ActionWalletRead || b.Instance != s.d.Instance || b.Environment != s.d.Environment {
		return out, core.ErrInvalidArgument
	}
	p, e := s.d.Auth.VerifyAgentRequest(ctx, proof)
	if e != nil {
		return out, e
	}
	h, e := s.d.Codec.HashManagement(b)
	if e != nil {
		return out, e
	}
	if proof.Message.Header.BodyHash != h || proof.Message.Request.RequestID != string(b.Operation) {
		return out, core.ErrAuthenticationFailed
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionWalletRead, b.Resource()); e != nil {
		return out, e
	}
	_, e = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.Operation, BodyType: "wallet.read.v1", BodyHash: h}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		v, e := s.view(c, tx, b.WalletRef(), false)
		if e != nil {
			return nil, e
		}
		return json.Marshal(model.Result{OperationID: b.Operation, Wallet: &v})
	})
	if e != nil {
		return out, e
	}
	// Return a fresh projection, never a retained snapshot from an old binding.
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		v, e := s.view(tx.Context(), tx, b.WalletRef(), false)
		out = model.Result{OperationID: b.Operation, Wallet: &v}
		return e
	})
	if e != nil {
		return model.Result{}, e
	}
	status, e := s.d.WalletLocker.Status(ctx, b.WalletRef())
	if e != nil {
		return model.Result{}, e
	}
	out.Wallet.Unlocked = status.Unlocked
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionWalletRead, b.Resource()); e != nil {
		return model.Result{}, e
	}
	return out, nil
}
