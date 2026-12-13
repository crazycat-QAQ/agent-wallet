package management

import (
	"context"
	"crypto/subtle"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// WithMnemonic holds a real backup borrow until the Owner-only synchronous
// output callback completes. Neither plaintext nor a lease enters Replay/DTOs.
func (s *Service) WithMnemonic(ctx context.Context, q model.Request, input model.Input, use func(context.Context, secret.SecretBytes, bool) error) (err error) {
	if s == nil || ctx == nil || use == nil || q.Body.Action != model.ExportMnemonic || input.Validate(q.Body.Action) != nil {
		return core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return e
	}
	defer s.leave()
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return e
	}
	req, e := s.backupRequest(ctx, q.Body, input.Password)
	if e != nil {
		return e
	}
	defer s.d.WalletLocker.Lock(context.Background(), q.Body.WalletRef())
	ss, e := s.begin(ctx)
	if e != nil {
		return e
	}
	defer ss.close()
	return s.d.Export.WithBackupMaterial(ctx, req, func(c context.Context, id wallet.LocalHDBackupIdentity, material wallet.ImportedMnemonicMaterial) error {
		words, e := s.d.Mnemonic.EncodeEntropy(c, material.Entropy)
		if e != nil {
			return e
		}
		defer func() { words.Destroy(); <-words.Cleared() }()
		imported, e := s.d.Importer.Import(c, words, material.Passphrase)
		defer clearMaterial(imported)
		if e != nil {
			return e
		}
		root, e := s.d.Roots.RootIdentity(c, imported.Seed)
		if e != nil {
			return e
		}
		if root != id.Root || id.Binding != req.Root {
			return core.ErrRecoveryPackageInvalid
		}
		e = imported.Seed.Use(func(a []byte) error {
			return material.Seed.Use(func(b []byte) error {
				if subtle.ConstantTimeCompare(a, b) != 1 {
					return core.ErrRecoveryPackageInvalid
				}
				return nil
			})
		})
		if e != nil {
			return e
		}
		record, e := s.accept(c, q, p, hash, func(c context.Context, tx storage.TxPorts) (core.StateVersion, error) {
			w, e := tx.Wallets().Get(c, q.Body.WalletRef())
			if e != nil {
				return 0, e
			}
			if w.State != core.WalletActive || w.Version != q.Body.ExpectedVersion {
				return 0, core.ErrInvalidTransition
			}
			return w.Version, s.fact(c, tx, ss, w.Ref, model.Event("mgmt-export-", q.Body.Operation), audit.WalletMnemonicExported, w.Version, [32]byte(hash))
		})
		if e != nil {
			return e
		}
		// A replay still requires the current password, source and Owner credential.
		e = s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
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
			a, e := s.readFact(tx.Context(), tx, audit.Chain{Environment: s.d.Environment, Wallet: w.Ref, Actor: core.RoleLocal}, model.Event("mgmt-export-", q.Body.Operation))
			if e != nil {
				return e
			}
			if a.Event.Fact.Kind != audit.WalletMnemonicExported || a.Event.Fact.StateHash != [32]byte(hash) {
				return core.ErrStorageFailure
			}
			return nil
		})
		if e != nil {
			return e
		}
		return use(c, words, id.HasPassphrase)
	})
}
