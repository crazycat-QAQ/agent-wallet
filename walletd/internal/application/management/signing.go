package management

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func rawKey(j job.Job) secret.SecretKey {
	h := sha256.Sum256([]byte("agent-wallet/raw-artifact/v1\x00" + j.Ref.RequestID + "\x00" + j.Attempt.ID + "\x00" + hex.EncodeToString(j.Plan.Hash[:])))
	return secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: j.Ref.Wallet.InstanceID, WalletID: j.Ref.Wallet.WalletID}, Type: secret.SecretRawTransaction, LogicalKey: "raw-" + hex.EncodeToString(h[:])}
}
func (s *Service) rawAAD(ctx context.Context, tx storage.TxPorts, j job.Job) (secret.SecretAAD, error) {
	root, e := tx.LocalHD().GetRoot(ctx, j.Ref.Wallet)
	if e != nil {
		return secret.SecretAAD{}, e
	}
	return secret.SecretAAD{Secret: rawKey(j), Environment: j.Ref.Environment, NodeRole: core.RoleLocal, KeyRef: root.Creation.Binding.KeyRef, DataKeyVersion: root.DataKeyVersion, EnvelopeVersion: secret.EnvelopeV1}, nil
}

// executeSigning is called only after the original Agent confirmation and a
// known reservation. It never retries a committed attempt, even after restart.
func (s *Service) executeSigning(ctx context.Context, ref job.JobRef) (current job.Job, err error) {
	if !s.d.EnableSigning {
		return current, core.ErrSigningUnavailable
	}
	if e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		current, e = tx.Transactions().GetJob(tx.Context(), ref)
		return e
	}); e != nil {
		return current, e
	}
	if current.State == job.Signed {
		return current, nil
	}
	if current.State != job.AgentConfirmed {
		return current, core.ErrSigningUncertain
	}
	lease, ok := s.wallets[ref.Wallet]
	if !ok {
		return current, core.ErrWalletLocked
	}
	// Pin RawTransaction access before any Gate/private operation. The real
	// provider independently verifies all scope/purpose/lease checks on use.
	handle, e := s.d.WalletKeys.Open(ctx, ref.Wallet, lease)
	if e != nil {
		return current, e
	}
	defer handle.Destroy()
	key, e := handle.Derive(secret.PurposeRawTransaction)
	if e != nil {
		return current, e
	}
	key.Destroy()
	<-key.Cleared()
	state, e := s.d.Quota.Resolve(ctx, signing.SigningReference{Wallet: ref.Wallet, RequestID: ref.RequestID})
	if e != nil {
		return current, e
	}
	signer, e := s.d.Signers(s.instance)
	if e != nil {
		return current, e
	}
	h := sha256.Sum256([]byte("agent-wallet/signing-attempt/v1\x00" + string(ref.Wallet.InstanceID) + "\x00" + string(ref.Wallet.WalletID) + "\x00" + ref.RequestID))
	attempt := "sign-" + hex.EncodeToString(h[:])
	sig, e := signer.SignApprovedPlan(ctx, signing.LocalHDSigningRequest{Input: state.Input, Lease: lease, SigningAttemptID: attempt})
	if e != nil {
		return s.signingFailure(ref, e)
	}
	// After a known Gate, every subsequent error is uncertain. Never release the
	// exposure or produce a second signature to repair an incomplete artifact.
	defer func() {
		if recover() != nil {
			err = core.ErrSigningUncertain
		}
		if err != nil {
			current, err = s.signingFailure(ref, err)
		}
	}()
	var prepared evm.PreparedRecord
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		prepared, e = tx.Transactions().GetPrepared(tx.Context(), ref)
		return e
	})
	if e != nil {
		return current, e
	}
	txsig, e := s.d.Signatures.AdaptSignature(ctx, prepared.Plan, sig)
	if e != nil {
		return current, e
	}
	assembled, e := s.d.Assembler.Assemble(ctx, prepared.Plan, txsig)
	if e != nil {
		return current, e
	}
	payload, e := s.d.Payloads.BuildSignedPayload(ctx, prepared.Plan, assembled)
	if e != nil {
		return current, e
	}
	raw, e := payload.RawSignedBytes()
	if e != nil {
		return current, e
	}
	defer clear(raw)
	encoded := make([]byte, 99+len(raw))
	encoded[0] = 1
	copy(encoded[1:34], sig.PublicKey[:])
	copy(encoded[34:99], sig.Signature[:])
	copy(encoded[99:], raw)
	plain, e := secret.NewSecretBytes(encoded)
	clear(encoded)
	if e != nil {
		return current, e
	}
	defer func() { plain.Destroy(); <-plain.Cleared() }()
	var aad secret.SecretAAD
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		current, e = tx.Transactions().GetJob(tx.Context(), ref)
		if e != nil {
			return e
		}
		if current.State != job.SigningPending || current.Attempt.ID != attempt {
			return core.ErrSigningUncertain
		}
		aad, e = s.rawAAD(tx.Context(), tx, current)
		return e
	})
	if e != nil {
		return current, e
	}
	envelope, e := s.d.Cipher.Encrypt(ctx, plain, aad, handle)
	if e != nil {
		return current, e
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return current, e
	}
	defer ss.close()
	digest := sha256.Sum256(raw)
	transactionHash, e := payload.ExpectedTxHash().Bytes32()
	if e != nil {
		return current, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		fresh, e := tx.Transactions().GetJob(c, ref)
		if e != nil {
			return e
		}
		if fresh.State != job.SigningPending || fresh.Attempt.ID != attempt || fresh.Plan.Hash != current.Plan.Hash {
			return core.ErrSigningUncertain
		}
		if e = tx.Quota().Verify(c, ref); e != nil {
			return e
		}
		gate, e := tx.Quota().Exposure(c, ref)
		if e != nil || gate.Exposure.Receipt.Request.SigningAttemptID != attempt {
			return core.ErrSigningUncertain
		}
		w, e := tx.Wallets().Get(c, ref.Wallet)
		if e != nil {
			return e
		}
		if w.State != core.WalletActive || w.Version != state.Wallet.Version {
			return core.ErrInvalidTransition
		}
		credential, e := tx.Identity().GetActiveAgent(c, ref.Wallet)
		if e != nil {
			return e
		}
		if credential.Ref != fresh.Agent.Credential || credential.BindingVersion != fresh.Agent.BindingVersion || credential.Key.KeyID != fresh.Agent.KeyID {
			return core.ErrAuthenticationFailed
		}
		if _, e = tx.Secrets().Put(c, aad.Secret, nil, envelope); e != nil {
			return e
		}
		next := fresh
		next.State = job.Signed
		next.Result = job.SigningResult{ID: aad.Secret.LogicalKey, Hash: digest}
		next.Version++
		next.UpdatedAt = s.d.Now().UTC()
		if e = tx.Transactions().CompareAndSet(c, fresh.Expected(), next, job.Progress); e != nil {
			return e
		}
		if e = s.fact(c, tx, ss, ref.Wallet, model.Event("mgmt-signed-", core.OperationID(ref.RequestID)), audit.Signed, next.Version, digest); e != nil {
			return e
		}
		if e = s.fact(c, tx, ss, ref.Wallet, model.Event("mgmt-txhash-", core.OperationID(ref.RequestID)), audit.SignedPayloadStored, next.Version, transactionHash); e != nil {
			return e
		}
		current = next
		return nil
	})
	if e != nil {
		return current, e
	}
	return current, nil
}
func (s *Service) signingFailure(ref job.JobRef, cause error) (job.Job, error) {
	var current job.Job
	// Fresh bounded cleanup can observe a commit even after request cancellation.
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ss, sessionError := s.begin(c)
	if sessionError == nil {
		defer ss.close()
	}
	e := s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
		var e error
		current, e = tx.Transactions().GetJob(tx.Context(), ref)
		if e != nil {
			return e
		}
		if current.State == job.SigningPending && sessionError == nil {
			next := current
			next.State = job.SignatureUnknown
			next.Version++
			next.UpdatedAt = s.d.Now().UTC()
			if e = tx.Transactions().CompareAndSet(tx.Context(), current.Expected(), next, job.Progress); e != nil {
				return e
			}
			if e = s.fact(tx.Context(), tx, ss, ref.Wallet, model.Event("mgmt-sign-unknown-", core.OperationID(ref.RequestID)), audit.SignatureUnknown, next.Version, next.Plan.Hash); e != nil {
				return e
			}
			current = next
		}
		return nil
	})
	if e == nil && current.State == job.Signed {
		return current, nil
	} // caller still returns metadata only
	if current.State == job.AgentConfirmed && !errors.Is(cause, core.ErrCommitUnknown) && !errors.Is(cause, core.ErrSigningUncertain) {
		return current, cause
	}
	return current, core.ErrSigningUncertain
}
