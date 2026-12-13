package management

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) checkVariantPrincipal(ctx context.Context, tx storage.TxPorts, r variant.Record, p identity.PrincipalContext) error {
	if p.PrincipalType() == identity.PrincipalOwner {
		if _, e := s.d.Auth.CurrentOwner(ctx, tx, p); e != nil {
			return e
		}
		if r.Request.Proof.Owner == nil || r.Request.Body.Kind == variant.Speedup {
			return core.ErrAuthorizationDenied
		}
		return nil
	}
	credential, e := s.d.Auth.CurrentAgent(ctx, tx, p)
	if e != nil {
		return e
	}
	return s.checkVariantAgent(ctx, tx, r, credential)
}

// The caller has validated the current credential in this transaction.
// Always check each replacement's own proof and its original signing job.
func (s *Service) checkVariantAgent(ctx context.Context, tx storage.TxPorts, r variant.Record, agent identity.AgentCredential) error {
	if r.Request.Proof.Agent == nil || r.Ref.Wallet != agent.Ref.Wallet {
		return core.ErrAuthorizationDenied
	}
	h := r.Request.Proof.Header()
	if r.Request.Proof.Agent.Message.AgentID != agent.Ref.AgentID || uint64(h.CredentialVersion) != uint64(agent.Ref.CredentialVersion) || h.KeyID != agent.Key.KeyID {
		return core.ErrAuthorizationDenied
	}
	if r.Plan.Header().Binding.BackendID == wallet.MPCBackendID && r.Confirmation != nil {
		j, e := s.TaskParticipant().LocalSignJob(ctx, tx, r.Ref)
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		binding := job.AgentBinding{Credential: agent.Ref, BindingVersion: agent.BindingVersion, KeyID: agent.Key.KeyID}
		if e == nil && (j.Ref.Wallet != r.Ref.Wallet || j.Agent != binding) {
			return core.ErrAuthorizationDenied
		}
	}
	return nil
}

func (s *Service) WithRepairPayload(ctx context.Context, b evm.PayloadReadBody, proof identity.SignedOwnerCommand, use func(context.Context, string, secret.SecretBytes) error) error {
	if s == nil || ctx == nil || use == nil || b.Validate() != nil {
		return core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return e
	}
	defer s.leave()
	return s.variantPayloadLocked(ctx, b, variant.Proof{Owner: &proof}, use)
}
func (s *Service) variantPayloadLocked(ctx context.Context, b evm.PayloadReadBody, proof variant.Proof, use func(context.Context, string, secret.SecretBytes) error) error {
	if b.Validate() != nil || proof.Validate() != nil {
		return core.ErrInvalidArgument
	}
	hash, e := s.d.PayloadReads.HashPayloadRead(b)
	if e != nil {
		return e
	}
	action := identity.ActionTransactionSignedPayload
	if proof.Owner != nil {
		action = identity.ActionOwnerNonceRepairPayload
	}
	p, e := s.authenticateProof(ctx, proof, action, b.Ref, hash)
	if e != nil {
		return e
	}
	binding := p.RequestBinding()
	if binding.RequestID != string(b.OperationID) {
		return core.ErrAuthenticationFailed
	}
	var r variant.Record
	var envelope secret.EncryptedSecretEnvelope
	var aad secret.SecretAAD
	var marker audit.SignedEvent
	var anchor [32]byte
	var version core.StateVersion
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		var e error
		r, e = tx.Replacements().Get(c, b.Ref)
		if e != nil {
			return e
		}
		if r.PlanHash != b.PlanHash || r.State != variant.Exposed && r.State != variant.Settled {
			return core.ErrSigningUncertain
		}
		if e = s.checkVariantPrincipal(c, tx, r, p); e != nil {
			return e
		}
		if e = tx.Quota().Verify(c, r.Ref); e != nil {
			return e
		}
		marker, e = s.variantSigned(c, tx, r)
		if e != nil {
			return e
		}
		cert, e := tx.Replacements().Certificate(c, r.Ref, "EXPOSURE")
		if e != nil {
			return e
		}
		a, e := s.readFact(c, tx, audit.Chain{Environment: r.Ref.Environment, Wallet: r.Ref.Wallet, Actor: core.RoleLocal}, model.Event("mgmt-txhash-", core.OperationID(r.Ref.RequestID)))
		if e != nil {
			return e
		}
		if a.Event.Fact.Kind != audit.SignedPayloadStored || a.Event.Fact.Version != 5 {
			return core.ErrStorageFailure
		}
		anchor = a.Event.Fact.StateHash
		k := artifactKey(r.Ref, cert.Body.AttemptID, r.PlanHash)
		aad, e = s.artifactAAD(c, tx, r.Ref, k)
		if e != nil {
			return e
		}
		envelope, version, e = tx.Secrets().Get(c, k)
		return e
	})
	if e != nil {
		return e
	}
	lease, ok := s.wallets[b.Ref.Wallet]
	if !ok {
		return core.ErrWalletLocked
	}
	handle, e := s.d.WalletKeys.Open(ctx, b.Ref.Wallet, lease)
	if e != nil {
		return e
	}
	defer handle.Destroy()
	plain, e := s.d.Cipher.Decrypt(ctx, envelope, aad, handle)
	if e != nil {
		return e
	}
	defer func() { plain.Destroy(); <-plain.Cleared() }()
	var raw secret.SecretBytes
	var txHash string
	e = plain.Use(func(encoded []byte) error {
		if len(encoded) < 101 || len(encoded) > 99+evm.MaxAssembledTransactionBytes || encoded[0] != 1 {
			return core.ErrStorageFailure
		}
		var pub [33]byte
		var sig [65]byte
		copy(pub[:], encoded[1:34])
		copy(sig[:], encoded[34:99])
		payload := encoded[99:]
		if sha256.Sum256(payload) != marker.Event.Fact.StateHash {
			return core.ErrStorageFailure
		}
		h, e := s.d.StoredPayloads.VerifyStored(ctx, r.Plan, pub, sig, payload)
		if e != nil {
			return e
		}
		actual, e := h.Bytes32()
		if e != nil || actual != anchor {
			return core.ErrStorageFailure
		}
		txHash, e = h.Hex()
		if e != nil {
			return e
		}
		raw, e = secret.NewSecretBytes(payload)
		return e
	})
	if e != nil {
		return e
	}
	defer func() { raw.Destroy(); <-raw.Cleared() }()
	metadata, e := json.Marshal(struct {
		Request string `json:"request_id"`
		Hash    string `json:"transaction_hash"`
	}{r.Ref.RequestID, txHash})
	if e != nil {
		return e
	}
	result, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.OperationID, BodyType: proof.Header().BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		current, e := tx.Replacements().Get(c, r.Ref)
		if e != nil {
			return nil, e
		}
		if current.PlanHash != r.PlanHash {
			return nil, core.ErrStorageFailure
		}
		if e = s.checkVariantPrincipal(c, tx, current, p); e != nil {
			return nil, e
		}
		_, v, e := tx.Secrets().Get(c, aad.Secret)
		if e != nil {
			return nil, e
		}
		if v != version {
			return nil, core.ErrVersionConflict
		}
		return metadata, nil
	})
	if e != nil {
		return e
	}
	if !bytes.Equal(result.Operation.Result, metadata) {
		return core.ErrStorageFailure
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: r.Ref.Wallet.InstanceID, WalletID: r.Ref.Wallet.WalletID}
	if e = s.d.Authorize.Authorize(ctx, p, action, resource); e != nil {
		return e
	}
	key, e := handle.Derive(secret.PurposeRawTransaction)
	if e != nil {
		return e
	}
	key.Destroy()
	<-key.Cleared()
	return use(ctx, txHash, raw)
}
