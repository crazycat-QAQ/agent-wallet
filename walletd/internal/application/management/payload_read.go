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
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// WithSignedPayload never calls the signer/Gate, changes quota or extends a
// lease. The output borrow is owned only for this authenticated synchronous use.
func (s *Service) WithSignedPayload(ctx context.Context, b evm.PayloadReadBody, proof identity.SignedAgentRequest, use func(context.Context, string, secret.SecretBytes) error) error {
	if s == nil || ctx == nil || use == nil || b.Validate() != nil || b.Ref.Environment != s.d.Environment || b.Ref.Wallet.InstanceID != s.d.Instance || proof.Message.Request.RequestID != string(b.OperationID) {
		return core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return e
	}
	defer s.leave()
	h, e := s.d.PayloadReads.HashPayloadRead(b)
	if e != nil {
		return e
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Ref.Wallet.InstanceID, WalletID: b.Ref.Wallet.WalletID}
	p, e := s.agent(ctx, proof, identity.ActionTransactionSignedPayload, resource, h)
	if e != nil {
		return e
	}
	var mode core.WalletMode
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		w, err := tx.Wallets().Get(tx.Context(), b.Ref.Wallet)
		mode = w.Mode
		return err
	})
	if e != nil {
		return e
	}
	if mode == core.WalletMPC2of2 {
		return s.mpcPayload(ctx, b, p, h, use)
	}
	var current job.Job
	var prepared evm.PreparedRecord
	var envelope secret.EncryptedSecretEnvelope
	var version core.StateVersion
	var anchoredHash [32]byte
	var aad secret.SecretAAD
	checkJob := func(j job.Job) error {
		if j.State != job.Signed || j.Plan.Hash != b.PlanHash || j.Agent.Credential.AgentID != p.PrincipalID() || j.Agent.Credential.CredentialVersion != p.CredentialVersion() || j.Agent.BindingVersion != p.BindingVersion() || j.Agent.KeyID != p.KeyID() || j.Result.ID != rawKey(j).LogicalKey {
			return core.ErrAuthorizationDenied
		}
		return nil
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		var e error
		current, e = tx.Transactions().GetJob(c, b.Ref)
		if e != nil {
			return e
		}
		if e = checkJob(current); e != nil {
			return e
		}
		if e = tx.Quota().Verify(c, b.Ref); e != nil {
			return e
		}
		anchor, e := s.readFact(c, tx, audit.Chain{Environment: b.Ref.Environment, Wallet: b.Ref.Wallet, Actor: core.RoleLocal}, model.Event("mgmt-txhash-", core.OperationID(b.Ref.RequestID)))
		if e != nil {
			return e
		}
		if anchor.Event.Fact.Kind != audit.SignedPayloadStored || anchor.Event.Fact.Version != current.Version {
			return core.ErrStorageFailure
		}
		anchoredHash = anchor.Event.Fact.StateHash
		prepared, e = tx.Transactions().GetPrepared(c, b.Ref)
		if e != nil {
			return e
		}
		gate, e := tx.Quota().Exposure(c, b.Ref)
		if e != nil {
			return e
		}
		if gate.Exposure.Receipt.Request.SigningAttemptID != current.Attempt.ID {
			return core.ErrSigningInputMismatch
		}
		aad, e = s.rawAAD(c, tx, current)
		if e != nil {
			return e
		}
		envelope, version, e = tx.Secrets().Get(c, aad.Secret)
		return e
	})
	if errors.Is(e, core.ErrNotFound) {
		return s.variantPayloadLocked(ctx, b, variant.Proof{Agent: &proof}, use)
	}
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
	var txhash string
	e = plain.Use(func(encoded []byte) error {
		if len(encoded) < 101 || len(encoded) > 99+evm.MaxAssembledTransactionBytes || encoded[0] != 1 {
			return core.ErrStorageFailure
		}
		var public [33]byte
		var signature [65]byte
		copy(public[:], encoded[1:34])
		copy(signature[:], encoded[34:99])
		payload := encoded[99:]
		if sha256.Sum256(payload) != current.Result.Hash {
			return core.ErrStorageFailure
		}
		hash, e := s.d.StoredPayloads.VerifyStored(ctx, prepared.Plan, public, signature, payload)
		if e != nil {
			return e
		}
		actualHash, e := hash.Bytes32()
		if e != nil || actualHash != anchoredHash {
			return core.ErrStorageFailure
		}
		txhash, e = hash.Hex()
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
	metadata := struct {
		Request string `json:"request_id"`
		Hash    string `json:"transaction_hash"`
	}{b.Ref.RequestID, txhash}
	ack, e := json.Marshal(metadata)
	if e != nil {
		return e
	}
	result, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.OperationID, BodyType: "transaction.signed-payload.v1", BodyHash: h}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		j, e := tx.Transactions().GetJob(c, b.Ref)
		if e != nil {
			return nil, e
		}
		if j != current {
			return nil, core.ErrVersionConflict
		}
		if e = checkJob(j); e != nil {
			return nil, e
		}
		_, v, e := tx.Secrets().Get(c, aad.Secret)
		if e != nil {
			return nil, e
		}
		if v != version {
			return nil, core.ErrVersionConflict
		}
		return ack, nil
	})
	if e != nil {
		return e
	}
	if !bytes.Equal(result.Operation.Result, ack) {
		return core.ErrStorageFailure
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionTransactionSignedPayload, resource); e != nil {
		return e
	}
	key, e := handle.Derive(secret.PurposeRawTransaction)
	if e != nil {
		return e
	}
	key.Destroy()
	<-key.Cleared()
	if e = ctx.Err(); e != nil {
		return e
	}
	return use(ctx, txhash, raw)
}

func (s *Service) mpcPayload(ctx context.Context, b evm.PayloadReadBody, p identity.PrincipalContext, h identity.MessageDigest, use func(context.Context, string, secret.SecretBytes) error) error {
	node := s.TaskParticipant()
	var current job.Job
	err := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		j, e := node.LocalSignJob(tx.Context(), tx, b.Ref)
		if e != nil {
			return e
		}
		if !originalAgent(j, p) || j.Plan.Hash != b.PlanHash {
			return core.ErrAuthorizationDenied
		}
		current = j
		return nil
	})
	if err != nil {
		return err
	}
	if current.State != job.Signed {
		var e error
		current, e = node.PublishCheckpoint(ctx, b.Ref, s.instance)
		if e != nil {
			return e
		}
	}
	payload, err := node.SignedPayload(ctx, b.Ref.Wallet, b.Ref.RequestID)
	if err != nil {
		return err
	}
	hash, err := payload.ExpectedTxHash().Bytes32()
	if err != nil {
		return err
	}
	hexHash, err := payload.ExpectedTxHash().Hex()
	if err != nil {
		return err
	}
	ack, err := json.Marshal(struct {
		Request string
		Hash    string
	}{b.Ref.RequestID, hexHash})
	if err != nil {
		return err
	}
	check := func(c context.Context, tx storage.TxPorts) error {
		j, e := node.LocalSignJob(c, tx, b.Ref)
		if e != nil {
			return e
		}
		if j != current || !originalAgent(j, p) || j.State != job.Signed {
			return core.ErrAuthorizationDenied
		}
		cp, e := tx.MPCSessions().Commitment(c, b.Ref.Wallet, b.Ref.RequestID)
		if e != nil {
			return e
		}
		if cp.PlanHash != [32]byte(b.PlanHash) || cp.SignatureHash != j.Result.Hash || cp.LogicalKey != j.Result.ID {
			return core.ErrScopeMismatch
		}
		anchor, e := s.readFact(c, tx, audit.Chain{Wallet: b.Ref.Wallet, Environment: b.Ref.Environment, Actor: core.RoleLocal}, model.Event("mgmt-txhash-", core.OperationID(b.Ref.RequestID)))
		if e != nil {
			return e
		}
		if anchor.Event.Fact.StateHash != hash || anchor.Event.Fact.Kind != audit.SignedPayloadStored {
			return core.ErrStorageFailure
		}
		mat, e := tx.MPCConfigs().Active(c, b.Ref.Wallet)
		if e != nil {
			return e
		}
		if e = s.d.Pairings.CheckResultLease(tx, b.Ref.Wallet, mat.Config); e != nil {
			return e
		}
		_, e = s.d.Auth.CurrentAgent(c, tx, p)
		return e
	}
	result, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.OperationID, BodyType: "transaction.signed-payload.v1", BodyHash: h}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		return ack, check(c, tx)
	})
	if e != nil {
		return e
	}
	if !bytes.Equal(ack, result.Operation.Result) {
		return core.ErrStorageFailure
	}
	raw, e := payload.RawSignedBytes()
	if e != nil {
		return e
	}
	defer clear(raw)
	data, e := secret.NewSecretBytes(raw)
	if e != nil {
		return e
	}
	defer func() { data.Destroy(); <-data.Cleared() }()
	if e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return check(tx.Context(), tx) }); e != nil {
		return e
	}
	return use(ctx, hexHash, data)
}
