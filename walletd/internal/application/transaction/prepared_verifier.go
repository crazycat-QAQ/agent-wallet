package transaction

import (
	"context"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Fixed public semantic verifiers, shared by Prepare retries and Confirm. The
// original parameters are verified, never regenerated with fresh fees or RPC.
type AgentResolver func(context.Context, storage.TxPorts, identity.AgentCredentialRef) (identity.AgentCredential, error)

func transactionAgent(c context.Context, tx storage.TxPorts, ref identity.AgentCredentialRef, backend string, resolve AgentResolver) (identity.AgentCredential, error) {
	if backend == wallet.MPCBackendID {
		if resolve == nil {
			return identity.AgentCredential{}, core.ErrAuthorizationDenied
		}
		return resolve(c, tx, ref)
	}
	return tx.Identity().GetAgent(c, ref)
}
func sourceCapabilities(source address.Record, local chain.KeyCapabilities) chain.KeyCapabilities {
	if source.Scope.BackendID == wallet.MPCBackendID {
		return evm.MPCKeyCapabilities()
	}
	return local
}

type storedPlanVerifier struct {
	Intents      evmports.IntentCodec
	Plans        evmports.PlanCodec
	Native       evmports.NativeTransferCodec
	ERC20        evmports.ERC20TransferCodec
	Contract     evmports.TrustedContractCallCodec
	Signatures   protocol.IdentitySignatures
	Capabilities chain.KeyCapabilities
}

func (verifier storedPlanVerifier) verify(ctx context.Context, r evm.PreparedRecord, source address.Record, key identity.CredentialKey) error {
	if r.Validate() != nil || source.PlanBinding() != r.Job.Binding || key.KeyID != r.Job.Agent.KeyID {
		return core.ErrStorageFailure
	}
	ih, e := verifier.Intents.HashIntent(r.Intent)
	if e != nil || ih != r.Proof.Message.Header.BodyHash {
		return core.ErrStorageFailure
	}
	if e = verifier.Signatures.VerifyAgentRequest(ctx, key.PublicKey, r.Proof); e != nil {
		return e
	}
	issued, expiry := time.UnixMilli(int64(r.Proof.Message.Replay.IssuedAt)), time.UnixMilli(int64(r.Proof.Message.Replay.Expiry))
	if r.Job.CreatedAt.Before(issued.Add(-30*time.Second)) || r.Job.UpdatedAt.After(expiry) {
		return core.ErrStorageFailure
	}
	p := r.Plan.Parameters()
	switch r.Intent.OperationKind() {
	case evm.NativeTransfer:
		v, _ := r.Intent.Native()
		e = verifier.Native.Verify(ctx, evm.NativeTransferPreparation{Intent: v, Source: source, Capabilities: sourceCapabilities(source, verifier.Capabilities), Parameters: p}, r.Plan)
	case evm.ERC20Transfer:
		v, _ := r.Intent.Token()
		e = verifier.ERC20.Verify(ctx, evm.ERC20TransferPreparation{Intent: v, Source: source, Capabilities: sourceCapabilities(source, verifier.Capabilities), Parameters: p}, r.Plan)
	case evm.TrustedContractCall:
		v, _ := r.Intent.Contract()
		e = verifier.Contract.Verify(ctx, evm.TrustedContractCallPreparation{Intent: v, Source: source, Capabilities: sourceCapabilities(source, verifier.Capabilities), Parameters: p}, r.Plan)
	}
	if e != nil {
		return e
	}
	h, e := verifier.Plans.HashPlan(r.Plan)
	if e != nil || h != r.Job.Plan.Hash {
		return core.ErrStorageFailure
	}
	return nil
}
