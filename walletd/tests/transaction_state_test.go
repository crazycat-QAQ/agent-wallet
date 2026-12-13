package tests

import (
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	tx "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

// Reuse the immutable Plan and Canonical PlanHash. The Job
// model holds a reference; it does not introduce a second EVM transaction format.
func TestTransactionJobBindsExistingEVMPlans(t *testing.T) {
	codec, err := canonicalcbor.NewEVMPlanCodec()
	if err != nil {
		t.Fatal(err)
	}
	wallet := core.WalletRef{InstanceID: "instance", WalletID: "wallet"}
	binding := chain.PlanBinding{Selection: chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}, Wallet: wallet, AddressID: "address", KeyRef: "key", BackendID: "local-hd/secp256k1/v1", DerivationScheme: evm.DerivationScheme, DerivationPath: "m/44'/60'/0'/0/0", RootIdentityHash: [32]byte{1}}
	header := evm.PlanHeader{Binding: binding, PlanVersion: evm.PlanVersion, ParserVersion: evm.ParserVersion}
	nonce, _ := evm.NewNonce(0)
	gas, err := evm.NewGasLimit(100000)
	if err != nil {
		t.Fatal(err)
	}
	amount, _ := evm.ParseUint256("42")
	fee, _ := evm.ParseUint256("10")
	tip, _ := evm.ParseUint256("1")
	parameters := evm.EIP1559Parameters{From: evm.NewAddress([20]byte{1}), Nonce: nonce, GasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	native, err := evm.NewNativeTransferPlan(header, parameters, evm.NativeTransferPlanFields{To: evm.NewAddress([20]byte{2}), Amount: amount})
	if err != nil {
		t.Fatal(err)
	}
	// ERC-20 canonical transfer(address,uint256), using the existing EVM codec's
	// representation rather than adding transaction-job-specific calldata rules.
	data := make([]byte, 68)
	copy(data, []byte{0xa9, 0x05, 0x9c, 0xbb})
	data[35] = 2
	data[67] = 42
	calldata, _ := evm.NewCalldata(data)
	token, err := evm.NewERC20TransferPlan(header, parameters, evm.ERC20TransferPlanFields{TokenContract: evm.NewAddress([20]byte{3}), Recipient: evm.NewAddress([20]byte{2}), Amount: amount, Data: calldata})
	if err != nil {
		t.Fatal(err)
	}
	callData, _ := evm.ParseCalldata("0xdeadbeef")
	call, err := evm.NewTrustedContractCallPlan(header, parameters, evm.TrustedContractCallPlanFields{ContractAddress: evm.NewAddress([20]byte{4}), NativeValue: amount, Data: callData})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	for _, plan := range []evm.TransactionPlan{native, token, call} {
		hash, err := codec.HashPlan(plan)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := codec.EncodePlan(plan)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := codec.DecodePlan(encoded)
		if err != nil || !plan.Equal(restored) {
			t.Fatal("existing Plan roundtrip", err)
		}
		restoredHash, err := codec.HashPlan(restored)
		if err != nil || hash != restoredHash {
			t.Fatal("restored hash", err)
		}
		initial := tx.Job{Ref: tx.JobRef{Environment: "test", Wallet: wallet, RequestID: "request"}, Binding: binding, Agent: tx.AgentBinding{Credential: identity.AgentCredentialRef{Wallet: wallet, AgentID: "agent", CredentialVersion: 1}, BindingVersion: 1, KeyID: identity.SigningKeyID{1}}, IntentHash: [32]byte{1}, State: tx.IntentReceived, PlanState: tx.PlanAbsent, RecordVersion: core.RecordVersion{Version: 1, CreatedAt: now, UpdatedAt: now}}
		prepared := initial
		prepared.Version++
		prepared.State = tx.Prepared
		prepared.PlanState = tx.PlanPrepared
		prepared.Plan = tx.PlanCommitment{Binding: plan.Header().Binding, SchemaVersion: plan.Header().PlanVersion, Hash: hash}
		if err := initial.ValidateUpdate(initial.Expected(), prepared, tx.Progress); err != nil {
			t.Fatal(err)
		}
		confirmed := prepared
		confirmed.Version++
		confirmed.State = tx.AgentConfirmed
		confirmed.PlanState = tx.PlanConfirmed
		confirmed.ConfirmationProofHash = [32]byte{2}
		if err := prepared.ValidateUpdate(prepared.Expected(), confirmed, tx.Progress); err != nil {
			t.Fatal(err)
		}
		// A newly valid Plan with a changed nonce/fee has a different commitment and
		// cannot replace the original during confirmation, even at the same schema.
		changedParams := parameters
		changedParams.Nonce, _ = evm.NewNonce(1)
		changed, err := evm.NewNativeTransferPlan(header, changedParams, evm.NativeTransferPlanFields{To: evm.NewAddress([20]byte{2}), Amount: amount})
		if err != nil {
			t.Fatal(err)
		}
		changedHash, err := codec.HashPlan(changed)
		if err != nil {
			t.Fatal(err)
		}
		bad := confirmed
		bad.Plan.Hash = changedHash
		if err := prepared.ValidateUpdate(prepared.Expected(), bad, tx.Progress); err != core.ErrImmutableField {
			t.Fatal("confirmation replaced original plan", err)
		}
		// An abort competing with Confirm uses the same old state/version. Once
		// Confirm wins, its old predicate must fail against the current aggregate.
		cancelled := prepared
		cancelled.State = tx.Cancelled
		cancelled.PlanState = tx.PlanInvalidated
		cancelled.Version++
		if prepared.ValidateUpdate(prepared.Expected(), cancelled, tx.Progress) != nil {
			t.Fatal("valid competing abort")
		}
		if err := confirmed.ValidateUpdate(prepared.Expected(), cancelled, tx.Progress); err != core.ErrVersionConflict {
			t.Fatal("stale competing predicate", err)
		}
	}
}
