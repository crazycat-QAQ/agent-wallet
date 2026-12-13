//go:build linux || darwin

package keyruntime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	addressapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/signing"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestEVMSignatureFromEncryptedWalletCommittedAddressAndRealLocalHDSigner(t *testing.T) {
	// Actual encrypted import, unlock, address CAS and signing crypto. Only the
	// activation/approval/Gate facts are test fixtures.
	f := newSigningCryptoFixture(t, true)
	rawReference, e := os.ReadFile("../../adapters/chain/evm/testdata/interop-v1/vectors.json")
	expect(t, e, nil)
	var independent struct {
		Vectors []struct {
			Name     string
			Expected struct{ PublicKey, Signature, RawSignedTransaction, TxHash string }
		}
	}
	expect(t, json.Unmarshal(rawReference, &independent), nil)
	if len(independent.Vectors) != 12 {
		t.Fatal("missing external reference corpus")
	}
	ctx := context.Background()
	access, e := NewAddressDerivationRuntime(f.runtime, f.runtime.identity.cipher, localhd.BIP32Deriver{})
	expect(t, e, nil)
	q := addressapp.Request{Wallet: f.request.Input.Root.Ref, Selection: chain.Selection{Chain: chain.Ref{Namespace: model.Namespace, Reference: "1"}, Profile: model.Descriptor().Ref}, OperationID: "evm-signature-address", Lease: f.request.Lease}
	allocated, e := addressService(t, access).DeriveAddress(ctx, q)
	expect(t, e, nil)
	var source address.Record
	expect(t, f.runtime.wallets.store.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		var e error
		source, e = tx.Addresses().Get(tx.Context(), allocated.Ref)
		return e
	}), nil)
	from, e := model.ParseCanonicalAddress(source.NormalizedAddress)
	expect(t, e, nil)
	to := model.NewAddress([20]byte{1})
	contract := model.NewAddress([20]byte{2})
	value, _ := model.ParseUint256("42")
	fee, _ := model.ParseUint256("2000000000")
	tip, _ := model.ParseUint256("1000000000")
	gas, _ := model.NewGasLimit(100000)
	nonce, _ := model.NewNonce(0)
	params := model.EIP1559Parameters{From: from, Nonce: nonce, GasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	fees := model.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	scope := model.IntentScope{Selection: source.Scope.Selection, From: source.Ref}
	caps := localhd.KeyCapabilities()
	ni, e := model.NewEVMNativeTransferIntent(model.NativeTransferFields{Scope: scope, To: to, Amount: value, Fees: fees})
	expect(t, e, nil)
	np, e := (evmadapter.NativeTransferCodec{}).Canonicalize(ctx, model.NativeTransferPreparation{Intent: ni, Source: source, Capabilities: caps, Parameters: params})
	expect(t, e, nil)
	ti, e := model.NewERC20TransferIntent(model.ERC20TransferFields{Scope: scope, TokenContract: contract, To: to, Amount: value, Fees: fees})
	expect(t, e, nil)
	tp, e := (evmadapter.ERC20TransferCodec{}).Canonicalize(ctx, model.ERC20TransferPreparation{Intent: ti, Source: source, Capabilities: caps, Parameters: params})
	expect(t, e, nil)
	data, _ := model.ParseCalldata("0x095ea7b3") // trusted outer call; no method restriction.
	ci, e := model.NewEVMTrustedContractCallIntent(model.TrustedContractCallFields{Scope: scope, ContractAddress: contract, NativeValue: value, Calldata: data, Fees: fees})
	expect(t, e, nil)
	cp, e := (evmadapter.TrustedContractCallCodec{}).Canonicalize(ctx, model.TrustedContractCallPreparation{Intent: ci, Source: source, Capabilities: caps, Parameters: params})
	expect(t, e, nil)
	wire, e := canonicalcbor.NewEVMPlanCodec()
	expect(t, e, nil)
	a, e := evmadapter.NewSignatureAdapter(wire, localhd.Secp256k1Signer{})
	expect(t, e, nil)
	assembler, e := evmadapter.NewSignatureAssembler(a)
	expect(t, e, nil)
	payloads, e := evmadapter.NewSignedPayloadCodec(assembler)
	expect(t, e, nil)
	var artifacts []model.TransactionSignature
	var assemblies []model.AssembledTransaction
	var outputs []model.SignedPayload
	for index, p := range []model.TransactionPlan{np, tp, cp} {
		hash, e := wire.HashPlan(p)
		expect(t, e, nil)
		digest, e := (evmadapter.EIP1559UnsignedCodec{}).BuildSigningDigest(ctx, p)
		expect(t, e, nil)
		input := f.request.Input
		input.PlanHash, input.SigningDigest = [32]byte(hash), [32]byte{}
		input.SigningDigest, e = digest.Bytes32()
		expect(t, e, nil)
		input.RequestID = []string{"native-signature", "erc20-signature", "trusted-signature"}[index]
		state := f.source.state
		state.Input = input
		source := &approvedFixtureSource{state: state}
		gate := &approvedFixtureGate{}
		service, e := signing.NewLocalHD(source, gate, f.runtimePort, localhd.Secp256k1Signer{})
		expect(t, e, nil)
		request := f.request
		request.Input = input
		result, e := service.SignApprovedPlan(ctx, request)
		expect(t, e, nil)
		if gate.calls != 1 || result.PublicKey != allocated.PublicKey {
			t.Fatal("real signature not from committed source/Gate")
		}
		external := independent.Vectors[index]
		if external.Name != []string{"runtime-native", "runtime-erc20", "runtime-trusted"}[index] || external.Expected.PublicKey != "0x"+hex.EncodeToString(result.PublicKey[:]) || external.Expected.Signature != "0x"+hex.EncodeToString(result.Signature[:]) {
			t.Fatal("actual encrypted-root signature differs from ethers reference")
		}
		artifact, e := a.AdaptSignature(ctx, p, result)
		expect(t, e, nil)
		addr, e := a.RecoverSender(ctx, p, artifact)
		expect(t, e, nil)
		if addr != from || artifact.Plan().Header().Binding.RootIdentityHash != allocated.Scope.RootIdentityHash {
			t.Fatal("real source/root/sender binding lost")
		}
		artifacts = append(artifacts, artifact)
		assembled, e := assembler.Assemble(ctx, p, artifact)
		expect(t, e, nil)
		expect(t, assembler.Verify(ctx, p, assembled), nil)
		if !assembled.Plan().Equal(p) || assembled.Signature().PublicKey() != allocated.PublicKey {
			t.Fatal("assembly lost committed source/full Plan")
		}
		assemblies = append(assemblies, assembled)
		output, e := payloads.BuildSignedPayload(ctx, p, assembled)
		expect(t, e, nil)
		expect(t, payloads.VerifySignedPayload(ctx, p, output), nil)
		if !output.Plan().Equal(p) || output.ExpectedTxHash().Validate() != nil {
			t.Fatal("signed output lost source/transaction hash")
		}
		outputs = append(outputs, output)
		encoded, e := output.RawSignedHex()
		expect(t, e, nil)
		transactionHash, e := output.ExpectedTxHash().Hex()
		expect(t, e, nil)
		if encoded != external.Expected.RawSignedTransaction || transactionHash != external.Expected.TxHash {
			t.Fatal("actual encrypted-wallet output differs from ethers reference")
		}
		awaitApprovedClear(t, f.observer.root.Cleared())
		awaitApprovedClear(t, f.observer.seed.Cleared())
		if duplicate, e := service.SignApprovedPlan(ctx, request); e == nil || duplicate != (signingmodel.SignatureResult{}) {
			t.Fatal("completed signing gate reused")
		}
	}
	expect(t, f.runtime.WalletLocker().Lock(ctx, q.Wallet), nil)
	expect(t, f.runtime.InstanceLocker().Seal(ctx, testInstance), nil)
	for _, artifact := range artifacts {
		addr, e := a.RecoverSender(ctx, artifact.Plan(), artifact)
		expect(t, e, nil)
		if addr != from {
			t.Fatal("public recovery depends on unlocked key")
		}
	}
	for _, assembled := range assemblies {
		expect(t, assembler.Verify(ctx, assembled.Plan(), assembled), nil)
	}
	for _, output := range outputs {
		expect(t, payloads.VerifySignedPayload(ctx, output.Plan(), output), nil)
	}
	if session, e := access.BeginAddressDerivation(ctx, q.Wallet, q.Lease); e == nil || session != nil {
		t.Fatal("public signature recovery resurrected old lease")
	}
	f.runtime.cache.mu.Lock()
	borrows, inflight := f.runtime.cache.borrows, f.runtime.cache.inflight
	f.runtime.cache.mu.Unlock()
	if borrows != 0 || inflight != 0 {
		t.Fatal("signature adaptation retained secret ownership")
	}
}
