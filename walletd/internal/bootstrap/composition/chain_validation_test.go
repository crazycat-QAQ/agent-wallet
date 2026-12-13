package composition

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	domainaddress "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	domainsigning "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
)

func TestFixedChainValidationCompositionAndThreeIntentFlow(t *testing.T) {
	ctx := context.Background()
	catalog, err := newChainValidationCatalog()
	if err != nil {
		t.Fatal(err)
	}
	selection := domainchain.Selection{Chain: domainchain.Ref{Namespace: domainevm.Namespace, Reference: "1"}, Profile: domainevm.Descriptor().Ref}
	profile, err := catalog.Resolve(ctx, selection)
	if err != nil {
		t.Fatal(err)
	}
	if profile.CheckKeyCompatibility(ctx, localhd.KeyCapabilities(), domainchain.DerivationRequest{Scheme: domainevm.DerivationScheme, Path: "m/44'/60'/0'/0/0"}) != nil {
		t.Fatal("fixed LocalHD profile mismatch")
	}
	validator := newEVMIntentValidator()
	to, err := validator.ParseAddress(ctx, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
	if err != nil {
		t.Fatal(err)
	}
	amount, _ := domainevm.ParseUint256("1000000")
	zero, _ := domainevm.ParseUint256("0")
	gas, _ := domainevm.NewGasLimit(100000)
	fee, _ := domainevm.ParseUint256("2000000000")
	fees := domainevm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: zero}
	scope := domainevm.IntentScope{Selection: selection, From: domainaddress.Ref{Wallet: domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"}, AddressID: "address-1"}}
	native, err := domainevm.NewEVMNativeTransferIntent(domainevm.NativeTransferFields{Scope: scope, To: to, Amount: amount, Fees: fees})
	if err != nil || validator.ValidateNative(ctx, native) != nil {
		t.Fatal("native validation flow failed", err)
	}
	token, err := domainevm.NewERC20TransferIntent(domainevm.ERC20TransferFields{Scope: scope, TokenContract: to, To: to, Amount: amount, Fees: fees})
	if err != nil || validator.ValidateERC20(ctx, token) != nil {
		t.Fatal("token validation flow failed", err)
	}
	data, _ := domainevm.ParseCalldata("0x095ea7b3") // arbitrary trusted method bytes; no ABI or permission claim.
	call, err := domainevm.NewEVMTrustedContractCallIntent(domainevm.TrustedContractCallFields{Scope: scope, ContractAddress: to, NativeValue: zero, Calldata: data, Fees: fees})
	if err != nil || validator.ValidateTrustedContractCall(ctx, call) != nil {
		t.Fatal("trusted validation flow failed", err)
	}
	selection.Chain.Namespace = "example"
	if p, err := catalog.Resolve(ctx, selection); err != domaincore.ErrNotFound || p != nil {
		t.Fatal("composition installed an unsupported namespace")
	}
	selection.Chain.Namespace = domainevm.Namespace
	selection.Profile.RulesVersion++
	if p, err := catalog.Resolve(ctx, selection); err != domaincore.ErrNotFound || p != nil {
		t.Fatal("composition guessed version")
	}
}

func TestFixedEVMPlanCodecCompositionOnlyCommitsPublicPlans(t *testing.T) {
	codec, err := newEVMPlanCodec()
	if err != nil {
		t.Fatal(err)
	}
	amount, _ := domainevm.ParseUint256("1")
	zero, _ := domainevm.ParseUint256("0")
	nonce, _ := domainevm.NewNonce(0)
	gas, _ := domainevm.NewGasLimit(21000)
	header := domainevm.PlanHeader{PlanVersion: 1, ParserVersion: 1, Binding: domainchain.PlanBinding{
		Selection: domainchain.Selection{Chain: domainchain.Ref{Namespace: "eip155", Reference: "1"}, Profile: domainevm.Descriptor().Ref},
		Wallet:    domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"}, AddressID: "address-1", KeyRef: "key-1", BackendID: "local-hd/secp256k1/v1",
		DerivationScheme: domainevm.DerivationScheme, DerivationPath: "m/1", RootIdentityHash: [32]byte{1},
	}}
	params := domainevm.EIP1559Parameters{From: domainevm.NewAddress([20]byte{1}), Nonce: nonce, GasLimit: gas, MaxFeePerGas: zero, MaxPriorityFeePerGas: zero}
	plan, err := domainevm.NewNativeTransferPlan(header, params, domainevm.NativeTransferPlanFields{To: domainevm.NewAddress([20]byte{2}), Amount: amount})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := codec.EncodePlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := codec.DecodePlan(encoded)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := codec.HashPlan(plan)
	b, _ := codec.HashPlan(decoded)
	if a != b || a == (domainchain.PlanHash{}) {
		t.Fatal("fixed plan codec drifted")
	}
}

func TestFixedEVMPublicKeyAddressComposition(t *testing.T) {
	codec := newEVMPublicKeyAddressCodec()
	public, err := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	if err != nil {
		t.Fatal(err)
	}
	address, err := codec.FromPublicKey(context.Background(), public)
	text, _ := address.Hex()
	if err != nil || text != "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf" {
		t.Fatal("fixed public address mapping changed", err)
	}
	if got, err := codec.FromPublicKey(context.Background(), public[1:]); err != domaincore.ErrInvalidArgument || got != (domainevm.Address{}) {
		t.Fatal("composition accepted raw x-only key")
	}
}

func TestAddressDerivationFactoryRequiresExistingRuntime(t *testing.T) {
	if service, err := newAddressDerivation(nil); service != nil || err != domaincore.ErrInvalidArgument {
		t.Fatal("address factory created an independent runtime")
	}
}

func TestFixedNativeTransferCodecOnlyAcceptsItsOperation(t *testing.T) {
	codec := newEVMNativeTransferCodec()
	if codec == nil {
		t.Fatal("missing fixed native semantics")
	}
	if plan, err := codec.Canonicalize(context.Background(), domainevm.NativeTransferPreparation{}); err == nil || plan.ValidateStructure() == nil {
		t.Fatal("factory produced a plan without trusted source")
	}
	if decoded, err := codec.Decode(context.Background(), domainevm.TransactionPlan{}); err == nil || decoded.Validate() == nil {
		t.Fatal("factory decoded an absent plan")
	}
}

func TestFixedContractCodecsRejectMissingTrustedPreparations(t *testing.T) {
	token := newEVMERC20TransferCodec()
	call := newEVMTrustedContractCallCodec()
	if token == nil || call == nil {
		t.Fatal("missing fixed contract codecs")
	}
	if p, e := token.Canonicalize(context.Background(), domainevm.ERC20TransferPreparation{}); e == nil || p.ValidateStructure() == nil {
		t.Fatal("token factory approved missing source")
	}
	if d, e := token.Decode(context.Background(), domainevm.TransactionPlan{}); e == nil || d.Validate() == nil {
		t.Fatal("token factory decoded missing plan")
	}
	if p, e := call.Canonicalize(context.Background(), domainevm.TrustedContractCallPreparation{}); e == nil || p.ValidateStructure() == nil {
		t.Fatal("call factory approved missing source")
	}
	if d, e := call.Decode(context.Background(), domainevm.TransactionPlan{}); e == nil || d.Validate() == nil {
		t.Fatal("call factory decoded missing plan")
	}
}

func TestFixedUnsignedCodecRejectsAbsentPlanAndArtifact(t *testing.T) {
	codec := newEVMEIP1559UnsignedCodec()
	if codec == nil {
		t.Fatal("missing fixed unsigned codec")
	}
	if u, e := codec.BuildUnsigned(context.Background(), domainevm.TransactionPlan{}); e == nil || u.Validate() == nil {
		t.Fatal("factory built an absent plan")
	}
	if d, e := codec.BuildSigningDigest(context.Background(), domainevm.TransactionPlan{}); e == nil || d.Validate() == nil {
		t.Fatal("factory hashed an absent plan")
	}
	if codec.VerifyUnsigned(context.Background(), domainevm.TransactionPlan{}, domainevm.UnsignedTransaction{}) == nil {
		t.Fatal("factory verified absent artifact")
	}
}

func TestFixedEVMSignatureAdapterRejectsAbsentPlanAndResult(t *testing.T) {
	a, e := newEVMSignatureAdapter()
	if e != nil || a == nil {
		t.Fatal("missing fixed signature adapter", e)
	}
	if got, e := a.AdaptSignature(context.Background(), domainevm.TransactionPlan{}, domainsigning.SignatureResult{}); e == nil || got.Validate() == nil {
		t.Fatal("composition adapted an absent signature")
	}
	if addr, e := a.RecoverSender(context.Background(), domainevm.TransactionPlan{}, domainevm.TransactionSignature{}); e == nil || addr != (domainevm.Address{}) {
		t.Fatal("composition recovered an absent sender")
	}
}

func TestFixedEVMSignatureAssemblerRejectsMissingArtifacts(t *testing.T) {
	a, e := newEVMSignatureAssembler()
	if e != nil || a == nil {
		t.Fatal("missing fixed assembler", e)
	}
	if got, e := a.Assemble(context.Background(), domainevm.TransactionPlan{}, domainevm.TransactionSignature{}); e == nil || got.Validate() == nil {
		t.Fatal("factory assembled missing plan/signature")
	}
	if a.Verify(context.Background(), domainevm.TransactionPlan{}, domainevm.AssembledTransaction{}) == nil {
		t.Fatal("factory verified missing assembled transaction")
	}
}

func TestFixedEVMSignedPayloadCodecRejectsMissingArtifacts(t *testing.T) {
	c, e := newEVMSignedPayloadCodec()
	if e != nil || c == nil {
		t.Fatal("missing fixed output codec", e)
	}
	if got, e := c.BuildSignedPayload(context.Background(), domainevm.TransactionPlan{}, domainevm.AssembledTransaction{}); e == nil || got.Validate() == nil {
		t.Fatal("factory emitted missing signed payload")
	}
	if c.VerifySignedPayload(context.Background(), domainevm.TransactionPlan{}, domainevm.SignedPayload{}) == nil {
		t.Fatal("factory verified missing payload")
	}
}
