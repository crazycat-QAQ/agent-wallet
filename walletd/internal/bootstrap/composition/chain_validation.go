package composition

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	chainapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/chain"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

// Internal validation only; no API registration, network configuration,
// transaction backend or CanSign capability is enabled by these factories.
func newEVMIntentValidator() evmports.IntentValidator { return evmadapter.Validator{} }

func newChainValidationCatalog() (*chainapp.Catalog, error) {
	return chainapp.NewCatalog(evmadapter.Validator{})
}

// No Prepare/Confirm, network access, transaction builder or signing grant.
func newEVMPlanCodec() (evmports.PlanCodec, error) { return canonicalcbor.NewEVMPlanCodec() }

// Public conversion only; address records/path allocation belong to step 5.
func newEVMPublicKeyAddressCodec() evmports.PublicKeyAddressCodec {
	return evmadapter.PublicKeyAddressCodec{}
}

// Public native-transfer semantics only; nonce/network/authorization and actual
// transaction signing remain owned by their later business workflows.
func newEVMNativeTransferCodec() evmports.NativeTransferCodec {
	return evmadapter.NativeTransferCodec{}
}

// Fixed public semantic components, no API/authorization/signing registration.
func newEVMERC20TransferCodec() evmports.ERC20TransferCodec { return evmadapter.ERC20TransferCodec{} }
func newEVMTrustedContractCallCodec() evmports.TrustedContractCallCodec {
	return evmadapter.TrustedContractCallCodec{}
}

// Fixed Type-2 public construction/digest only; no sign/submit/API capability.
func newEVMEIP1559UnsignedCodec() evmports.EIP1559UnsignedCodec {
	return evmadapter.EIP1559UnsignedCodec{}
}

// Public adaptation/recovery only; no signing service or API is enabled.
func newEVMSignatureAdapter() (evmports.SignatureAdapter, error) {
	plans, e := newEVMPlanCodec()
	if e != nil {
		return nil, e
	}
	return evmadapter.NewSignatureAdapter(plans, localhd.Secp256k1Signer{})
}

// Internal assembly and full verification; no API/SignedPayload/TxHash output.
func newEVMSignatureAssembler() (evmports.SignatureAssembler, error) {
	signatures, e := newEVMSignatureAdapter()
	if e != nil {
		return nil, e
	}
	return evmadapter.NewSignatureAssembler(signatures)
}

// Owned bytes/hash output only; delivery authorization/API remain separate.
func newEVMSignedPayloadCodec() (evmports.SignedPayloadCodec, error) {
	assembler, e := newEVMSignatureAssembler()
	if e != nil {
		return nil, e
	}
	return evmadapter.NewSignedPayloadCodec(assembler)
}
