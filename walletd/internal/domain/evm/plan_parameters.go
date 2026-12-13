package evm

import (
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainwallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

const PlanVersion = uint32(1)
const ParserVersion = uint32(1)
const EIP1559TransactionType = uint64(2)

type PlanHeader struct {
	Binding       domainchain.PlanBinding
	PlanVersion   uint32
	ParserVersion uint32
}

func (h PlanHeader) Validate() error {
	if h.Binding.Validate() != nil || ValidateSelection(h.Binding.Selection) != nil || h.PlanVersion != PlanVersion || h.ParserVersion != ParserVersion || h.Binding.DerivationScheme != DerivationScheme {
		return domaincore.ErrInvalidArgument
	}
	path, err := domainwallet.ParseDerivationPath(h.Binding.DerivationPath)
	if err != nil || path.IsRoot() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Nonce explicitly distinguishes missing from nonce zero. Transaction nonces
// must be < 2^64-1 (EIP-2681); this does not allocate/check an account nonce.
type Nonce struct {
	value uint64
	set   bool
}

func NewNonce(value uint64) (Nonce, error) {
	if value == ^uint64(0) {
		return Nonce{}, domaincore.ErrInvalidArgument
	}
	return Nonce{value: value, set: true}, nil
}
func (n Nonce) Validate() error {
	if !n.set || n.value == ^uint64(0) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}
func (n Nonce) Uint64() (uint64, error) { return n.value, n.Validate() }

// Nonce belongs to the explicit Plan codec; reject implicit empty-object JSON
// and stale reuse, rather than defining another external wire representation.
func (Nonce) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrInvalidMessageEncoding }
func (n *Nonce) UnmarshalJSON([]byte) error {
	if n != nil {
		*n = Nonce{}
	}
	return domaincore.ErrInvalidMessageEncoding
}

// Exact chosen parameters, not the Intent's ceilings. No nonce allocation,
// gas estimation, network/base-fee check or key/address resolution occurs here.
type EIP1559Parameters struct {
	Quote                FeeQuote    `json:",omitzero"`
	Units                AssetUnits  `json:",omitzero"`
	FeeContract          FeeContract `json:",omitempty"`
	From                 Address
	Nonce                Nonce
	GasLimit             GasLimit
	MaxFeePerGas         Uint256
	MaxPriorityFeePerGas Uint256
}

func (p EIP1559Parameters) Validate() error {
	if p.FeeContract.Rule() == "" || p.From.Validate() != nil || p.Nonce.Validate() != nil || p.fees().Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}
func (p EIP1559Parameters) fees() EIP1559FeeBounds {
	return EIP1559FeeBounds{MaxGasLimit: p.GasLimit, MaxFeePerGas: p.MaxFeePerGas, MaxPriorityFeePerGas: p.MaxPriorityFeePerGas}
}
