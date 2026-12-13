package evm

import (
	"math/big"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// These are caller ceilings. Actual gas/fees, intrinsic gas and RPC/network
// limits are checked when preparing the final Plan, not inferred here.
type EIP1559FeeBounds struct {
	MaxGasLimit          GasLimit
	MaxFeePerGas         Uint256
	MaxPriorityFeePerGas Uint256
}

func (f EIP1559FeeBounds) Validate() error {
	_, err := f.MaxNativeFee()
	return err
}

func (f EIP1559FeeBounds) MaxNativeFee() (Uint256, error) {
	if f.MaxGasLimit.Validate() != nil || f.MaxFeePerGas.Validate() != nil || f.MaxPriorityFeePerGas.Validate() != nil {
		return Uint256{}, domaincore.ErrInvalidArgument
	}
	fee := new(big.Int).SetBytes(f.MaxFeePerGas.value[:])
	priority := new(big.Int).SetBytes(f.MaxPriorityFeePerGas.value[:])
	if priority.Cmp(fee) > 0 {
		return Uint256{}, domaincore.ErrInvalidArgument
	}
	total := new(big.Int).Mul(fee, new(big.Int).SetUint64(f.MaxGasLimit.value))
	if total.BitLen() > 256 {
		return Uint256{}, domaincore.ErrInvalidArgument
	}
	var value [32]byte
	total.FillBytes(value[:])
	return Uint256FromBytes(value), nil
}

func validateNativeOutlay(value Uint256, fees EIP1559FeeBounds) error {
	if value.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	maximumFee, err := fees.MaxNativeFee()
	if err != nil {
		return err
	}
	total := new(big.Int).Add(new(big.Int).SetBytes(value.value[:]), new(big.Int).SetBytes(maximumFee.value[:]))
	if total.BitLen() > 256 {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Intersect applies server and signed Agent ceilings to a new dynamic quote.
func (f EIP1559FeeBounds) Intersect(other EIP1559FeeBounds) EIP1559FeeBounds {
	a, _ := f.MaxGasLimit.Uint64()
	b, _ := other.MaxGasLimit.Uint64()
	if a > b {
		f.MaxGasLimit = other.MaxGasLimit
	}
	if amountGreater(f.MaxFeePerGas, other.MaxFeePerGas) {
		f.MaxFeePerGas = other.MaxFeePerGas
	}
	if amountGreater(f.MaxPriorityFeePerGas, other.MaxPriorityFeePerGas) {
		f.MaxPriorityFeePerGas = other.MaxPriorityFeePerGas
	}
	return f
}
