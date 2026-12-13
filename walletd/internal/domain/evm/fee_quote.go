package evm

import (
	"encoding/hex"
	"math/big"
	"strings"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// FeeQuote is one node's observation; all monetary amounts are native base units.
type FeeQuote struct {
	EstimatedGas          uint64      `json:"estimated_gas,omitempty,string"`
	OuterValue            Uint256     `json:"outer_value"`
	EstimatedNativeOutlay Uint256     `json:"estimated_native_outlay"`
	ChainID               string      `json:"chain_id"`
	FeeContract           FeeContract `json:"fee_contract"`
	NativeSymbol          string      `json:"native_symbol"`
	NativeDecimals        uint8       `json:"native_decimals"`
	Nonce                 uint64      `json:"nonce,string"`
	BlockNumber           uint64      `json:"block_number,string"`
	BlockHash             string      `json:"block_hash"`
	QuotedAtMS            uint64      `json:"quoted_at_ms,string"`
	GasLimit              GasLimit    `json:"gas_limit"`
	MaxFeePerGas          Uint256     `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas  Uint256     `json:"max_priority_fee_per_gas"`
	EffectiveGasPrice     Uint256     `json:"estimated_effective_gas_price"`
	ExecutionFee          Uint256     `json:"execution_fee"`
	L1DataFee             Uint256     `json:"l1_data_fee"`
	OperatorFee           Uint256     `json:"operator_fee"`
	TotalFee              Uint256     `json:"total_fee"`
}

func (q FeeQuote) ExpiresAt() time.Time {
	return time.UnixMilli(int64(q.QuotedAtMS)).UTC().Add(5 * time.Minute)
}

// Complete sums only explicitly present components, including proven zeroes.
func (q *FeeQuote) Complete() error {
	if q.OuterValue.Validate() != nil || q.EffectiveGasPrice.Validate() != nil || q.L1DataFee.Validate() != nil || q.OperatorFee.Validate() != nil {
		return core.ErrInvalidArgument
	}
	gas, err := q.GasLimit.Uint64()
	if err != nil {
		return err
	}
	if q.EstimatedGas != 0 {
		if q.EstimatedGas < NativeTransferBaseGas || q.EstimatedGas >= gas {
			return core.ErrInvalidArgument
		}
		gas = q.EstimatedGas
	}
	cost := new(big.Int).Mul(new(big.Int).SetUint64(gas), new(big.Int).SetBytes(q.EffectiveGasPrice.value[:]))
	q.ExecutionFee, err = ParseUint256(cost.String())
	if err != nil {
		return err
	}
	cost.Add(cost, new(big.Int).SetBytes(q.L1DataFee.value[:]))
	cost.Add(cost, new(big.Int).SetBytes(q.OperatorFee.value[:]))
	q.TotalFee, err = ParseUint256(cost.String())
	if err != nil {
		return err
	}
	cost.Add(cost, new(big.Int).SetBytes(q.OuterValue.value[:]))
	q.EstimatedNativeOutlay, err = ParseUint256(cost.String())
	return err
}

// ValidateFor verifies the persisted business quote against the selected
// transaction. Zero observations are reserved for old plans.
func (q FeeQuote) ValidateFor(p EIP1559Parameters, chainID string, value Uint256) error {
	if q == (FeeQuote{}) {
		return nil
	}
	expected := p.FeeContract
	if expected == "" {
		expected = ExecutionCapV1
	}
	n, err := p.Nonce.Uint64()
	if err != nil || q.Nonce != n || q.ChainID != chainID || q.OuterValue != value || q.FeeContract != expected || !core.ValidToken(q.NativeSymbol, 16) || (p.FeeContract != "" && q.NativeDecimals != p.Units.Native.Decimals) || q.GasLimit != p.GasLimit || q.MaxFeePerGas != p.MaxFeePerGas || q.MaxPriorityFeePerGas != p.MaxPriorityFeePerGas || amountGreater(q.EffectiveGasPrice, q.MaxFeePerGas) || q.QuotedAtMS == 0 || q.QuotedAtMS > core.MaxVersion {
		return core.ErrScopeMismatch
	}
	if len(q.BlockHash) != 66 || !strings.HasPrefix(q.BlockHash, "0x") || strings.ToLower(q.BlockHash) != q.BlockHash {
		return core.ErrInvalidArgument
	}
	hash, err := hex.DecodeString(q.BlockHash[2:])
	if err != nil || [32]byte(hash) == ([32]byte{}) {
		return core.ErrInvalidArgument
	}
	if q.FeeContract.Rule() != AdditiveFees && (!q.L1DataFee.IsZero() || !q.OperatorFee.IsZero()) {
		return core.ErrInvalidArgument
	}
	check := q
	if err := check.Complete(); err != nil || check.TotalFee != q.TotalFee || check.ExecutionFee != q.ExecutionFee || check.EstimatedNativeOutlay != q.EstimatedNativeOutlay {
		return core.ErrInvalidArgument
	}
	return nil
}

// PaidFees contains the three independently evidenced native-currency charges.
type PaidFees struct{ Execution, L1Data, Operator Uint256 }

func (f PaidFees) Total() (Uint256, error) {
	total := new(big.Int)
	for _, part := range []Uint256{f.Execution, f.L1Data, f.Operator} {
		if err := part.Validate(); err != nil {
			return Uint256{}, err
		}
		total.Add(total, new(big.Int).SetBytes(part.value[:]))
	}
	return ParseUint256(total.String())
}
