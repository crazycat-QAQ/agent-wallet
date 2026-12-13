package canonicalcbor

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Plan fields supply chain, terms, unit precision, nonce and signed gas caps.
// Store observations only. Component arithmetic is revalidated on every read.
type feeQuoteDTO struct {
	EstimatedGas uint64 `cbor:"9,keyasint,omitempty"`
	Decimals     uint8  `cbor:"8,keyasint"`
	Block        uint64 `cbor:"1,keyasint"`
	Hash         string `cbor:"2,keyasint"`
	TimeMS       uint64 `cbor:"3,keyasint"`
	Symbol       string `cbor:"4,keyasint"`
	Price        []byte `cbor:"5,keyasint"`
	L1           []byte `cbor:"6,keyasint"`
	Operator     []byte `cbor:"7,keyasint"`
}

func quoteWire(q evm.FeeQuote) *feeQuoteDTO {
	if q == (evm.FeeQuote{}) {
		return nil
	}
	price, _ := q.EffectiveGasPrice.Bytes32()
	l1, _ := q.L1DataFee.Bytes32()
	op, _ := q.OperatorFee.Bytes32()
	return &feeQuoteDTO{EstimatedGas: q.EstimatedGas, Block: q.BlockNumber, Hash: q.BlockHash, TimeMS: q.QuotedAtMS, Symbol: q.NativeSymbol, Decimals: q.NativeDecimals, Price: price[:], L1: l1[:], Operator: op[:]}
}
func (d feeQuoteDTO) value(p evm.EIP1559Parameters, chain string, value evm.Uint256) (evm.FeeQuote, error) {
	n, _ := p.Nonce.Uint64()
	q := evm.FeeQuote{EstimatedGas: d.EstimatedGas, OuterValue: value, ChainID: chain, FeeContract: p.FeeContract, Nonce: n, NativeDecimals: d.Decimals, GasLimit: p.GasLimit, MaxFeePerGas: p.MaxFeePerGas, MaxPriorityFeePerGas: p.MaxPriorityFeePerGas, NativeSymbol: d.Symbol, BlockNumber: d.Block, BlockHash: d.Hash, QuotedAtMS: d.TimeMS}
	if p.FeeContract == "" {
		q.FeeContract = evm.ExecutionCapV1
	}
	var err error
	if q.EffectiveGasPrice, err = planUint256(d.Price); err != nil {
		return evm.FeeQuote{}, err
	}
	if q.L1DataFee, err = planUint256(d.L1); err != nil {
		return evm.FeeQuote{}, err
	}
	if q.OperatorFee, err = planUint256(d.Operator); err != nil {
		return evm.FeeQuote{}, err
	}
	if err = q.Complete(); err != nil {
		return evm.FeeQuote{}, err
	}
	return q, q.ValidateFor(p, chain, value)
}
