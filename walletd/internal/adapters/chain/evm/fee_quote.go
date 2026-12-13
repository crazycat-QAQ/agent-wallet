package evm

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ethereum/go-ethereum/rpc"
	"math/big"
	"strconv"
	"strings"
	"time"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rlp"
)

const baseOracle = "0x420000000000000000000000000000000000000F"
const oracleABI = `[{"type":"function","name":"getL1Fee","inputs":[{"type":"bytes"}],"outputs":[{"type":"uint256"}]},{"type":"function","name":"getOperatorFee","inputs":[{"type":"uint256"}],"outputs":[{"type":"uint256"}]}]`

type quotePermitKey struct{}
type quotePermit struct {
	method string
	params []byte
}

// Authorize exactly the internally constructed RPC parameters for one SDK call.
func (c *ReadOnlyRPCClient) quoteRead(ctx context.Context, result any, method string, args ...any) error {
	params, err := json.Marshal(args)
	if err != nil {
		return model.ErrRPCResponse
	}
	return c.checked(context.WithValue(ctx, quotePermitKey{}, quotePermit{method, params}), method, result, args...)
}

func (c *ReadOnlyRPCClient) oracleFee(ctx context.Context, codec abi.ABI, block any, method string, arg any) (model.Uint256, error) {
	data, err := codec.Pack(method, arg)
	if err != nil {
		return model.Uint256{}, model.ErrRPCResponse
	}
	call := map[string]string{"to": baseOracle, "data": hexutil.Encode(data)}
	var word hexutil.Bytes
	if err = c.quoteRead(ctx, &word, "eth_call", call, block); err != nil {
		return model.Uint256{}, err
	}
	if len(word) != 32 {
		return model.Uint256{}, model.ErrRPCResponse
	}
	return model.Uint256FromBytes([32]byte(word)), nil
}

func (c *ReadOnlyRPCClient) EstimateFees(ctx context.Context, p model.TransactionPlan, at model.BlockReference) (model.FeeQuote, error) {
	return readResult(ctx, c.settings.QueryTimeout, func(ctx context.Context) (model.FeeQuote, error) { return c.estimate(ctx, p, at, false) })
}

// QuoteConfirmedPlan prices the exact signed fields, including the unsigned
// envelope passed to the L1 oracle. It never selects new transaction fields.
func (c *ReadOnlyRPCClient) QuoteConfirmedPlan(ctx context.Context, p model.TransactionPlan, at model.BlockReference) (model.FeeQuote, error) {
	return readResult(ctx, c.settings.QueryTimeout, func(ctx context.Context) (model.FeeQuote, error) { return c.estimate(ctx, p, at, true) })
}

func (c *ReadOnlyRPCClient) estimate(ctx context.Context, p model.TransactionPlan, at model.BlockReference, fixed bool) (model.FeeQuote, error) {
	var zero model.FeeQuote
	network := c.Network()
	terms := p.Parameters().FeeContract
	if err := validateUnsignedPlanMeaning(ctx, p); err != nil {
		return zero, err
	}
	if p.Header().Binding.Selection != c.Selection() || network == (model.Network{}) || terms.Rule() != network.Rule || (terms != "" && network.Decimals != p.Parameters().Units.Native.Decimals) {
		return zero, model.ErrRPCUnsupported
	}
	tx, id, err := buildUnsignedSDK(p)
	if err != nil {
		return zero, err
	}
	req := model.BlockRequest{Tag: model.BlockByNumber, Number: at.Number}
	ctx, err = c.WithVerifiedChain(ctx)
	if err != nil {
		return zero, err
	}
	head, err := c.Header(ctx, req)
	if err != nil {
		return zero, err
	}
	if head.Reference != at || head.BaseFeePerGas.Validate() != nil {
		return zero, model.ErrRPCResponse
	}
	base, _ := asSDKUint(head.BaseFeePerGas)
	if base.Cmp(tx.GasFeeCap()) > 0 {
		return zero, model.ErrFeeBelowBase
	}
	tip, cap := tx.GasTipCap(), tx.GasFeeCap()
	if !fixed {
		var suggested *hexutil.Big
		if err = c.checked(ctx, "eth_maxPriorityFeePerGas", &suggested); err != nil {
			return zero, err
		}
		if suggested == nil {
			return zero, model.ErrRPCResponse
		}
		tip = new(big.Int).Set((*big.Int)(suggested))
		if tip.Cmp(tx.GasTipCap()) > 0 {
			tip = tx.GasTipCap()
		}
		cap = new(big.Int).Add(new(big.Int).Lsh(new(big.Int).Set(base), 1), tip)
		if cap.Cmp(tx.GasFeeCap()) > 0 {
			cap = tx.GasFeeCap()
		}
	}
	price := new(big.Int).Add(base, tip)
	if price.Cmp(cap) > 0 {
		price.Set(cap)
	}
	from, _ := p.Parameters().From.Hex()
	call := map[string]string{"from": from, "to": tx.To().Hex(), "value": hexutil.EncodeBig(tx.Value()), "data": hexutil.Encode(tx.Data()), "nonce": hexutil.EncodeUint64(tx.Nonce()), "gas": hexutil.EncodeUint64(tx.Gas()), "maxFeePerGas": hexutil.EncodeBig(cap), "maxPriorityFeePerGas": hexutil.EncodeBig(tip)}
	block := blockArg(at.Number)
	var estimate *hexutil.Uint64
	if err = c.quoteRead(ctx, &estimate, "eth_estimateGas", call, block); err != nil {
		var rejection rpc.Error
		if errors.As(err, &rejection) {
			// Diagnose a ceiling separately from a revert. A failed capped simulation
			// can never authorize a plan, even if the diagnostic call succeeds.
			delete(call, "gas")
			var needed *hexutil.Uint64
			retryErr := c.quoteRead(ctx, &needed, "eth_estimateGas", call, block)
			if retryErr == nil && needed != nil && uint64(*needed) > tx.Gas() {
				code := model.ErrPolicyGasLimit
				if fixed {
					code = model.ErrGasLimitTooLow
				}
				return zero, &model.LimitError{Code: code, Required: strconv.FormatUint(uint64(*needed), 10), Limit: strconv.FormatUint(tx.Gas(), 10)}
			}
			return zero, model.ErrGasEstimate
		}
		return zero, err
	}
	if estimate == nil || uint64(*estimate) < model.NativeTransferBaseGas || uint64(*estimate) > tx.Gas() {
		return zero, model.ErrRPCResponse
	}
	if terms == "" {
		terms = model.ExecutionCapV1
	}
	q := model.FeeQuote{OuterValue: p.Value(), ChainID: id.String(), FeeContract: terms, NativeSymbol: network.Symbol, NativeDecimals: network.Decimals, Nonce: tx.Nonce(), BlockNumber: at.Number, BlockHash: common.Hash(at.Hash).Hex()}
	q.GasLimit, err = model.NewGasLimit(uint64(*estimate))
	if err != nil {
		return zero, err
	}
	envelopeGas := uint64(*estimate)
	if fixed {
		envelopeGas = tx.Gas()
		q.GasLimit = p.Parameters().GasLimit
		if uint64(*estimate) != envelopeGas {
			q.EstimatedGas = uint64(*estimate)
		}
	}
	q.MaxFeePerGas, _ = uint256SDK(cap)
	q.MaxPriorityFeePerGas, _ = uint256SDK(tip)
	q.EffectiveGasPrice, _ = uint256SDK(price)
	q.L1DataFee = model.Uint256FromBytes([32]byte{})
	q.OperatorFee = q.L1DataFee
	if network.Rule == model.AdditiveFees {
		// The oracle takes a typed unsigned envelope (nine London fields). It
		// accounts for signature overhead itself.
		body, err := rlp.EncodeToBytes([]any{id, tx.Nonce(), tip, cap, envelopeGas, tx.To(), tx.Value(), tx.Data(), tx.AccessList()})
		if err != nil {
			return zero, err
		}
		codec, err := abi.JSON(strings.NewReader(oracleABI))
		if err != nil {
			return zero, err
		}
		q.L1DataFee, err = c.oracleFee(ctx, codec, block, "getL1Fee", append([]byte{tx.Type()}, body...))
		if err != nil {
			return zero, err
		}
		q.OperatorFee, err = c.oracleFee(ctx, codec, block, "getOperatorFee", new(big.Int).SetUint64(uint64(*estimate)))
		if err != nil {
			return zero, err
		}
	}
	head, err = c.Header(ctx, req)
	if err != nil {
		return zero, err
	}
	if head.Reference != at {
		return zero, model.ErrRPCResponse
	}
	q.QuotedAtMS = uint64(time.Now().UnixMilli())
	if err = q.Complete(); err != nil {
		return zero, err
	}
	return q, nil
}

// Price the receipt's actual gas at the canonical inclusion block, including
// network upgrades to the oracle formula. Missing historical state stays unknown.
func (c *ReadOnlyRPCClient) paidOperatorFee(ctx context.Context, hash common.Hash, used uint64) (model.Uint256, error) {
	codec, err := abi.JSON(strings.NewReader(oracleABI))
	if err != nil {
		return model.Uint256{}, err
	}
	block := map[string]any{"blockHash": hash.Hex(), "requireCanonical": true}
	return c.oracleFee(ctx, codec, block, "getOperatorFee", new(big.Int).SetUint64(used))
}
