package evm

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
)

var _ ports.ReadOnlyRPC = (*ReadOnlyRPCClient)(nil)

type ReadOnlyRPCClient struct {
	settings  domain.RPCSettings
	rpc       *rpc.Client
	transport *readTransport
	chainID   *big.Int
}

// Construction is offline. Every read operation verifies its endpoint; Close is
// owned by composition/lifecycle, not a transaction request or public RPC port.
func NewReadOnlyRPC(ctx context.Context, s domain.RPCSettings) (*ReadOnlyRPCClient, error) {
	if err := validContext(ctx); err != nil {
		return nil, err
	}
	if s.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	httpClient, transport := newReadHTTP(s)
	c, err := rpc.DialOptions(ctx, s.Endpoint, rpc.WithHTTPClient(httpClient))
	if err != nil {
		return nil, domain.ErrRPCUnavailable
	}
	if err = validContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	id, _ := new(big.Int).SetString(s.Selection.Chain.Reference, 10)
	return &ReadOnlyRPCClient{settings: s, rpc: c, transport: transport, chainID: id}, nil
}
func (c *ReadOnlyRPCClient) Close() {
	if c != nil {
		c.rpc.Close()
		c.transport.base.CloseIdleConnections()
	}
}
func (c *ReadOnlyRPCClient) Network() domain.Network    { return c.settings.Network }
func (c *ReadOnlyRPCClient) Selection() chain.Selection { return c.settings.Selection }

func readResult[T any](ctx context.Context, timeout time.Duration, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if err := validContext(ctx); err != nil {
		return zero, err
	}
	child, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := fn(child)
	// SDK success and cancellation can become ready together. Never publish then.
	if e := validContext(ctx); e != nil {
		return zero, e
	}
	if child.Err() != nil {
		return zero, domain.ErrRPCUnavailable
	}
	if err != nil {
		var limit *domain.LimitError
		if errors.As(err, &limit) {
			return zero, limit
		}
		for _, code := range []domain.ReadError{domain.ErrGasEstimate, domain.ErrFeeBelowBase, domain.ErrRPCDNS, domain.ErrRPCTLS, domain.ErrRPCUnavailable, domain.ErrRPCResponse, domain.ErrRPCChain, domain.ErrRPCLimit, domain.ErrRPCUnsupported} {
			if errors.Is(err, code) {
				return zero, code
			}
		}
		return zero, domain.ErrRPCUnavailable
	}
	return out, nil
}

func (c *ReadOnlyRPCClient) chain(ctx context.Context) (domain.Uint256, error) {
	var result *hexutil.Big
	if err := c.rpc.CallContext(ctx, &result, "eth_chainId"); err != nil {
		return domain.Uint256{}, err
	}
	if result == nil {
		return domain.Uint256{}, domain.ErrRPCResponse
	}
	id := (*big.Int)(result)
	if id.Cmp(c.chainID) != 0 {
		return domain.Uint256{}, domain.ErrRPCChain
	}
	return uint256SDK(id)
}
func (c *ReadOnlyRPCClient) ChainID(ctx context.Context) (domain.Uint256, error) {
	return readResult(ctx, c.settings.RequestTimeout, c.chain)
}

type verifiedEndpointKey struct{}

// WithVerifiedChain binds a chain check to this fixed endpoint for one operation.
func (c *ReadOnlyRPCClient) WithVerifiedChain(ctx context.Context) (context.Context, error) {
	if err := validContext(ctx); err != nil {
		return nil, err
	}
	if ctx.Value(verifiedEndpointKey{}) == c {
		return ctx, nil
	}
	if _, err := c.ChainID(ctx); err != nil {
		return nil, err
	}
	return context.WithValue(ctx, verifiedEndpointKey{}, c), nil
}

func (c *ReadOnlyRPCClient) checked(ctx context.Context, method string, result any, args ...any) error {
	if ctx.Value(verifiedEndpointKey{}) != c {
		if _, err := c.chain(ctx); err != nil {
			return err
		}
	}
	if err := validContext(ctx); err != nil {
		return err
	}
	if err := c.rpc.CallContext(ctx, result, method, args...); err != nil {
		return err
	}
	return validContext(ctx)
}
func blockArg(n uint64) string { return hexutil.EncodeUint64(n) }
func uint256SDK(n *big.Int) (domain.Uint256, error) {
	if n == nil || n.Sign() < 0 || n.BitLen() > 256 {
		return domain.Uint256{}, domain.ErrRPCResponse
	}
	var b [32]byte
	n.FillBytes(b[:])
	return domain.Uint256FromBytes(b), nil
}
func addressSDK(a common.Address) domain.Address   { return domain.NewAddress([20]byte(a)) }
func hashSDK(h common.Hash) domain.TransactionHash { return domain.NewTransactionHash([32]byte(h)) }

func decodeHeader(raw json.RawMessage) (domain.BlockHeader, error) {
	var h *types.Header
	var meta struct {
		Hash *common.Hash `json:"hash"`
	}
	if json.Unmarshal(raw, &h) != nil || h == nil || json.Unmarshal(raw, &meta) != nil || meta.Hash == nil || h.Number == nil || !h.Number.IsUint64() || h.Hash() != *meta.Hash || *meta.Hash == (common.Hash{}) {
		return domain.BlockHeader{}, domain.ErrRPCResponse
	}
	var base domain.Uint256
	if h.BaseFee != nil {
		var err error
		base, err = uint256SDK(h.BaseFee)
		if err != nil {
			return domain.BlockHeader{}, err
		}
	}
	return domain.BlockHeader{Reference: domain.BlockReference{Number: h.Number.Uint64(), Hash: [32]byte(h.Hash())}, ParentHash: [32]byte(h.ParentHash), BaseFeePerGas: base}, nil
}
func (c *ReadOnlyRPCClient) Header(ctx context.Context, request domain.BlockRequest) (domain.BlockHeader, error) {
	if request.Validate() != nil {
		return domain.BlockHeader{}, core.ErrInvalidArgument
	}
	return readResult(ctx, c.settings.RequestTimeout, func(ctx context.Context) (domain.BlockHeader, error) {
		arg := string(request.Tag)
		if request.Tag == domain.BlockByNumber {
			arg = blockArg(request.Number)
		}
		var raw json.RawMessage
		if err := c.checked(ctx, "eth_getBlockByNumber", &raw, arg, false); err != nil {
			return domain.BlockHeader{}, err
		}
		h, err := decodeHeader(raw)
		if err == nil && request.Tag == domain.BlockByNumber && h.Reference.Number != request.Number {
			err = domain.ErrRPCResponse
		}
		return h, err
	})
}
func (c *ReadOnlyRPCClient) Account(ctx context.Context, a domain.Address, number uint64) (domain.AccountState, error) {
	b, err := a.Bytes20()
	if err != nil {
		return domain.AccountState{}, core.ErrInvalidArgument
	}
	return readResult(ctx, c.settings.RequestTimeout, func(ctx context.Context) (domain.AccountState, error) {
		ctx, err := c.WithVerifiedChain(ctx)
		if err != nil {
			return domain.AccountState{}, err
		}
		// Pin the confirmed reads to a block and recheck its canonical hash.
		h, err := c.Header(ctx, domain.BlockRequest{Tag: domain.BlockByNumber, Number: number})
		if err != nil {
			return domain.AccountState{}, err
		}
		var nonce, pending *hexutil.Uint64
		var balance *hexutil.Big
		for _, call := range []struct {
			method string
			out    any
			tag    string
		}{
			{"eth_getTransactionCount", &nonce, blockArg(number)}, {"eth_getTransactionCount", &pending, "pending"}, {"eth_getBalance", &balance, blockArg(number)},
		} {
			if err = c.checked(ctx, call.method, call.out, common.Address(b), call.tag); err != nil {
				return domain.AccountState{}, err
			}
		}
		if nonce == nil || pending == nil || balance == nil {
			return domain.AccountState{}, domain.ErrRPCResponse
		}
		value, err := uint256SDK((*big.Int)(balance))
		if err != nil {
			return domain.AccountState{}, err
		}
		after, err := c.Header(ctx, domain.BlockRequest{Tag: domain.BlockByNumber, Number: number})
		if err != nil {
			return domain.AccountState{}, err
		}
		if after.Reference != h.Reference {
			return domain.AccountState{}, domain.ErrRPCResponse
		}
		return domain.AccountState{At: h.Reference, ConfirmedNonce: uint64(*nonce), PendingNonce: uint64(*pending), Balance: value}, nil
	})
}

func (c *ReadOnlyRPCClient) locator(tx *types.Transaction) (domain.TransactionLocator, error) {
	if tx == nil {
		return domain.TransactionLocator{}, domain.ErrRPCResponse
	}
	if tx.Protected() && tx.ChainId().Cmp(c.chainID) != 0 {
		return domain.TransactionLocator{}, domain.ErrRPCChain
	}
	// Read-only observation recognizes legacy/other types. Product signing still
	// uses the explicit London/Type-2 path; no inferred signing fork is introduced.
	from, err := types.Sender(types.LatestSignerForChainID(c.chainID), tx)
	if err != nil {
		return domain.TransactionLocator{}, domain.ErrRPCResponse
	}
	return domain.TransactionLocator{Hash: hashSDK(tx.Hash()), Sender: addressSDK(from), Nonce: tx.Nonce(), Type: uint64(tx.Type())}, nil
}
func (c *ReadOnlyRPCClient) Block(ctx context.Context, number uint64) (domain.ObservedBlock, error) {
	return readResult(ctx, c.settings.RequestTimeout, func(ctx context.Context) (domain.ObservedBlock, error) {
		var raw json.RawMessage
		if err := c.checked(ctx, "eth_getBlockByNumber", &raw, blockArg(number), true); err != nil {
			return domain.ObservedBlock{}, err
		}
		h, err := decodeHeader(raw)
		if err != nil {
			return domain.ObservedBlock{}, err
		}
		if h.Reference.Number != number {
			return domain.ObservedBlock{}, domain.ErrRPCResponse
		}
		var body struct {
			Transactions []json.RawMessage `json:"transactions"`
		}
		if json.Unmarshal(raw, &body) != nil || body.Transactions == nil {
			return domain.ObservedBlock{}, domain.ErrRPCResponse
		}
		if uint64(len(body.Transactions)) > c.settings.MaxBlockTransactions {
			return domain.ObservedBlock{}, domain.ErrRPCLimit
		}
		out := domain.ObservedBlock{Header: h, Transactions: make([]domain.TransactionLocator, 0, len(body.Transactions))}
		seen := make(map[domain.TransactionHash]bool, len(body.Transactions))
		for index, rawTx := range body.Transactions {
			if err := validContext(ctx); err != nil {
				return domain.ObservedBlock{}, err
			}
			loc, err := c.blockLocator(rawTx, h.Reference, uint64(index))
			if err != nil {
				return domain.ObservedBlock{}, err
			}
			if seen[loc.Hash] {
				return domain.ObservedBlock{}, domain.ErrRPCResponse
			}
			seen[loc.Hash] = true
			out.Transactions = append(out.Transactions, loc)
		}
		return out, nil
	})
}

// Non-Ethereum system envelopes may share a block with the approved payment.
// Their RPC metadata can locate a conflicting nonce, never prove a signed spend.
func (c *ReadOnlyRPCClient) blockLocator(raw json.RawMessage, block domain.BlockReference, index uint64) (domain.TransactionLocator, error) {
	var zero domain.TransactionLocator
	var meta struct {
		Type                                 *hexutil.Uint64
		Hash                                 *common.Hash
		From                                 *common.Address
		Nonce, BlockNumber, TransactionIndex *hexutil.Uint64
		BlockHash                            *common.Hash
	}
	if json.Unmarshal(raw, &meta) != nil || meta.Hash == nil || *meta.Hash == (common.Hash{}) {
		return zero, domain.ErrRPCResponse
	}
	if meta.Type != nil {
		kind := uint64(*meta.Type)
		if (c.Network().Rule == domain.AdditiveFees && kind == 0x7e) || (c.Network().Rule == domain.InclusiveFees && kind == 0x6a) {
			if meta.BlockHash == nil || *meta.BlockHash != common.Hash(block.Hash) || meta.BlockNumber == nil || uint64(*meta.BlockNumber) != block.Number || meta.TransactionIndex == nil || uint64(*meta.TransactionIndex) != index || meta.From == nil || meta.Nonce == nil {
				return zero, domain.ErrRPCResponse
			}
			return domain.TransactionLocator{Hash: hashSDK(*meta.Hash), Sender: addressSDK(*meta.From), Nonce: uint64(*meta.Nonce), Type: kind}, nil
		}
	}
	var tx types.Transaction
	if json.Unmarshal(raw, &tx) != nil {
		return zero, domain.ErrRPCResponse
	}
	loc, err := c.locator(&tx)
	if err != nil {
		return zero, err
	}
	if loc.Hash != hashSDK(*meta.Hash) {
		return zero, domain.ErrRPCResponse
	}
	return loc, nil
}

type transactionResult struct {
	tx    domain.ObservedTransaction
	found bool
}

func (c *ReadOnlyRPCClient) Transaction(ctx context.Context, hash domain.TransactionHash) (domain.ObservedTransaction, bool, error) {
	b, err := hash.Bytes32()
	if err != nil {
		return domain.ObservedTransaction{}, false, core.ErrInvalidArgument
	}
	r, err := readResult(ctx, c.settings.RequestTimeout, func(ctx context.Context) (transactionResult, error) {
		var raw json.RawMessage
		if err := c.checked(ctx, "eth_getTransactionByHash", &raw, common.Hash(b)); err != nil {
			return transactionResult{}, err
		}
		if string(raw) == "null" {
			return transactionResult{}, nil
		}
		var tx types.Transaction
		var meta struct {
			Hash        *common.Hash    `json:"hash"`
			BlockHash   *common.Hash    `json:"blockHash"`
			BlockNumber *hexutil.Uint64 `json:"blockNumber"`
		}
		if json.Unmarshal(raw, &tx) != nil || json.Unmarshal(raw, &meta) != nil || meta.Hash == nil || hashSDK(tx.Hash()) != hash || *meta.Hash != common.Hash(b) || (meta.BlockHash == nil) != (meta.BlockNumber == nil) {
			return transactionResult{}, domain.ErrRPCResponse
		}
		loc, err := c.locator(&tx)
		if err != nil {
			return transactionResult{}, err
		}
		if tx.Type() != types.DynamicFeeTxType || tx.To() == nil || len(tx.AccessList()) != 0 {
			return transactionResult{}, domain.ErrRPCUnsupported
		}
		fee, err := uint256SDK(tx.GasFeeCap())
		if err != nil {
			return transactionResult{}, err
		}
		tip, err := uint256SDK(tx.GasTipCap())
		if err != nil || tx.GasTipCap().Cmp(tx.GasFeeCap()) > 0 {
			return transactionResult{}, domain.ErrRPCResponse
		}
		value, err := uint256SDK(tx.Value())
		if err != nil {
			return transactionResult{}, err
		}
		data, err := domain.NewCalldata(tx.Data())
		if err != nil {
			return transactionResult{}, domain.ErrRPCLimit
		}
		if tx.Gas() == 0 {
			return transactionResult{}, domain.ErrRPCResponse
		}
		return transactionResult{found: true, tx: domain.ObservedTransaction{Selection: c.settings.Selection, Hash: hash, Sender: loc.Sender, To: addressSDK(*tx.To()), Nonce: tx.Nonce(), GasLimit: tx.Gas(), MaxFeePerGas: fee, MaxPriorityFeePerGas: tip, Value: value, Data: data, Pending: meta.BlockHash == nil}}, nil
	})
	if err != nil {
		return domain.ObservedTransaction{}, false, err
	}
	return r.tx, r.found, nil
}

type receiptResult struct {
	receipt domain.TransactionReceipt
	found   bool
}

func (c *ReadOnlyRPCClient) Receipt(ctx context.Context, hash domain.TransactionHash) (domain.TransactionReceipt, bool, error) {
	b, err := hash.Bytes32()
	if err != nil {
		return domain.TransactionReceipt{}, false, core.ErrInvalidArgument
	}
	r, err := readResult(ctx, c.settings.RequestTimeout, func(ctx context.Context) (receiptResult, error) {
		var raw json.RawMessage
		if err := c.checked(ctx, "eth_getTransactionReceipt", &raw, common.Hash(b)); err != nil {
			return receiptResult{}, err
		}
		if string(raw) == "null" {
			return receiptResult{}, nil
		}
		var receipt *types.Receipt
		if json.Unmarshal(raw, &receipt) != nil || receipt == nil {
			return receiptResult{}, domain.ErrRPCResponse
		}
		// Geth's compatibility decoder defaults missing status/index to zero and
		// narrows receipt type to uint8. Evidence must require exact presence/range.
		var required struct {
			Type   *hexutil.Uint64 `json:"type"`
			Status *hexutil.Uint64 `json:"status"`
			Index  *hexutil.Uint64 `json:"transactionIndex"`
		}
		if json.Unmarshal(raw, &required) != nil || required.Type == nil || uint64(*required.Type) != 2 || required.Status == nil || uint64(*required.Status) > 1 || required.Index == nil {
			return receiptResult{}, domain.ErrRPCResponse
		}
		if receipt.Type != types.DynamicFeeTxType || receipt.TxHash != common.Hash(b) || receipt.BlockNumber == nil || !receipt.BlockNumber.IsUint64() || receipt.BlockHash == (common.Hash{}) || receipt.Status > 1 || len(receipt.PostState) != 0 || receipt.GasUsed == 0 || receipt.CumulativeGasUsed < receipt.GasUsed || receipt.ContractAddress != (common.Address{}) || receipt.BlobGasPrice != nil {
			return receiptResult{}, domain.ErrRPCResponse
		}
		// Jovian OP receipts reuse blobGasUsed for DA footprint. The L1
		// charge is already in l1Fee. No Type 2 transaction pays a blob price.
		if receipt.BlobGasUsed != 0 {
			var da struct{ DAFootprintGasScalar *hexutil.Uint64 }
			if c.Network().Rule != domain.AdditiveFees || json.Unmarshal(raw, &da) != nil || da.DAFootprintGasScalar == nil || *da.DAFootprintGasScalar == 0 || *da.DAFootprintGasScalar > 65535 || receipt.BlobGasUsed%uint64(*da.DAFootprintGasScalar) != 0 {
				return receiptResult{}, domain.ErrRPCResponse
			}
		}
		if len(receipt.Logs) > 256 {
			return receiptResult{}, domain.ErrRPCLimit
		}
		price, err := uint256SDK(receipt.EffectiveGasPrice)
		if err != nil {
			return receiptResult{}, err
		}
		out := domain.TransactionReceipt{Hash: hash, Block: domain.BlockReference{Number: receipt.BlockNumber.Uint64(), Hash: [32]byte(receipt.BlockHash)}, TransactionIndex: uint64(receipt.TransactionIndex), Succeeded: receipt.Status == 1, GasUsed: receipt.GasUsed, EffectiveGasPrice: price, Logs: make([]domain.ReceiptLog, 0, len(receipt.Logs))}
		if c.Network().Rule == domain.AdditiveFees {
			var fees struct{ L1Fee *hexutil.Big }
			if json.Unmarshal(raw, &fees) != nil || fees.L1Fee == nil {
				return receiptResult{}, domain.ErrRPCResponse
			}
			out.L1DataFee, err = uint256SDK((*big.Int)(fees.L1Fee))
			if err != nil {
				return receiptResult{}, err
			}
			out.OperatorFee, err = c.paidOperatorFee(ctx, receipt.BlockHash, receipt.GasUsed)
			if err != nil {
				return receiptResult{}, err
			}
		}
		for _, log := range receipt.Logs {
			if log == nil || log.Removed || log.TxHash != receipt.TxHash || log.BlockHash != receipt.BlockHash || log.BlockNumber != out.Block.Number || log.TxIndex != receipt.TransactionIndex || len(log.Topics) > 4 {
				return receiptResult{}, domain.ErrRPCResponse
			}
			if len(log.Data) > domain.MaxCalldataBytes {
				return receiptResult{}, domain.ErrRPCLimit
			}
			event := domain.ReceiptLog{Address: addressSDK(log.Address), Data: append([]byte(nil), log.Data...), Topics: make([][32]byte, len(log.Topics))}
			for i, t := range log.Topics {
				event.Topics[i] = [32]byte(t)
			}
			out.Logs = append(out.Logs, event)
		}
		if !out.Succeeded && len(out.Logs) != 0 {
			return receiptResult{}, domain.ErrRPCResponse
		}
		return receiptResult{receipt: out, found: true}, nil
	})
	if err != nil {
		return domain.TransactionReceipt{}, false, err
	}
	return r.receipt, r.found, nil
}
