package evm

import (
	"context"
	"errors"
	"math/big"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/ethereum/go-ethereum/crypto"
)

var _ ports.ChainEvidenceVerifier = (*EvidenceVerifier)(nil)

type EvidenceVerifier struct {
	reader   ports.ReadOnlyRPC
	settings domain.RPCSettings
}

func NewEvidenceVerifier(reader ports.ReadOnlyRPC, settings domain.RPCSettings) (*EvidenceVerifier, error) {
	if nilSignatureDependency(reader) || settings.Validate() != nil || reader.Selection() != settings.Selection {
		return nil, core.ErrInvalidArgument
	}
	return &EvidenceVerifier{reader: reader, settings: settings}, nil
}

// Verify is a bounded, read-only observation. Operational insufficiency becomes
// UNKNOWN; invalid input and caller cancellation return zero evidence + error.
func (v *EvidenceVerifier) Verify(ctx context.Context, query domain.EvidenceQuery) (domain.ChainEvidence, error) {
	if err := validContext(ctx); err != nil {
		return domain.ChainEvidence{}, err
	}
	if query.Validate() != nil || query.Plan.Header().Binding.Selection != v.settings.Selection {
		return domain.ChainEvidence{}, core.ErrInvalidArgument
	}
	if err := validateUnsignedPlanMeaning(ctx, query.Plan); err != nil {
		return domain.ChainEvidence{}, err
	}
	child, cancel := context.WithTimeout(ctx, v.settings.QueryTimeout)
	defer cancel()
	out := domain.ChainEvidence{Query: query, State: domain.EvidenceUnknown, Reason: domain.ReasonNotObserved}
	// Pre-6A plans omit fee terms. A registered rollup can supply chain
	// evidence about them even though it may not admit another such signature.
	terms := query.Plan.Parameters().FeeContract
	preset, known := domain.NetworkPreset(v.settings.Selection.Chain.Reference)
	historical := terms == "" && known && v.settings.Network.Rule == preset.Rule && (preset.Rule == domain.InclusiveFees || preset.Rule == domain.AdditiveFees)
	if !historical && v.settings.Network.CheckNewContract(v.settings.Selection, terms) != nil {
		return unknownEvidence(out, domain.ReasonUnsupported), nil
	}
	result, err := v.verify(child, out)
	if e := validContext(ctx); e != nil {
		return domain.ChainEvidence{}, e
	}
	if child.Err() != nil {
		return unknownEvidence(out, domain.ReasonUnavailable), nil
	}
	if err != nil {
		reason := domain.ReasonUnavailable
		switch {
		case errors.Is(err, domain.ErrRPCResponse), errors.Is(err, domain.ErrRPCChain):
			reason = domain.ReasonInconsistent
		case errors.Is(err, domain.ErrRPCUnsupported):
			reason = domain.ReasonUnsupported
		case errors.Is(err, domain.ErrRPCLimit):
			reason = domain.ReasonIncompleteRange
		}
		return unknownEvidence(out, reason), nil
	}
	return result, nil
}
func unknownEvidence(out domain.ChainEvidence, reason domain.EvidenceReason) domain.ChainEvidence {
	out.State = domain.EvidenceUnknown
	out.Reason = reason
	return out
}

func (v *EvidenceVerifier) verify(ctx context.Context, out domain.ChainEvidence) (domain.ChainEvidence, error) {
	var err error
	if client, ok := v.reader.(*ReadOnlyRPCClient); ok {
		ctx, err = client.WithVerifiedChain(ctx)
		if err != nil {
			return out, err
		}
	} else {
		id, err := v.reader.ChainID(ctx)
		if err != nil {
			return out, err
		}
		expected, _ := domain.ParseUint256(v.settings.Selection.Chain.Reference)
		if id != expected {
			return out, domain.ErrRPCChain
		}
	}
	head, err := v.reader.Header(ctx, domain.BlockRequest{Tag: domain.BlockLatest})
	if err != nil {
		return out, err
	}
	if head.Validate() != nil {
		return out, domain.ErrRPCResponse
	}
	out.ObservedHead = head.Reference
	query := out.Query
	if query.ObservationStart > head.Reference.Number {
		return unknownEvidence(out, domain.ReasonIncompleteRange), nil
	}
	account, err := v.reader.Account(ctx, query.Plan.Parameters().From, head.Reference.Number)
	if err != nil {
		return out, err
	}
	if account.At != head.Reference || account.Balance.Validate() != nil {
		return out, domain.ErrRPCResponse
	}
	queryNonce, _ := query.Plan.Parameters().Nonce.Uint64()
	var tx domain.ObservedTransaction
	var receipt domain.TransactionReceipt
	receiptFound := false
	found := false
	if query.ExpectedHash.Validate() == nil {
		tx, found, err = v.reader.Transaction(ctx, query.ExpectedHash)
		if err != nil {
			return out, err
		}
		if found && tx.Hash != query.ExpectedHash {
			return out, domain.ErrRPCResponse
		}
	}
	if found {
		if _, err := v.transactionRelation(query, tx); err != nil {
			return out, err
		}
		if !tx.Pending && account.ConfirmedNonce > queryNonce {
			receipt, receiptFound, err = v.reader.Receipt(ctx, tx.Hash)
			if err != nil {
				return out, err
			}
		}
	}
	// A hash lookup can retain an orphan's mined metadata even after its receipt
	// disappears. Once the nonce is consumed, resolve its actual canonical user
	// in the same bounded scan used for an absent/pending original transaction.
	if !found || account.ConfirmedNonce > queryNonce && (tx.Pending || !receiptFound) {
		found = false
		nonce, _ := query.Plan.Parameters().Nonce.Uint64()
		if account.ConfirmedNonce <= nonce {
			return out, nil
		}
		// A larger nonce alone never establishes the executed payload or zero spend.
		var previous domain.BlockHeader
		for n, scanned := query.ObservationStart, uint64(0); ; n, scanned = n+1, scanned+1 {
			if err := validContext(ctx); err != nil {
				return out, err
			}
			if scanned >= v.settings.MaxScanBlocks {
				return unknownEvidence(out, domain.ReasonIncompleteRange), nil
			}
			block, err := v.reader.Block(ctx, n)
			if err != nil {
				return out, err
			}
			if block.Header.Validate() != nil || block.Header.Reference.Number != n || scanned > 0 && block.Header.ParentHash != previous.Reference.Hash || uint64(len(block.Transactions)) > v.settings.MaxBlockTransactions {
				return out, domain.ErrRPCResponse
			}
			for _, loc := range block.Transactions {
				if loc.Sender == query.Plan.Parameters().From && loc.Nonce == nonce {
					if loc.Type != domain.EIP1559TransactionType {
						return out, domain.ErrRPCUnsupported
					}
					tx, found, err = v.reader.Transaction(ctx, loc.Hash)
					if err != nil {
						return out, err
					}
					if !found || tx.Hash != loc.Hash || tx.Pending {
						return out, domain.ErrRPCResponse
					}
					break
				}
			}
			if found {
				break
			}
			previous = block.Header
			if n == head.Reference.Number {
				if block.Header.Reference != head.Reference {
					return out, domain.ErrRPCResponse
				}
				return unknownEvidence(out, domain.ReasonIncompleteRange), nil
			}
		}
	}
	if err := validContext(ctx); err != nil {
		return out, err
	}
	resolvedRelation, err := v.transactionRelation(query, tx)
	if err != nil {
		return out, err
	}
	out.Transaction = tx
	out.Relation = resolvedRelation
	if tx.Pending {
		out.State = domain.EvidencePending
		out.Reason = ""
		return out, nil
	}
	if account.ConfirmedNonce <= queryNonce {
		return out, domain.ErrRPCResponse
	}
	if !receiptFound || receipt.Hash != tx.Hash {
		receipt, receiptFound, err = v.reader.Receipt(ctx, tx.Hash)
		if err != nil {
			return out, err
		}
	}
	if !receiptFound {
		return unknownEvidence(out, domain.ReasonMissingReceipt), nil
	}
	if receipt.Hash != tx.Hash || receipt.Block.Number > head.Reference.Number || receipt.Block.Number < query.ObservationStart || receipt.GasUsed == 0 || receipt.GasUsed > tx.GasLimit {
		return out, domain.ErrRPCResponse
	}
	block, err := v.reader.Block(ctx, receipt.Block.Number)
	if err != nil {
		return out, err
	}
	if block.Header.Reference != receipt.Block || receipt.TransactionIndex >= uint64(len(block.Transactions)) {
		return out, domain.ErrRPCResponse
	}
	loc := block.Transactions[receipt.TransactionIndex]
	if loc.Hash != tx.Hash || loc.Sender != tx.Sender || loc.Nonce != tx.Nonce || loc.Type != domain.EIP1559TransactionType {
		return out, domain.ErrRPCResponse
	}
	price, err := evidencePrice(tx, receipt, block.Header)
	if err != nil {
		return out, err
	}
	gas := new(big.Int).Mul(price, new(big.Int).SetUint64(receipt.GasUsed))
	cost, err := uint256SDK(gas)
	if err != nil {
		return out, err
	}
	out.Receipt = receipt
	out.GasCost = cost
	var paid domain.PaidFees
	if v.settings.Network.Rule == domain.AdditiveFees {
		paid = domain.PaidFees{Execution: cost, L1Data: receipt.L1DataFee, Operator: receipt.OperatorFee}
		out.GasCost, err = paid.Total()
		if err != nil {
			return out, domain.ErrRPCResponse
		}
	}
	out.OuterValueSpent = domain.Uint256FromBytes([32]byte{})
	if receipt.Succeeded {
		out.OuterValueSpent = tx.Value
	}
	out.Confirmations = head.Reference.Number - receipt.Block.Number
	if out.Confirmations != ^uint64(0) {
		out.Confirmations++
	}
	// The finality rule is explicit per configured network; no automatic fallback.
	final := false
	anchor := head
	if v.settings.Finality == domain.FinalityConfirmations {
		final = out.Confirmations >= v.settings.Confirmations
	} else {
		anchor, err = v.reader.Header(ctx, domain.BlockRequest{Tag: domain.BlockFinalized})
		if err != nil {
			return out, err
		}
		if anchor.Validate() != nil || anchor.Reference.Number > head.Reference.Number {
			return out, domain.ErrRPCResponse
		}
		final = anchor.Reference.Number >= receipt.Block.Number
	}
	// Recheck both receipt and anchor against current canonical numbered blocks.
	verified := make(map[uint64]domain.BlockReference, 3)
	for _, ref := range []domain.BlockReference{receipt.Block, anchor.Reference, head.Reference} {
		if current, ok := verified[ref.Number]; ok {
			if current != ref {
				return out, domain.ErrRPCResponse
			}
			continue
		}
		current, err := v.reader.Header(ctx, domain.BlockRequest{Tag: domain.BlockByNumber, Number: ref.Number})
		if err != nil {
			return out, err
		}
		verified[ref.Number] = current.Reference
		if current.Reference != ref {
			return out, domain.ErrRPCResponse
		}
	}
	if err := validContext(ctx); err != nil {
		return out, err
	}
	out.FinalityAnchor = anchor.Reference
	out.Reason = ""
	out.State = domain.EvidenceConfirming
	if !final {
		return out, nil
	}
	if paid != (domain.PaidFees{}) && query.Plan.Parameters().FeeContract == "" && out.Relation == domain.RelationOriginal {
		p := query.Plan.Parameters()
		ceiling, err := (domain.EIP1559FeeBounds{MaxGasLimit: p.GasLimit, MaxFeePerGas: p.MaxFeePerGas, MaxPriorityFeePerGas: p.MaxPriorityFeePerGas}).MaxNativeFee()
		if err != nil {
			return out, err
		}
		conflict := domain.HistoricalFeeConflict{Ceiling: ceiling, Fees: paid}
		if conflict.Valid() {
			out.FeeConflict = conflict
			return unknownEvidence(out, domain.ReasonLegacyFeeExceeded), nil
		}
	}
	if !receipt.Succeeded {
		out.State = domain.EvidenceFinalizedRevert
		return out, nil
	}
	out.State = domain.EvidenceFinalizedSuccess
	if out.Relation == domain.RelationOriginal && query.Plan.OperationKind() == domain.ERC20Transfer {
		out.TokenTransferProven = tokenTransferProven(query.Plan, receipt)
		if !out.TokenTransferProven {
			return unknownEvidence(out, domain.ReasonTokenUnproven), nil
		}
	}
	return out, nil
}

func (v *EvidenceVerifier) transactionRelation(query domain.EvidenceQuery, tx domain.ObservedTransaction) (domain.TransactionRelation, error) {
	nonce, _ := query.Plan.Parameters().Nonce.Uint64()
	if tx.Selection != v.settings.Selection || tx.Sender != query.Plan.Parameters().From || tx.Nonce != nonce || tx.Hash.Validate() != nil || tx.To.Validate() != nil || tx.Data.Validate() != nil || tx.Value.Validate() != nil || tx.MaxFeePerGas.Validate() != nil || tx.MaxPriorityFeePerGas.Validate() != nil || tx.GasLimit == 0 {
		return "", domain.ErrRPCResponse
	}
	resolved := relation(query.Plan, tx)
	if query.ExpectedHash.Validate() == nil && tx.Hash == query.ExpectedHash && resolved != domain.RelationOriginal {
		return "", domain.ErrRPCResponse
	}
	return resolved, nil
}

func relation(plan domain.TransactionPlan, tx domain.ObservedTransaction) domain.TransactionRelation {
	p := plan.Parameters()
	nonce, _ := p.Nonce.Uint64()
	gas, _ := p.GasLimit.Uint64()
	if tx.Sender == p.From && tx.Nonce == nonce && tx.GasLimit == gas && tx.MaxFeePerGas == p.MaxFeePerGas && tx.MaxPriorityFeePerGas == p.MaxPriorityFeePerGas && tx.To == plan.To() && tx.Value == plan.Value() && tx.Data.Equal(plan.Data()) {
		return domain.RelationOriginal
	}
	if tx.To == tx.Sender && tx.Value.IsZero() && tx.Data.Len() == 0 {
		return domain.RelationCancel
	}
	return domain.RelationReplacement
}
func evidencePrice(tx domain.ObservedTransaction, r domain.TransactionReceipt, h domain.BlockHeader) (*big.Int, error) {
	priceBytes, err := r.EffectiveGasPrice.Bytes32()
	if err != nil {
		return nil, domain.ErrRPCResponse
	}
	feeBytes, err := tx.MaxFeePerGas.Bytes32()
	if err != nil {
		return nil, domain.ErrRPCResponse
	}
	tipBytes, err := tx.MaxPriorityFeePerGas.Bytes32()
	if err != nil {
		return nil, domain.ErrRPCResponse
	}
	baseBytes, err := h.BaseFeePerGas.Bytes32()
	if err != nil {
		return nil, domain.ErrRPCResponse
	}
	price := new(big.Int).SetBytes(priceBytes[:])
	fee := new(big.Int).SetBytes(feeBytes[:])
	tip := new(big.Int).SetBytes(tipBytes[:])
	base := new(big.Int).SetBytes(baseBytes[:])
	if tip.Cmp(fee) > 0 || fee.Cmp(base) < 0 {
		return nil, domain.ErrRPCResponse
	}
	expected := new(big.Int).Add(base, tip)
	if expected.Cmp(fee) > 0 {
		expected.Set(fee)
	}
	if price.Cmp(expected) != 0 {
		return nil, domain.ErrRPCResponse
	}
	return price, nil
}

var transferEvent = [32]byte(crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)")))

func tokenTransferProven(p domain.TransactionPlan, r domain.TransactionReceipt) bool {
	f, err := p.ERC20Transfer()
	if err != nil {
		return false
	}
	from, _ := p.Parameters().From.Bytes20()
	to, _ := f.Recipient.Bytes20()
	amount, _ := f.Amount.Bytes32()
	var fromTopic, toTopic [32]byte
	copy(fromTopic[12:], from[:])
	copy(toTopic[12:], to[:])
	count := 0
	for _, log := range r.Logs {
		if log.Address != f.TokenContract || len(log.Topics) != 3 || log.Topics[0] != transferEvent {
			continue
		}
		// Require one exact standard Transfer. Unexpected transfers from this
		// sender are ambiguous under strict transfer accounting (fee tokens etc.).
		if log.Topics[1] != fromTopic {
			continue
		}
		if log.Topics[2] != toTopic || len(log.Data) != 32 || [32]byte(log.Data) != amount {
			return false
		}
		count++
	}
	return count == 1
}
