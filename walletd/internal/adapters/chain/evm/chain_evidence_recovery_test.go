package evm_test

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/ethereum/go-ethereum/core/types"
	"testing"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Some RPC backends retain an orphan transaction index after a reorg while its
// receipt is absent and another transaction has consumed the same sender/nonce.
func TestEVMChainEvidenceResolvesMissingOriginalReceipt(t *testing.T) {
	for index := 0; index < 3; index++ {
		for _, mode := range []string{"cancel", "replacement", "revert", "confirming", "missing-actual-receipt", "scan-limit"} {
			t.Run(fmt.Sprintf("%d-%s", index, mode), func(t *testing.T) {
				f := newEvidenceFixture(t, index)
				original := f.tx
				q := queryFor(f)
				replaceEvidenceTransaction(t, f, mode == "cancel")
				for _, log := range f.logs {
					log.TxHash = f.tx.Hash()
				}
				if mode == "cancel" || mode == "revert" {
					f.logs = nil
				}
				if mode == "revert" {
					f.status = 0
				}
				if mode == "missing-actual-receipt" {
					f.missingReceipt = true
				}
				if mode == "scan-limit" {
					f.blocks[100] = nil
					f.blocks[101] = nil
					f.blocks[102] = []*types.Transaction{f.tx}
				}
				f.otherTx = original
				f.mutate = func(method string, params []json.RawMessage, result any) any {
					if method == "eth_getTransactionByHash" && string(params[0]) == `"`+original.Hash().Hex()+`"` {
						return f.transaction(original, false)
					}
					return result
				}
				v, _ := f.verifier(t, func(s *model.RPCSettings) {
					if mode == "scan-limit" {
						s.MaxScanBlocks = 1
					}
					if mode == "confirming" {
						s.Confirmations = 4
					}
				})
				out, err := v.Verify(context.Background(), q)
				if err != nil {
					t.Fatal(err)
				}
				want := model.EvidenceFinalizedSuccess
				switch mode {
				case "revert":
					want = model.EvidenceFinalizedRevert
				case "confirming":
					want = model.EvidenceConfirming
				case "missing-actual-receipt", "scan-limit":
					want = model.EvidenceUnknown
				}
				if out.State != want {
					t.Fatalf("expected actual nonce consumer state %s, got %s/%s", want, out.State, out.Reason)
				}
				if want == model.EvidenceUnknown {
					why := model.ReasonMissingReceipt
					if mode == "scan-limit" {
						why = model.ReasonIncompleteRange
					}
					if out.Reason != why {
						t.Fatal("incomplete evidence lost its reason", out.Reason)
					}
					if out.GasCost.Validate() == nil || out.OuterValueSpent.Validate() == nil {
						t.Fatal("incomplete recovery published settlement amounts")
					}
					return
				}
				if out.Transaction.Hash != model.NewTransactionHash([32]byte(f.tx.Hash())) || out.Receipt.Hash != out.Transaction.Hash || !out.Query.Plan.Equal(q.Plan) {
					t.Fatal("recovery mixed original/replacement evidence")
				}
				relation := model.RelationReplacement
				if mode == "cancel" {
					relation = model.RelationCancel
				}
				if out.Relation != relation {
					t.Fatal("wrong recovered relation", out.Relation)
				}
				if (mode == "cancel" || mode == "revert") && !out.OuterValueSpent.IsZero() {
					t.Fatal("failed/cancelled transfer charged outer value")
				}
			})
		}
	}
}
