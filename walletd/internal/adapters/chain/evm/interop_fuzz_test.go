package evm_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func FuzzEVMInteropExternalWireAgreement(f *testing.F) {
	var plans []model.TransactionPlan
	var txs []model.AssembledTransaction
	var outputs []model.SignedPayload
	var raws [][]byte
	for _, row := range interopVectors(f) {
		_, p, _, _, tx, out := interopPipeline(f, row)
		raw, _ := out.RawSignedBytes()
		plans, txs, outputs, raws = append(plans, p), append(txs, tx), append(outputs, out), append(raws, raw)
		f.Add(raw, uint8(len(plans)-1))
	}
	f.Add([]byte{2, 0xc0}, uint8(0))
	f.Add(append(bytes.Clone(raws[0]), 0), uint8(0))
	c := evmSignedPayloadCodec(f)
	f.Fuzz(func(t *testing.T, raw []byte, choice byte) {
		i := int(choice) % len(plans)
		tx, e := model.NewAssembledTransaction(txs[i].Signature(), raw)
		if e != nil {
			return
		}
		out, e := model.NewSignedPayload(tx, outputs[i].ExpectedTxHash())
		if e != nil {
			t.Fatal(e)
		}
		e = c.VerifySignedPayload(context.Background(), plans[i], out)
		if (e == nil) != bytes.Equal(raw, raws[i]) {
			t.Fatal("external canonical wire oracle mismatch", e)
		}
	})
}
func FuzzEVMInteropIntentPlanCommitment(f *testing.F) {
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	var inputs []interopPreparation
	var plans []model.TransactionPlan
	var outputs []model.SignedPayload
	for _, row := range interopVectors(f) {
		q, p, _, _, _, out := interopPipeline(f, row)
		encoded, e := wire.EncodePlan(p)
		if e != nil {
			f.Fatal(e)
		}
		inputs, plans, outputs = append(inputs, q), append(plans, p), append(outputs, out)
		f.Add(encoded, uint8(len(plans)-1))
	}
	c := evmSignedPayloadCodec(f)
	f.Fuzz(func(t *testing.T, raw []byte, choice byte) {
		p, e := wire.DecodePlan(raw)
		if e != nil {
			return
		}
		i := int(choice) % len(plans)
		want := p.Equal(plans[i])
		if (inputs[i].verify(context.Background(), p) == nil) != want {
			t.Fatal("Intent/source/selected-parameter equivalence differs from full Plan")
		}
		if (c.VerifySignedPayload(context.Background(), p, outputs[i]) == nil) != want {
			t.Fatal("external signed output crossed full Plan binding")
		}
	})
}
