package canonicalcbor

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

// Changing only the fee semantics must invalidate the original approvals even
// though nothing about the EIP-1559 transaction sent to the chain changes.
func TestFeeContractCommitments(t *testing.T) {
	pc := newPlanCodec(t)
	manifest, _ := NewPolicyManifestCodec()
	exp, _ := NewExposureCodec()
	sc, _ := NewSettlementCodec()
	base := planFixtureValue(t, planFixtures(t)[0])
	native, err := base.NativeTransfer()
	if err != nil {
		t.Fatal(err)
	}
	vector := policyvectors.Load(t)[0]
	ownerPub := policyvectors.Hex(t, policyvectors.OwnerPublicHex)
	old := vector.Signed(t)
	gate := quotaGateVectors(t)[0]
	signed, _ := hex.DecodeString(gate.Signed)
	exposure, err := exp.DecodeSignedExposure(signed)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := hex.DecodeString(gate.Settlement)
	settled, err := sc.DecodeSettlement(raw)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]bool{}
	for _, term := range []evm.FeeContract{"", evm.ExecutionCapV1, evm.AdditiveCapV1, evm.AdditiveEstimateV1} {
		params := base.Parameters()
		params.FeeContract = term
		if term != "" {
			params.Units.Native = vector.Fields(t).Rules.EVM[0].NativeMetadata
		}
		p, err := evm.NewNativeTransferPlan(base.Header(), params, native)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := pc.EncodePlan(p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pc.DecodePlan(raw)
		if err != nil || !got.Equal(p) {
			t.Fatal(term, err)
		}
		ph, err := pc.HashPlan(p)
		if err != nil || seen[ph] {
			t.Fatal("plan hash", term, err)
		}
		seen[ph] = true
		fields := vector.Fields(t)
		fields.Rules.EVM[0].FeeContract = term
		m, err := policy.NewManifest(fields)
		if err != nil {
			t.Fatal(err)
		}
		raw, err = manifest.EncodeManifest(m)
		if err != nil {
			t.Fatal(err)
		}
		m, err = manifest.DecodeManifest(raw)
		if err != nil || m.Fields().Rules.EVM[0].FeeContract != term {
			t.Fatal(term, err)
		}
		mh, err := manifest.HashManifest(m)
		if err != nil || seen[mh] {
			t.Fatal("manifest hash", term, err)
		}
		seen[mh] = true
		if ed25519.Verify(ownerPub, mh[:], old.Signature[:]) != (term == "") {
			t.Fatal("Owner approval changed meaning", term)
		}
		exposure.Receipt.Reservation.EVM.FeeContract = term
		xh, err := exp.HashExposure(exposure.Receipt)
		if err != nil || seen[xh] {
			t.Fatal("gate hash", term, err)
		}
		seen[xh] = true
		wire, err := exp.EncodeExposure(exposure.Receipt)
		if err != nil {
			t.Fatal(err)
		}
		bound, err := exp.DecodeExposure(wire)
		if err != nil || bound.Reservation.EVM.FeeContract != term {
			t.Fatal("lost exposure fee contract", term, err)
		}
		settled.EVM.FeeContract = term
		sh, err := sc.HashSettlement(settled)
		if err != nil || seen[sh] {
			t.Fatal("settlement hash", term, err)
		}
		seen[sh] = true
		wire, err = sc.EncodeSettlement(settled)
		if err != nil {
			t.Fatal(err)
		}
		record, err := sc.DecodeSettlement(wire)
		if err != nil || record.EVM.FeeContract != term {
			t.Fatal("lost settlement fee contract", term, err)
		}
	}
}

func TestFinalizedFeeComponentsBoundToSettlement(t *testing.T) {
	sc, _ := NewSettlementCodec()
	raw, err := hex.DecodeString(quotaGateVectors(t)[0].Settlement)
	if err != nil {
		t.Fatal(err)
	}
	r, err := sc.DecodeSettlement(raw)
	if err != nil {
		t.Fatal(err)
	}
	r.EVM.FeeContract = evm.AdditiveEstimateV1
	one, _ := evm.ParseUint256("1")
	two, _ := evm.ParseUint256("2")
	r.EVM.Fees = evm.PaidFees{Execution: r.EVM.ActualGas, L1Data: one, Operator: two}
	r.EVM.ActualGas, err = r.EVM.Fees.Total()
	if err != nil {
		t.Fatal(err)
	}
	raw, err = sc.EncodeSettlement(r)
	if err != nil {
		t.Fatal(err)
	}
	original, err := sc.DecodeSettlement(raw)
	if err != nil || original.EVM != r.EVM {
		t.Fatal("lost fee evidence", err)
	}
	r.EVM.Fees.L1Data = two
	if _, err = sc.EncodeSettlement(r); err == nil {
		t.Fatal("accepted conflicting total")
	}
	r.EVM.Fees.Operator = one
	changed, err := sc.EncodeSettlement(r)
	if err != nil || bytes.Equal(changed, raw) {
		t.Fatal("component split did not change commitment", err)
	}
}

func TestQuoteSnapshotBoundIntoPlanHash(t *testing.T) {
	pc := newPlanCodec(t)
	p := planFixtureValue(t, planFixtures(t)[0])
	params := p.Parameters()
	params.FeeContract = evm.AdditiveEstimateV1
	params.Units.Native = evm.PolicyAssetMetadata{Version: 1, Decimals: 18}
	f, _ := p.NativeTransfer()
	n, _ := params.Nonce.Uint64()
	one, _ := evm.ParseUint256("1")
	zero, _ := evm.ParseUint256("0")
	q := evm.FeeQuote{ChainID: p.Header().Binding.Selection.Chain.Reference, OuterValue: p.Value(), Nonce: n, FeeContract: params.FeeContract, NativeSymbol: "ETH", NativeDecimals: 18, GasLimit: params.GasLimit, MaxFeePerGas: params.MaxFeePerGas, MaxPriorityFeePerGas: params.MaxPriorityFeePerGas, EffectiveGasPrice: one, L1DataFee: one, OperatorFee: zero, BlockNumber: 9, BlockHash: "0x" + strings.Repeat("ab", 32), QuotedAtMS: 12345}
	makePlan := func() evm.TransactionPlan {
		if err := q.Complete(); err != nil {
			t.Fatal(err)
		}
		params.Quote = q
		plan, err := evm.NewNativeTransferPlan(p.Header(), params, f)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	original := makePlan()
	before, err := pc.HashPlan(original)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pc.EncodePlan(original)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := pc.DecodePlan(raw)
	if err != nil || !stored.Equal(original) {
		t.Fatal("lost stored quote", err)
	}
	q.L1DataFee = zero
	after, err := pc.HashPlan(makePlan())
	if err != nil || after == before {
		t.Fatal("quote change did not change PlanHash", err)
	}
	var dto evmPlanDTO
	if err = pc.modes.dec.Unmarshal(raw, &dto); err != nil {
		t.Fatal(err)
	}
	dto.Quote.Operator = nil
	bad, err := pc.modes.enc.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pc.DecodePlan(bad); err == nil {
		t.Fatal("missing stored operator fee accepted")
	}
}
