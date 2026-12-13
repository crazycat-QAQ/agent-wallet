package evm_test

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"math/big"
	"testing"
)

func evaluationRule(t testing.TB) evm.PolicyRules {
	t.Helper()
	return evm.PolicyRules{Selection: scope().Selection, AllowNativeTransfer: true, Recipients: []evm.Address{evm.NewAddress([20]byte{2})}, Tokens: []evm.TokenPolicy{{Contract: evm.NewAddress([20]byte{3}), Metadata: evm.PolicyAssetMetadata{Decimals: 6, Version: 1}, Amount: evm.AmountLimit{PerTransaction: amount(t, "100"), PerWindow: amount(t, "1000")}}}, TrustedCalls: []evm.TrustedContractPolicy{{Contract: evm.NewAddress([20]byte{4}), Methods: evm.AllContractMethods, Accounting: evm.OuterTransactionOnly}}, NativeMetadata: evm.PolicyAssetMetadata{Decimals: 18, Version: 1}, NativeValue: evm.AmountLimit{PerTransaction: amount(t, "100"), PerWindow: amount(t, "1000")}, Fees: evm.EIP1559FeeBounds{MaxGasLimit: gas(t, 100000), MaxFeePerGas: amount(t, "2000000000"), MaxPriorityFeePerGas: amount(t, "1000000000")}, GasBudget: evm.AmountLimit{PerTransaction: amount(t, "200000000000000"), PerWindow: amount(t, "1000000000000000")}, MaxOutstanding: 10, MaxVariantsPerNonce: 2}
}
func evaluationPlan(t testing.TB, kind evm.OperationKind) evm.TransactionPlan {
	t.Helper()
	h, p := planHeader(), planParameters(t)
	var result evm.TransactionPlan
	var e error
	switch kind {
	case evm.NativeTransfer:
		result, e = evm.NewNativeTransferPlan(h, p, evm.NativeTransferPlanFields{To: evm.NewAddress([20]byte{2}), Amount: amount(t, "100")})
	case evm.ERC20Transfer:
		raw := make([]byte, 68)
		copy(raw, []byte{0xa9, 0x05, 0x9c, 0xbb})
		to := evm.NewAddress([20]byte{2})
		toBytes, _ := to.Bytes20()
		copy(raw[16:36], toBytes[:])
		am := amount(t, "100")
		amBytes, _ := am.Bytes32()
		copy(raw[36:], amBytes[:])
		data, _ := evm.NewCalldata(raw)
		result, e = evm.NewERC20TransferPlan(h, p, evm.ERC20TransferPlanFields{TokenContract: evm.NewAddress([20]byte{3}), Recipient: to, Amount: am, Data: data})
	case evm.TrustedContractCall:
		data, _ := evm.NewCalldata([]byte{0x09, 0x5e, 0xa7, 0xb3})
		result, e = evm.NewTrustedContractCallPlan(h, p, evm.TrustedContractCallPlanFields{ContractAddress: evm.NewAddress([20]byte{4}), NativeValue: amount(t, "100"), Data: data})
	}
	if e != nil {
		t.Fatal(e)
	}
	return result
}
func TestPolicyRulesSingleTransactionChecks(t *testing.T) {
	cases := []struct {
		name   string
		kind   evm.OperationKind
		change func(*evm.PolicyRules)
		want   evm.PolicyRuleReason
	}{
		{"native-equality", evm.NativeTransfer, nil, evm.RulesPassed}, {"token-equality", evm.ERC20Transfer, nil, evm.RulesPassed}, {"full-trust", evm.TrustedContractCall, nil, evm.RulesPassed},
		{"chain", evm.NativeTransfer, func(r *evm.PolicyRules) { r.Selection.Chain.Reference = "2" }, evm.PolicyChainDenied},
		{"native-disabled", evm.NativeTransfer, func(r *evm.PolicyRules) { r.AllowNativeTransfer = false }, evm.NativeTransferDenied},
		{"empty-recipients", evm.NativeTransfer, func(r *evm.PolicyRules) { r.Recipients = nil }, evm.RecipientNotAllowed},
		{"deny-wins", evm.NativeTransfer, func(r *evm.PolicyRules) { r.DeniedRecipients = r.Recipients }, evm.RecipientExplicitlyDenied},
		{"token-deny-beneficiary", evm.ERC20Transfer, func(r *evm.PolicyRules) { r.DeniedRecipients = r.Recipients }, evm.RecipientExplicitlyDenied},
		{"unknown-token", evm.ERC20Transfer, func(r *evm.PolicyRules) { r.Tokens = nil }, evm.TokenNotAllowed},
		{"token-amount", evm.ERC20Transfer, func(r *evm.PolicyRules) { r.Tokens[0].Amount.PerTransaction = amount(t, "99") }, evm.TokenAmountExceeded},
		{"native-value", evm.NativeTransfer, func(r *evm.PolicyRules) { r.NativeValue.PerTransaction = amount(t, "99") }, evm.NativeValueExceeded},
		{"contract-value", evm.TrustedContractCall, func(r *evm.PolicyRules) { r.NativeValue.PerTransaction = amount(t, "99") }, evm.NativeValueExceeded},
		{"gas", evm.NativeTransfer, func(r *evm.PolicyRules) { r.Fees.MaxGasLimit = gas(t, 99999) }, evm.GasLimitExceeded},
		{"fee", evm.NativeTransfer, func(r *evm.PolicyRules) { r.Fees.MaxFeePerGas = amount(t, "1999999999") }, evm.MaxFeeExceeded},
		{"priority", evm.NativeTransfer, func(r *evm.PolicyRules) { r.Fees.MaxPriorityFeePerGas = amount(t, "999999999") }, evm.PriorityFeeExceeded},
		{"gas-cost", evm.ERC20Transfer, func(r *evm.PolicyRules) { r.GasBudget.PerTransaction = amount(t, "199999999999999") }, evm.GasBudgetExceeded},
		{"ordinary-list-not-trust", evm.TrustedContractCall, func(r *evm.PolicyRules) {
			r.TrustedCalls = nil
			r.Tokens[0].Contract = evm.NewAddress([20]byte{4})
			r.Recipients = []evm.Address{evm.NewAddress([20]byte{4})}
		}, evm.TrustedContractDenied},
		{"zero-native", evm.NativeTransfer, func(r *evm.PolicyRules) { r.NativeValue.PerTransaction = amount(t, "0") }, evm.NativeValueExceeded},
		{"zero-token", evm.ERC20Transfer, func(r *evm.PolicyRules) { r.Tokens[0].Amount.PerTransaction = amount(t, "0") }, evm.TokenAmountExceeded},
		{"token-native-disabled", evm.ERC20Transfer, func(r *evm.PolicyRules) { r.AllowNativeTransfer = false; r.NativeValue.PerTransaction = amount(t, "0") }, evm.RulesPassed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := evaluationRule(t)
			if tc.change != nil {
				tc.change(&r)
			}
			out, e := evm.EvaluatePolicyRules(r, evaluationPlan(t, tc.kind))
			if e != nil || out.Reason != tc.want {
				t.Fatalf("%s %v want %s", out.Reason, e, tc.want)
			}
			if tc.want == evm.RulesPassed {
				if out.Usage.Validate() != nil {
					t.Fatal("missing exact usage")
				}
			} else if out.Usage != (evm.PolicyUsage{}) {
				t.Fatal("deny leaked allowed usage")
			}
		})
	}
	out, e := evm.EvaluatePolicyRules(evaluationRule(t), evm.TransactionPlan{})
	if e != nil || out.Reason != evm.UnsupportedPolicyOperation {
		t.Fatal("unknown operation passed")
	}
}
func TestPolicyRulesTrustedMethodsAndSeparateAccounting(t *testing.T) {
	r := evaluationRule(t)
	r.AllowNativeTransfer = false
	r.Tokens = nil
	r.Recipients = nil
	r.DeniedRecipients = []evm.Address{evm.NewAddress([20]byte{4})}
	p := evaluationPlan(t, evm.TrustedContractCall)
	fields, _ := p.TrustedContractCall()
	for _, data := range [][]byte{nil, {1}, {0x09, 0x5e, 0xa7, 0xb3}, {0x23, 0xb8, 0x72, 0xdd}, bytes.Repeat([]byte{0xff}, evm.MaxCalldataBytes)} {
		fields.Data, _ = evm.NewCalldata(data)
		changed, e := evm.NewTrustedContractCallPlan(p.Header(), p.Parameters(), fields)
		if e != nil {
			t.Fatal(e)
		}
		out, e := evm.EvaluatePolicyRules(r, changed)
		if e != nil || out.Reason != evm.RulesPassed || out.Usage.Token != nil || out.Usage.Accounting != evm.OuterTransactionOnly || out.Usage.Trusted == nil {
			t.Fatal("full-trust semantics lost", e)
		}
	}
	native, e := evm.EvaluatePolicyRules(evaluationRule(t), evaluationPlan(t, evm.NativeTransfer))
	if e != nil || native.Usage.NativeValue != amount(t, "100") || native.Usage.Token != nil {
		t.Fatal("native amount counted twice")
	}
	token, e := evm.EvaluatePolicyRules(evaluationRule(t), evaluationPlan(t, evm.ERC20Transfer))
	if e != nil || !token.Usage.NativeValue.IsZero() || token.Usage.Token == nil || token.Usage.Token.Metadata.Decimals != 6 {
		t.Fatal("token metadata/units lost")
	}
	copy := token.Usage.Clone()
	copy.Token.Amount = amount(t, "0")
	if token.Usage.Token.Amount.IsZero() {
		t.Fatal("usage aliases mutable pointer")
	}
}
func TestPolicyRulesUint256Precision(t *testing.T) {
	for _, text := range []string{"9007199254740993", "9223372036854775809", max256} {
		r := evaluationRule(t)
		r.Fees = evm.EIP1559FeeBounds{MaxGasLimit: gas(t, 1), MaxFeePerGas: amount(t, "0"), MaxPriorityFeePerGas: amount(t, "0")}
		r.GasBudget = evm.AmountLimit{PerTransaction: amount(t, "0"), PerWindow: amount(t, "0")}
		r.NativeValue = evm.AmountLimit{PerTransaction: amount(t, text), PerWindow: amount(t, text)}
		params := planParameters(t)
		params.GasLimit = r.Fees.MaxGasLimit
		params.MaxFeePerGas = r.Fees.MaxFeePerGas
		params.MaxPriorityFeePerGas = r.Fees.MaxPriorityFeePerGas
		p, e := evm.NewNativeTransferPlan(planHeader(), params, evm.NativeTransferPlanFields{To: r.Recipients[0], Amount: amount(t, text)})
		if e != nil {
			t.Fatal(e)
		}
		out, e := evm.EvaluatePolicyRules(r, p)
		if e != nil || out.Reason != evm.RulesPassed {
			t.Fatal("exact equality denied", e)
		}
		v, _ := new(big.Int).SetString(text, 10)
		v.Sub(v, big.NewInt(1))
		r.NativeValue.PerTransaction = amount(t, v.String())
		out, e = evm.EvaluatePolicyRules(r, p)
		if e != nil || out.Reason != evm.NativeValueExceeded {
			t.Fatal("lost uint256 precision", e)
		}
	}
}
func FuzzPolicySingleTransactionAmount(f *testing.F) {
	f.Add(uint64(100), uint64(100))
	f.Add(uint64(1<<53+1), uint64(1<<53))
	f.Add(^uint64(0), ^uint64(0)-1)
	f.Fuzz(func(t *testing.T, value, limit uint64) {
		r := evaluationRule(t)
		v := new(big.Int).SetUint64(value).String()
		l := new(big.Int).SetUint64(limit).String()
		r.NativeValue = evm.AmountLimit{PerTransaction: amount(t, l), PerWindow: amount(t, max256)}
		p, e := evm.NewNativeTransferPlan(planHeader(), planParameters(t), evm.NativeTransferPlanFields{To: r.Recipients[0], Amount: amount(t, v)})
		if e != nil {
			t.Fatal(e)
		}
		out, e := evm.EvaluatePolicyRules(r, p)
		if e != nil {
			t.Fatal(e)
		}
		want := evm.RulesPassed
		if value > limit {
			want = evm.NativeValueExceeded
		}
		if out.Reason != want {
			t.Fatal("precision changed decision")
		}
	})
}

func TestPolicyRulesGasCostPrecisionAndNoTransferFallback(t *testing.T) {
	r := evaluationRule(t)
	r.Fees = evm.EIP1559FeeBounds{MaxGasLimit: gas(t, 1), MaxFeePerGas: amount(t, "9007199254740993"), MaxPriorityFeePerGas: amount(t, "0")}
	r.GasBudget = evm.AmountLimit{PerTransaction: amount(t, "9007199254740993"), PerWindow: amount(t, max256)}
	params := planParameters(t)
	params.GasLimit = r.Fees.MaxGasLimit
	params.MaxFeePerGas = r.Fees.MaxFeePerGas
	params.MaxPriorityFeePerGas = r.Fees.MaxPriorityFeePerGas
	p, e := evm.NewNativeTransferPlan(planHeader(), params, evm.NativeTransferPlanFields{To: r.Recipients[0], Amount: amount(t, "0")})
	if e != nil {
		t.Fatal(e)
	}
	out, e := evm.EvaluatePolicyRules(r, p)
	if e != nil || out.Reason != evm.RulesPassed {
		t.Fatal(e)
	}
	r.GasBudget.PerTransaction = amount(t, "9007199254740992")
	out, e = evm.EvaluatePolicyRules(r, p)
	if e != nil || out.Reason != evm.GasBudgetExceeded {
		t.Fatal("gas budget rounded")
	}
	r = evaluationRule(t)
	r.Tokens[0].Amount.PerTransaction = amount(t, "99")
	r.TrustedCalls = []evm.TrustedContractPolicy{{Contract: r.Tokens[0].Contract, Methods: evm.AllContractMethods, Accounting: evm.OuterTransactionOnly}}
	out, e = evm.EvaluatePolicyRules(r, evaluationPlan(t, evm.ERC20Transfer))
	if e != nil || out.Reason != evm.TokenAmountExceeded {
		t.Fatal("transfer failure fell back to full-trust call")
	}
}

func TestFeeAuthorizationRequiresExactContractAndNetwork(t *testing.T) {
	rule := evaluationRule(t)
	p := evaluationPlan(t, evm.NativeTransfer)
	fields, err := p.NativeTransfer()
	if err != nil {
		t.Fatal(err)
	}
	params := p.Parameters()
	params.FeeContract = evm.AdditiveEstimateV1
	params.Units.Native = rule.NativeMetadata
	estimated, err := evm.NewNativeTransferPlan(p.Header(), params, fields)
	if err != nil {
		t.Fatal(err)
	}
	for _, old := range []evm.FeeContract{"", evm.AdditiveCapV1, evm.ExecutionCapV1} {
		rule.FeeContract = old
		got, err := evm.EvaluatePolicyRules(rule, estimated)
		if err != nil || got.Reason != evm.PolicyChainDenied {
			t.Fatal("different authorization accepted", old, got, err)
		}
	}
	rule.FeeContract = params.FeeContract
	got, err := evm.EvaluatePolicyRules(rule, estimated)
	if err != nil || got.Reason != evm.UnsupportedPolicyOperation {
		t.Fatal("estimate used before accounting installed", got, err)
	}
	net := evm.Network{Name: "custom", Symbol: "X", Decimals: 8, Rule: evm.ExecutionFees}
	nets := evm.Networks{rule.Selection.Chain: net}
	usage := evm.PolicyUsage{FeeContract: evm.ExecutionCapV1, NativeMetadata: evm.PolicyAssetMetadata{Decimals: 18, Version: 1}}
	if nets.Check(rule.Selection, usage) == nil {
		t.Fatal("wrong native precision")
	}
	usage.NativeMetadata.Decimals = 8
	if err := nets.Check(rule.Selection, usage); err != nil {
		t.Fatal(err)
	}
	usage.FeeContract = evm.AdditiveEstimateV1
	if nets.Check(rule.Selection, usage) == nil {
		t.Fatal("wrong fee rule")
	}
	net.Rule = evm.ReadOnlyNetwork
	nets[rule.Selection.Chain] = net
	usage.FeeContract = ""
	if nets.Check(rule.Selection, usage) == nil {
		t.Fatal("query-only registration issued a grant")
	}
}

func TestOwnCancellationPolicy(t *testing.T) {
	rule := evaluationRule(t)
	params := planParameters(t)
	params.GasLimit = gas(t, 21000)
	self, err := evm.NewNativeTransferPlan(planHeader(), params, evm.NativeTransferPlanFields{To: params.From, Amount: amount(t, "0")})
	if err != nil {
		t.Fatal(err)
	}
	regular, err := evm.EvaluatePolicyRules(rule, self)
	if err != nil || regular.Reason != evm.RecipientNotAllowed {
		t.Fatal(regular, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*evm.PolicyRules)
		want   evm.PolicyRuleReason
	}{
		{"self-outside-payment-list", func(r *evm.PolicyRules) { r.AllowNativeTransfer = false }, evm.RulesPassed},
		{"deny-self", func(r *evm.PolicyRules) { r.DeniedRecipients = []evm.Address{params.From} }, evm.RecipientExplicitlyDenied},
		{"budget", func(r *evm.PolicyRules) { r.GasBudget.PerTransaction = amount(t, "1") }, evm.GasBudgetExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rule
			tc.change(&r)
			got, err := evm.EvaluateOwnCancellation(r, self, params.Quote, true)
			if err != nil || got.Reason != tc.want {
				t.Fatal(got, err)
			}
		})
	}
	for _, kind := range []evm.OperationKind{evm.NativeTransfer, evm.ERC20Transfer, evm.TrustedContractCall} {
		got, err := evm.EvaluateOwnCancellation(rule, evaluationPlan(t, kind), params.Quote, true)
		if err != nil || got.Reason == evm.RulesPassed {
			t.Fatal(kind, got, err)
		}
	}
}
