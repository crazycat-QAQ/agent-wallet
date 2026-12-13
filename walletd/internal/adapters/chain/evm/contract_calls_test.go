package evm_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func tokenInput(t testing.TB) model.ERC20TransferPreparation {
	t.Helper()
	n := nativeInput(t)
	f := n.Intent.Fields()
	f.Fees.MaxGasLimit, _ = model.NewGasLimit(300000)
	token, _ := model.ParseCanonicalAddress("0x2222222222222222222222222222222222222222")
	amount, _ := model.ParseUint256("10000000")
	intent, e := model.NewERC20TransferIntent(model.ERC20TransferFields{Scope: f.Scope, TokenContract: token, To: f.To, Amount: amount, Fees: f.Fees})
	if e != nil {
		t.Fatal(e)
	}
	p := n.Parameters
	p.GasLimit, _ = model.NewGasLimit(100000)
	return model.ERC20TransferPreparation{Intent: intent, Source: n.Source, Capabilities: n.Capabilities, Parameters: p}
}
func callInput(t testing.TB, data model.Calldata) model.TrustedContractCallPreparation {
	t.Helper()
	n := nativeInput(t)
	f := n.Intent.Fields()
	f.Fees.MaxGasLimit, _ = model.NewGasLimit(300000)
	intent, e := model.NewEVMTrustedContractCallIntent(model.TrustedContractCallFields{Scope: f.Scope, ContractAddress: f.To, NativeValue: f.Amount, Calldata: data, Fees: f.Fees})
	if e != nil {
		t.Fatal(e)
	}
	p := n.Parameters
	p.GasLimit, _ = model.NewGasLimit(100000)
	return model.TrustedContractCallPreparation{Intent: intent, Source: n.Source, Capabilities: n.Capabilities, Parameters: p}
}

type transferVector struct{ Name, Recipient, Amount, DataHex string }

func transferVectors(t testing.TB) []transferVector {
	t.Helper()
	raw, e := os.ReadFile("testdata/contract-call-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Schema  string
		Vectors []transferVector
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Schema != "walletd/erc20-transfer-abi/v1" || len(doc.Vectors) != 8 {
		t.Fatal("bad independent ABI corpus")
	}
	return doc.Vectors
}
func transferArgs(t testing.TB, v transferVector) model.ERC20TransferArguments {
	t.Helper()
	to, e := model.ParseCanonicalAddress(v.Recipient)
	if e != nil {
		t.Fatal(e)
	}
	amount, e := model.ParseUint256(v.Amount)
	if e != nil {
		t.Fatal(e)
	}
	return model.ERC20TransferArguments{Recipient: to, Amount: amount}
}
func TestERC20TransferABIMatchesIndependentVectors(t *testing.T) {
	c := adapter.ERC20TransferCodec{}
	ctx := context.Background()
	for _, v := range transferVectors(t) {
		args := transferArgs(t, v)
		data, e := c.EncodeTransfer(ctx, args)
		if e != nil {
			t.Fatal(e)
		}
		text, _ := data.Hex()
		if text != v.DataHex {
			t.Fatal("independent ABI mismatch", v.Name)
		}
		parsed, e := c.DecodeTransfer(ctx, data)
		if e != nil || parsed != args {
			t.Fatal("independent args mismatch", v.Name, e)
		}
		raw, _ := data.Bytes()
		raw[0] ^= 1
		again, _ := data.Hex()
		if again != v.DataHex {
			t.Fatal("ABI result buffer escaped")
		}
	}
	for _, args := range []model.ERC20TransferArguments{{}, {Recipient: model.NewAddress([20]byte{})}} {
		out, e := c.EncodeTransfer(ctx, args)
		if e == nil || !reflect.ValueOf(out).IsZero() {
			t.Fatal("missing args returned calldata")
		}
	}
}
func TestERC20TransferStrictSelectorLengthAndCanonicalAddressPadding(t *testing.T) {
	c := adapter.ERC20TransferCodec{}
	ctx := context.Background()
	data, e := c.EncodeTransfer(ctx, transferArgs(t, transferVectors(t)[2]))
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := data.Bytes()
	variants := [][]byte{nil, raw[:3], raw[:4], raw[:36], raw[:67], append(bytes.Clone(raw), 0), append(bytes.Clone(raw), make([]byte, 32)...), make([]byte, model.MaxCalldataBytes)}
	for _, selector := range []string{"095ea7b3", "23b872dd", "42842e0e", "00000000", "ffffffff"} {
		bad := bytes.Clone(raw)
		prefix, _ := hex.DecodeString(selector)
		copy(bad, prefix)
		variants = append(variants, bad)
	}
	for index := 4; index < 16; index++ {
		bad := bytes.Clone(raw)
		bad[index] = 1
		variants = append(variants, bad)
	}
	for i, bad := range variants {
		input, e := model.NewCalldata(bad)
		if e != nil {
			t.Fatal(e)
		}
		args, e := c.DecodeTransfer(ctx, input)
		if e == nil || args != (model.ERC20TransferArguments{}) {
			t.Fatal("noncanonical ABI accepted", i)
		}
	}
	if _, e = c.DecodeTransfer(ctx, model.Calldata{}); e == nil {
		t.Fatal("missing data accepted")
	}
}
func TestERC20TransferPlanDecodeVerifiesABIAndDeclaredDetails(t *testing.T) {
	q := tokenInput(t)
	c := adapter.ERC20TransferCodec{}
	ctx := context.Background()
	p, e := c.Canonicalize(ctx, q)
	if e != nil {
		t.Fatal(e)
	}
	d, e := c.Decode(ctx, p)
	if e != nil || c.Verify(ctx, q, p) != nil {
		t.Fatal(e)
	}
	f := q.Intent.Fields()
	if !p.Value().IsZero() || p.To() != f.TokenContract || d.TokenContract() != f.TokenContract || d.Recipient() != f.To || d.Amount() != f.Amount || d.AccountingMode() != model.TransferAccounting {
		t.Fatal("wrong token operation")
	}
	fields, _ := p.ERC20Transfer()
	for _, edit := range []func(*model.ERC20TransferPlanFields){func(f *model.ERC20TransferPlanFields) { f.Recipient = model.NewAddress([20]byte{3}) }, func(f *model.ERC20TransferPlanFields) { f.Amount, _ = model.ParseUint256("10000001") }, func(f *model.ERC20TransferPlanFields) {
		raw, _ := f.Data.Bytes()
		raw[0] ^= 1
		f.Data, _ = model.NewCalldata(raw)
	}, func(f *model.ERC20TransferPlanFields) {
		raw, _ := f.Data.Bytes()
		raw[4] = 1
		f.Data, _ = model.NewCalldata(raw)
	}} {
		bad := fields
		edit(&bad)
		changed, e := model.NewERC20TransferPlan(p.Header(), p.Parameters(), bad)
		if e != nil {
			t.Fatal("structural fixture invalid", e)
		}
		if out, e := c.Decode(ctx, changed); e == nil || out != (model.DecodedERC20Transfer{}) {
			t.Fatal("ABI/details mismatch accepted")
		}
		if c.Verify(ctx, q, changed) == nil {
			t.Fatal("mismatched plan verified")
		}
	}
}
func TestContractCodecsRoundTripCanonicalCBORAndFrozenMeaning(t *testing.T) {
	bytesCodec, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		t.Fatal(e)
	}
	token := adapter.ERC20TransferCodec{}
	call := adapter.TrustedContractCallCodec{}
	ctx := context.Background()
	checked := 0
	for _, v := range nativePlanVectors(t) {
		if v.Input.Operation == string(model.NativeTransfer) {
			continue
		}
		raw, _ := hex.DecodeString(v.CBORHex)
		p, e := bytesCodec.DecodePlan(raw)
		if e != nil {
			t.Fatal(e)
		}
		switch p.OperationKind() {
		case model.ERC20Transfer:
			d, e := token.Decode(ctx, p)
			if e != nil {
				t.Fatal(e)
			}
			amount, _ := d.Amount().Decimal()
			contract, _ := d.TokenContract().Hex()
			recipient, _ := d.Recipient().Hex()
			if amount != v.Input.Amount || contract != v.Input.To || recipient != "0x"+strings.Repeat("33", 20) {
				t.Fatal("frozen ERC20 meaning changed")
			}
		case model.TrustedContractCall:
			d, e := call.Decode(ctx, p)
			if e != nil {
				t.Fatal(e)
			}
			data, _ := d.Data().Hex()
			value, _ := d.NativeValue().Decimal()
			contract, _ := d.ContractAddress().Hex()
			if data != v.Input.Data || value != v.Input.NativeValue || contract != v.Input.To || d.AccountingMode() != model.OuterTransactionOnly {
				t.Fatal("frozen outer meaning changed")
			}
		}
		hash, e := bytesCodec.HashPlan(p)
		if e != nil || hex.EncodeToString(hash[:]) != v.HashHex {
			t.Fatal("frozen hash changed")
		}
		checked++
	}
	if checked != 4 {
		t.Fatal("lost cross-branch independent vectors")
	}
	q := tokenInput(t)
	p, e := token.Canonicalize(ctx, q)
	if e != nil {
		t.Fatal(e)
	}
	encoded, e := bytesCodec.EncodePlan(p)
	if e != nil {
		t.Fatal(e)
	}
	restored, e := bytesCodec.DecodePlan(encoded)
	if e != nil || token.Verify(ctx, q, restored) != nil {
		t.Fatal("token CBOR roundtrip")
	}
}
func TestTrustedCallPreservesArbitraryBoundedDataAndOuterAccounting(t *testing.T) {
	c := adapter.TrustedContractCallCodec{}
	ctx := context.Background()
	token := adapter.ERC20TransferCodec{}
	tq := tokenInput(t)
	transfer, e := token.EncodeTransfer(ctx, model.ERC20TransferArguments{Recipient: tq.Intent.Fields().To, Amount: tq.Intent.Fields().Amount})
	if e != nil {
		t.Fatal(e)
	}
	erc20Bytes, _ := transfer.Bytes()
	inputs := [][]byte{nil, {1}, {1, 2}, {1, 2, 3}, {0xde, 0xad, 0xbe, 0xef}, erc20Bytes, bytes.Repeat([]byte{0xff}, model.MaxCalldataBytes)}
	for _, selector := range []string{"095ea7b3", "23b872dd", "ac9650d8", "ffffffff"} {
		b, _ := hex.DecodeString(selector)
		inputs = append(inputs, b)
	}
	for _, raw := range inputs {
		data, e := model.NewCalldata(raw)
		if e != nil {
			t.Fatal(e)
		}
		q := callInput(t, data)
		p, e := c.Canonicalize(ctx, q)
		if e != nil {
			t.Fatal(e)
		}
		d, e := c.Decode(ctx, p)
		if e != nil || c.Verify(ctx, q, p) != nil {
			t.Fatal("trusted data rejected", len(raw), e)
		}
		if !p.Data().Equal(data) || !d.Data().Equal(data) || p.AccountingMode() != model.OuterTransactionOnly || d.NativeValue() != q.Intent.Fields().NativeValue {
			t.Fatal("outer data/value lost")
		}
		if _, e = p.NativeTransfer(); e == nil {
			t.Fatal("trusted call became native")
		}
		if _, e = p.ERC20Transfer(); e == nil {
			t.Fatal("trusted call gained invented token accounting")
		}
		if _, e = token.Decode(ctx, p); e == nil {
			t.Fatal("trusted call silently promoted to token transfer")
		}

		if _, ok := reflect.TypeFor[model.DecodedTrustedContractCall]().MethodByName("Amount"); ok {
			t.Fatal("invented token amount getter")
		}
		if len(raw) > 0 {
			copyData, _ := d.Data().Bytes()
			copyData[0] ^= 1
			if !d.Data().Equal(data) {
				t.Fatal("decoded data borrowed mutable output")
			}
		}
	}
	if _, e := model.NewCalldata(make([]byte, model.MaxCalldataBytes+1)); e == nil {
		t.Fatal("oversized raw call accepted")
	}
}

func TestContractVerifyRejectsEveryBindingAndSelectedParameterMutation(t *testing.T) {
	ctx := context.Background()
	token := adapter.ERC20TransferCodec{}
	call := adapter.TrustedContractCallCodec{}
	tq := tokenInput(t)
	data, _ := model.ParseCalldata("0xdeadbeef")
	cq := callInput(t, data)
	tp, e := token.Canonicalize(ctx, tq)
	if e != nil {
		t.Fatal(e)
	}
	cp, e := call.Canonicalize(ctx, cq)
	if e != nil {
		t.Fatal(e)
	}
	edits := []func(*model.PlanHeader, *model.EIP1559Parameters){
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.Selection.Chain.Reference = "10" },
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.Wallet.InstanceID = "other" },
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.Wallet.WalletID = "other" },
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.AddressID = "other" },
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.KeyRef = "other" },
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.BackendID = "other/v1" },
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.DerivationPath = "m/1" },
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.RootIdentityHash[31]++ },
		func(_ *model.PlanHeader, p *model.EIP1559Parameters) { p.From = model.NewAddress([20]byte{1}) },
		func(_ *model.PlanHeader, p *model.EIP1559Parameters) { p.Nonce, _ = model.NewNonce(8) },
		func(_ *model.PlanHeader, p *model.EIP1559Parameters) { p.GasLimit, _ = model.NewGasLimit(110000) },
		func(_ *model.PlanHeader, p *model.EIP1559Parameters) {
			p.MaxFeePerGas, _ = model.ParseUint256("21000000000")
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters) {
			p.MaxPriorityFeePerGas, _ = model.ParseUint256("1100000000")
		},
	}
	bytesCodec, _ := canonicalcbor.NewEVMPlanCodec()
	tokenHash, _ := bytesCodec.HashPlan(tp)
	callHash, _ := bytesCodec.HashPlan(cp)
	for i, edit := range edits {
		h := tp.Header()
		p := tp.Parameters()
		edit(&h, &p)
		fields, _ := tp.ERC20Transfer()
		changed, e := model.NewERC20TransferPlan(h, p, fields)
		if e != nil {
			t.Fatal("invalid mutation fixture", i, e)
		}
		if token.Verify(ctx, tq, changed) == nil {
			t.Fatal("token mutation accepted", i)
		}
		hash, e := bytesCodec.HashPlan(changed)
		if e != nil || hash == tokenHash {
			t.Fatal("token hash did not bind mutation", i)
		}
		h = cp.Header()
		p = cp.Parameters()
		edit(&h, &p)
		cf, _ := cp.TrustedContractCall()
		changed, e = model.NewTrustedContractCallPlan(h, p, cf)
		if e != nil {
			t.Fatal("invalid call mutation", i, e)
		}
		if call.Verify(ctx, cq, changed) == nil {
			t.Fatal("call mutation accepted", i)
		}
		hash, e = bytesCodec.HashPlan(changed)
		if e != nil || hash == callHash {
			t.Fatal("call hash did not bind mutation", i)
		}
	}
	for _, edit := range []func(*model.ERC20TransferPlanFields){func(f *model.ERC20TransferPlanFields) { f.TokenContract = model.NewAddress([20]byte{4}) }, func(f *model.ERC20TransferPlanFields) { f.Recipient = model.NewAddress([20]byte{5}) }, func(f *model.ERC20TransferPlanFields) { f.Amount, _ = model.ParseUint256("10000001") }} {
		f, _ := tp.ERC20Transfer()
		edit(&f)
		f.Data, e = token.EncodeTransfer(ctx, model.ERC20TransferArguments{Recipient: f.Recipient, Amount: f.Amount})
		if e != nil {
			t.Fatal(e)
		}
		p, e := model.NewERC20TransferPlan(tp.Header(), tp.Parameters(), f)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = token.Decode(ctx, p); e != nil {
			t.Fatal("valid changed token semantics rejected", e)
		}
		if token.Verify(ctx, tq, p) == nil {
			t.Fatal("changed recipient/amount/contract matched original intent")
		}
	}
	for _, edit := range []func(*model.TrustedContractCallPlanFields){func(f *model.TrustedContractCallPlanFields) { f.ContractAddress = model.NewAddress([20]byte{4}) }, func(f *model.TrustedContractCallPlanFields) {
		f.NativeValue, _ = model.ParseUint256("100000000000000001")
	}, func(f *model.TrustedContractCallPlanFields) {
		raw, _ := f.Data.Bytes()
		raw[0] ^= 1
		f.Data, _ = model.NewCalldata(raw)
	}} {
		f, _ := cp.TrustedContractCall()
		edit(&f)
		p, e := model.NewTrustedContractCallPlan(cp.Header(), cp.Parameters(), f)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = call.Decode(ctx, p); e != nil {
			t.Fatal(e)
		}
		if call.Verify(ctx, cq, p) == nil {
			t.Fatal("changed outer transaction matched original intent")
		}
	}
}
func TestContractCodecsRejectWrongSourcesAndKeepFailureResultsZero(t *testing.T) {
	token := adapter.ERC20TransferCodec{}
	call := adapter.TrustedContractCallCodec{}
	data, _ := model.ParseCalldata("0x01")
	ctx := context.Background()
	for _, which := range []string{"token", "call"} {
		for _, what := range []string{"point", "sender", "reference", "chain", "curve", "floor", "ceiling"} {
			tq := tokenInput(t)
			cq := callInput(t, data)
			switch what {
			case "point":
				tq.Source.PublicKey = [33]byte{2}
				cq.Source.PublicKey = [33]byte{2}
			case "sender":
				text := "0x1111111111111111111111111111111111111111"
				tq.Source.NormalizedAddress = text
				cq.Source.NormalizedAddress = text
				from, _ := model.ParseCanonicalAddress(text)
				tq.Parameters.From = from
				cq.Parameters.From = from
			case "reference":
				tq.Source.Ref.AddressID = "other"
				cq.Source.Ref.AddressID = "other"
			case "chain":
				tq.Source.Scope.Selection.Chain.Namespace = "other"
				cq.Source.Scope.Selection.Chain.Namespace = "other"
			case "curve":
				tq.Capabilities.Signing.Curve = "ed25519"
				cq.Capabilities.Signing.Curve = "ed25519"
			case "floor":
				tq.Parameters.GasLimit, _ = model.NewGasLimit(20999)
				cq.Parameters.GasLimit = tq.Parameters.GasLimit
			case "ceiling":
				tq.Parameters.MaxFeePerGas, _ = model.ParseUint256("30000000001")
				cq.Parameters.MaxFeePerGas = tq.Parameters.MaxFeePerGas
			}
			var p model.TransactionPlan
			var e error
			if which == "token" {
				p, e = token.Canonicalize(ctx, tq)
			} else {
				p, e = call.Canonicalize(ctx, cq)
			}
			requireZeroNativePlan(t, p, e)
		}
	}
	tq := tokenInput(t)
	tp, e := token.Canonicalize(ctx, tq)
	if e != nil {
		t.Fatal(e)
	}
	cq := callInput(t, data)
	cp, e := call.Canonicalize(ctx, cq)
	if e != nil {
		t.Fatal(e)
	}
	n := nativeInput(t)
	np, e := (adapter.NativeTransferCodec{}).Canonicalize(ctx, n)
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range []model.TransactionPlan{{}, cp, np} {
		if d, e := token.Decode(ctx, p); e == nil || d != (model.DecodedERC20Transfer{}) {
			t.Fatal("wrong branch released token meaning")
		}
	}
	for _, p := range []model.TransactionPlan{{}, tp, np} {
		if d, e := call.Decode(ctx, p); e == nil || !reflect.ValueOf(d).IsZero() {
			t.Fatal("wrong branch released outer meaning")
		}
	}
}
func TestContractCodecsContextPublicationAndConcurrentReuse(t *testing.T) {
	token := adapter.ERC20TransferCodec{}
	call := adapter.TrustedContractCallCodec{}
	data, _ := model.ParseCalldata("0x095ea7b3")
	tq := tokenInput(t)
	cq := callInput(t, data)
	ctx := context.Background()
	tp, e := token.Canonicalize(ctx, tq)
	if e != nil {
		t.Fatal(e)
	}
	cp, e := call.Canonicalize(ctx, cq)
	if e != nil {
		t.Fatal(e)
	}
	args := model.ERC20TransferArguments{Recipient: tq.Intent.Fields().To, Amount: tq.Intent.Fields().Amount}
	encoded, e := token.EncodeTransfer(ctx, args)
	if e != nil {
		t.Fatal(e)
	}
	// Expected Context.Err checkpoints include the public point and ABI wrappers.
	checks := []struct {
		n   uint32
		run func(context.Context) error
	}{
		{2, func(ctx context.Context) error {
			d, e := token.EncodeTransfer(ctx, args)
			if e != nil && !reflect.ValueOf(d).IsZero() {
				t.Fatal("partial ABI output")
			}
			return e
		}},
		{2, func(ctx context.Context) error {
			a, e := token.DecodeTransfer(ctx, encoded)
			if e != nil && a != (model.ERC20TransferArguments{}) {
				t.Fatal("partial ABI args")
			}
			return e
		}},
		{6, func(ctx context.Context) error {
			p, e := token.Canonicalize(ctx, tq)
			if e != nil && !reflect.ValueOf(p).IsZero() {
				t.Fatal("partial token plan")
			}
			return e
		}},
		{4, func(ctx context.Context) error {
			d, e := token.Decode(ctx, tp)
			if e != nil && d != (model.DecodedERC20Transfer{}) {
				t.Fatal("partial token decode")
			}
			return e
		}},
		{11, func(ctx context.Context) error { return token.Verify(ctx, tq, tp) }},
		{4, func(ctx context.Context) error {
			p, e := call.Canonicalize(ctx, cq)
			if e != nil && !reflect.ValueOf(p).IsZero() {
				t.Fatal("partial call plan")
			}
			return e
		}},
		{2, func(ctx context.Context) error {
			d, e := call.Decode(ctx, cp)
			if e != nil && !reflect.ValueOf(d).IsZero() {
				t.Fatal("partial call decode")
			}
			return e
		}},
		{7, func(ctx context.Context) error { return call.Verify(ctx, cq, cp) }},
	}
	for _, check := range checks {
		if check.run(nil) == nil {
			t.Fatal("nil context accepted")
		}
		for at := uint32(1); at <= check.n; at++ {
			parent, cancel := context.WithCancel(ctx)
			instrumented := &nativeCancelAt{Context: parent, cancel: cancel, at: at}
			e := check.run(instrumented)
			cancel()
			if e == nil {
				t.Fatal("canceled result escaped", check.n, at)
			}
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				p, e := token.Canonicalize(ctx, tq)
				if e != nil || token.Verify(ctx, tq, p) != nil {
					t.Error("concurrent token failure", e)
				}
				p, e = call.Canonicalize(ctx, cq)
				if e != nil || call.Verify(ctx, cq, p) != nil {
					t.Error("concurrent call failure", e)
				}
			}
		})
	}
	wg.Wait()
}

func TestContractExplicitZerosMaximumTokenAndCalldataOwnership(t *testing.T) {
	token := adapter.ERC20TransferCodec{}
	ctx := context.Background()
	q := tokenInput(t)
	f := q.Intent.Fields()
	f.Amount, _ = model.ParseUint256("115792089237316195423570985008687907853269984665640564039457584007913129639935")
	f.To = model.NewAddress([20]byte{})
	q.Intent, _ = model.NewERC20TransferIntent(f)
	// Maximum token units plus NONZERO native gas is valid: different assets.
	p, e := token.Canonicalize(ctx, q)
	if e != nil || token.Verify(ctx, q, p) != nil {
		t.Fatal("token/native units mixed", e)
	}
	d, e := token.Decode(ctx, p)
	if e != nil || d.Amount() != f.Amount || !p.Value().IsZero() {
		t.Fatal("token maximum truncated", e)
	}
	f.Amount, _ = model.ParseUint256("0")
	q.Intent, _ = model.NewERC20TransferIntent(f)
	p, e = token.Canonicalize(ctx, q)
	if e != nil || token.Verify(ctx, q, p) != nil {
		t.Fatal("zero token transfer rejected", e)
	}
	raw := []byte{0xde, 0xad, 0xbe, 0xef}
	data, _ := model.NewCalldata(raw)
	cq := callInput(t, data)
	call := adapter.TrustedContractCallCodec{}
	cp, e := call.Canonicalize(ctx, cq)
	if e != nil {
		t.Fatal(e)
	}
	raw[0] = 0
	view := cq.Intent.Fields().Calldata
	_ = view.UnmarshalText([]byte("0x01"))
	if !cp.Data().Equal(data) || call.Verify(ctx, cq, cp) != nil {
		t.Fatal("outer data changed through input alias")
	}
	wire, _ := canonicalcbor.NewEVMPlanCodec()
	maxData, _ := model.NewCalldata(bytes.Repeat([]byte{0xff}, model.MaxCalldataBytes))
	cq = callInput(t, maxData)
	cp, e = call.Canonicalize(ctx, cq)
	if e != nil {
		t.Fatal(e)
	}
	encoded, e := wire.EncodePlan(cp)
	if e != nil || len(encoded) > canonicalcbor.MaxEVMPlanEncodedBytes {
		t.Fatal("maximum call exceeded plan bound", e)
	}
	restored, e := wire.DecodePlan(encoded)
	if e != nil || call.Verify(ctx, cq, restored) != nil {
		t.Fatal("maximum data lost on wire", e)
	}
}
