package evm_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	gethparams "github.com/ethereum/go-ethereum/params"
	"os"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func nativeInput(t testing.TB) model.NativeTransferPreparation {
	t.Helper()
	scope := address.Scope{Wallet: core.WalletRef{InstanceID: "instance-1", WalletID: "wallet-A"}, Selection: chain.Selection{Chain: chain.Ref{Namespace: model.Namespace, Reference: "1"}, Profile: model.Descriptor().Ref}, KeyRef: "root-A", RootIdentityHash: [32]byte{1}, BackendID: localhd.KeyCapabilities().BackendID, Scheme: model.DerivationScheme, Prefix: model.DefaultAllocationPrefix()}
	path, _ := scope.Path(0)
	public, e := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	if e != nil {
		t.Fatal(e)
	}
	var key [33]byte
	copy(key[:], public)
	source := address.Record{Ref: address.Ref{Wallet: scope.Wallet, AddressID: "addr-A"}, OperationID: "allocate-A", Scope: scope, Path: path, PublicKey: key, NormalizedAddress: "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf", State: address.StateAllocated, Version: 1, CreatedAt: time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC)}
	gas := func(n uint64) model.GasLimit {
		v, e := model.NewGasLimit(n)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	amount := func(text string) model.Uint256 {
		v, e := model.ParseUint256(text)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	from, _ := model.ParseCanonicalAddress(source.NormalizedAddress)
	to, _ := model.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	intent, e := model.NewEVMNativeTransferIntent(model.NativeTransferFields{Scope: model.IntentScope{Selection: scope.Selection, From: source.Ref}, To: to, Amount: amount("100000000000000000"), Fees: model.EIP1559FeeBounds{MaxGasLimit: gas(50000), MaxFeePerGas: amount("30000000000"), MaxPriorityFeePerGas: amount("2000000000")}})
	if e != nil {
		t.Fatal(e)
	}
	nonce, _ := model.NewNonce(7)
	return model.NativeTransferPreparation{Intent: intent, Source: source, Capabilities: localhd.KeyCapabilities(), Parameters: model.EIP1559Parameters{From: from, Nonce: nonce, GasLimit: gas(21000), MaxFeePerGas: amount("20000000000"), MaxPriorityFeePerGas: amount("1000000000")}}
}
func requireZeroNativePlan(t testing.TB, p model.TransactionPlan, e error) {
	t.Helper()
	if e == nil || !reflect.ValueOf(p).IsZero() {
		t.Fatal("invalid work returned a partial plan", e)
	}
}
func TestNativeTransferCanonicalizeDecodeAndCanonicalHashRoundTrip(t *testing.T) {
	q := nativeInput(t)
	c := adapter.NativeTransferCodec{}
	ctx := context.Background()
	p, e := c.Canonicalize(ctx, q)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Verify(ctx, q, p); e != nil {
		t.Fatal(e)
	}
	d, e := c.Decode(ctx, p)
	if e != nil || d.Header() != p.Header() || d.Parameters() != q.Parameters || d.To() != q.Intent.Fields().To || d.Amount() != q.Intent.Fields().Amount || p.Data().Len() != 0 || p.Value() != q.Intent.Fields().Amount {
		t.Fatal("wrong native meaning", e)
	}
	binding := p.Header().Binding
	if binding.Selection != q.Source.Scope.Selection || binding.Wallet != q.Source.Ref.Wallet || binding.AddressID != q.Source.Ref.AddressID || binding.KeyRef != q.Source.Scope.KeyRef || binding.RootIdentityHash != q.Source.Scope.RootIdentityHash || binding.BackendID != q.Source.Scope.BackendID || binding.DerivationPath != q.Source.Path.String() || binding.DerivationScheme != q.Source.Scope.Scheme {
		t.Fatal("address binding lost")
	}
	bytesCodec, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		t.Fatal(e)
	}
	encoded, e := bytesCodec.EncodePlan(p)
	if e != nil {
		t.Fatal(e)
	}
	restored, e := bytesCodec.DecodePlan(encoded)
	if e != nil || c.Verify(ctx, q, restored) != nil {
		t.Fatal("CBOR roundtrip lost meaning", e)
	}
	before, e := bytesCodec.HashPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	after, e := bytesCodec.HashPlan(restored)
	if e != nil || before != after || before == (chain.PlanHash{}) {
		t.Fatal("hash drift")
	}
	// Values are detached from the preparation. A later edit cannot change Plan.
	q.Source.Scope.KeyRef = "changed"
	q.Parameters.Nonce, _ = model.NewNonce(8)
	if p.Header().Binding.KeyRef == q.Source.Scope.KeyRef || p.Parameters() == q.Parameters {
		t.Fatal("plan retained mutable input")
	}
}
func TestNativeTransferVerifyRejectsEveryBindingAndTransactionMutation(t *testing.T) {
	q := nativeInput(t)
	c := adapter.NativeTransferCodec{}
	ctx := context.Background()
	base, e := c.Canonicalize(ctx, q)
	if e != nil {
		t.Fatal(e)
	}
	// All plans below remain structurally valid, and fee edits stay inside the
	// Intent ceilings. Only comparison with the trusted exact preparation catches
	// them; computing a fresh hash of the modified plan does not authorize them.
	edits := []func(*model.PlanHeader, *model.EIP1559Parameters, *model.NativeTransferPlanFields){
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			h.Binding.Selection.Chain.Reference = "10"
		},
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			h.Binding.Wallet.InstanceID = "other"
		},
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			h.Binding.Wallet.WalletID = "other"
		},
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			h.Binding.AddressID = "other"
		},
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			h.Binding.KeyRef = "other"
		},
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			h.Binding.BackendID = "other/v1"
		},
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			h.Binding.DerivationPath = "m/1"
		},
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			h.Binding.RootIdentityHash[31]++
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			p.From = model.NewAddress([20]byte{1})
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			p.Nonce, _ = model.NewNonce(8)
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			p.GasLimit, _ = model.NewGasLimit(22000)
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			p.MaxFeePerGas, _ = model.ParseUint256("21000000000")
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.NativeTransferPlanFields) {
			p.MaxPriorityFeePerGas, _ = model.ParseUint256("1100000000")
		},
		func(_ *model.PlanHeader, _ *model.EIP1559Parameters, f *model.NativeTransferPlanFields) {
			f.To = model.NewAddress([20]byte{2})
		},
		func(_ *model.PlanHeader, _ *model.EIP1559Parameters, f *model.NativeTransferPlanFields) {
			f.Amount, _ = model.ParseUint256("100000000000000001")
		},
	}
	bytesCodec, _ := canonicalcbor.NewEVMPlanCodec()
	originalHash, _ := bytesCodec.HashPlan(base)
	for i, edit := range edits {
		h := base.Header()
		params := base.Parameters()
		fields, _ := base.NativeTransfer()
		edit(&h, &params, &fields)
		changed, e := model.NewNativeTransferPlan(h, params, fields)
		if e != nil {
			t.Fatal("mutation fixture is not structurally valid", i, e)
		}
		if c.Verify(ctx, q, changed) == nil {
			t.Fatal("mutation accepted", i)
		}
		hash, e := bytesCodec.HashPlan(changed)
		if e != nil || hash == originalHash {
			t.Fatal("mutation was not committed", i, e)
		}
	}
}
func TestNativeTransferRejectsWrongPointSenderAndCapabilities(t *testing.T) {
	base := nativeInput(t)
	c := adapter.NativeTransferCodec{}
	for i, edit := range []func(*model.NativeTransferPreparation){
		func(q *model.NativeTransferPreparation) { q.Source.PublicKey = [33]byte{2} }, // no point at x=0
		func(q *model.NativeTransferPreparation) { q.Source.PublicKey[0] = 4 },
		func(q *model.NativeTransferPreparation) {
			q.Source.NormalizedAddress = "0x1111111111111111111111111111111111111111"
			q.Parameters.From, _ = model.ParseCanonicalAddress(q.Source.NormalizedAddress)
		},
		func(q *model.NativeTransferPreparation) { q.Source.Ref.AddressID = "other" },
		func(q *model.NativeTransferPreparation) { q.Source.Scope.Selection.Chain.Namespace = "other" },
		func(q *model.NativeTransferPreparation) { q.Capabilities.Signing.Curve = "ed25519" },
		func(q *model.NativeTransferPreparation) { q.Capabilities.BackendID = "other/v1" },
		func(q *model.NativeTransferPreparation) { q.Capabilities.DerivesHardened = false },
		func(q *model.NativeTransferPreparation) { q.Capabilities.DerivesNonHardened = false },
	} {
		q := base
		edit(&q)
		p, e := c.Canonicalize(context.Background(), q)
		if e == nil {
			t.Fatal("wrong source accepted", i)
		}
		requireZeroNativePlan(t, p, e)
	}
}
func TestNativeTransferDecodeRejectsOtherOperationsAndInsufficientGas(t *testing.T) {
	q := nativeInput(t)
	c := adapter.NativeTransferCodec{}
	ctx := context.Background()
	base, e := c.Canonicalize(ctx, q)
	if e != nil {
		t.Fatal(e)
	}
	empty, _ := model.NewCalldata(nil)
	data, _ := model.ParseCalldata("0xdeadbeef")
	tokenData, _ := model.NewCalldata(make([]byte, 68))
	zero, _ := model.ParseUint256("0")
	emptyCall, _ := model.NewTrustedContractCallPlan(base.Header(), base.Parameters(), model.TrustedContractCallPlanFields{ContractAddress: base.To(), NativeValue: base.Value(), Data: empty})
	call, _ := model.NewTrustedContractCallPlan(base.Header(), base.Parameters(), model.TrustedContractCallPlanFields{ContractAddress: base.To(), NativeValue: base.Value(), Data: data})
	token, _ := model.NewERC20TransferPlan(base.Header(), base.Parameters(), model.ERC20TransferPlanFields{TokenContract: base.To(), Recipient: base.To(), Amount: zero, Data: tokenData})
	params := base.Parameters()
	params.GasLimit, _ = model.NewGasLimit(20999)
	tooSmall, e := model.NewNativeTransferPlan(base.Header(), params, model.NativeTransferPlanFields{To: base.To(), Amount: base.Value()})
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range []model.TransactionPlan{{}, emptyCall, call, token, tooSmall} {
		d, e := c.Decode(ctx, p)
		if e == nil || d != (model.DecodedNativeTransfer{}) {
			t.Fatal("wrong branch/gas returned native meaning")
		}
		if c.Verify(ctx, q, p) == nil {
			t.Fatal("wrong branch/gas verified")
		}
	}
}
func TestNativeTransferExplicitZeroAndIntegerBoundaries(t *testing.T) {
	q := nativeInput(t)
	c := adapter.NativeTransferCodec{}
	f := q.Intent.Fields()
	f.Amount, _ = model.ParseUint256("0")
	f.To = model.NewAddress([20]byte{})
	f.Fees.MaxFeePerGas, _ = model.ParseUint256("0")
	f.Fees.MaxPriorityFeePerGas = f.Fees.MaxFeePerGas
	q.Intent, _ = model.NewEVMNativeTransferIntent(f)
	q.Parameters.MaxFeePerGas = f.Fees.MaxFeePerGas
	q.Parameters.MaxPriorityFeePerGas = f.Fees.MaxFeePerGas
	q.Parameters.Nonce, _ = model.NewNonce(0)
	p, e := c.Canonicalize(context.Background(), q)
	if e != nil || !p.Value().IsZero() || p.To() != f.To || c.Verify(context.Background(), q, p) != nil {
		t.Fatal("explicit zeros rejected", e)
	}
	// Zero/burn/network permission is a later policy decision. This is public
	// semantics, not an assertion that a zero-fee transaction can execute.
	max := "115792089237316195423570985008687907853269984665640564039457584007913129639935"
	f.Amount, _ = model.ParseUint256(max)
	q.Intent, e = model.NewEVMNativeTransferIntent(f)
	if e != nil {
		t.Fatal(e)
	}
	q.Parameters.Nonce, _ = model.NewNonce(^uint64(0) - 1)
	p, e = c.Canonicalize(context.Background(), q)
	if e != nil || c.Verify(context.Background(), q, p) != nil {
		t.Fatal("max integer truncated", e)
	}
}
func TestNativeTransferContextAndConcurrentReadOnlyUse(t *testing.T) {
	q := nativeInput(t)
	c := adapter.NativeTransferCodec{}
	p, e := c.Canonicalize(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, ctx} {
		out, e := c.Canonicalize(ctx, q)
		requireZeroNativePlan(t, out, e)
		d, e := c.Decode(ctx, p)
		if e == nil || d != (model.DecodedNativeTransfer{}) {
			t.Fatal("canceled decode escaped")
		}
		if c.Verify(ctx, q, p) == nil {
			t.Fatal("canceled verify succeeded")
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 25 {
				out, e := c.Canonicalize(context.Background(), q)
				if e != nil || c.Verify(context.Background(), q, out) != nil {
					t.Error("concurrent failure", e)
				}
			}
		})
	}
	wg.Wait()

}

// Deterministic cancellation at each entry/publication checkpoint, with a real
// parent cancellation signal. No production context or clock test hook exists.
type nativeCancelAt struct {
	context.Context
	cancel context.CancelFunc
	at     uint32
	checks atomic.Uint32
}

func (c *nativeCancelAt) Err() error {
	if c.checks.Add(1) == c.at {
		c.cancel()
	}
	return c.Context.Err()
}
func TestNativeTransferCancellationAtEveryPublicationCheckpoint(t *testing.T) {
	q := nativeInput(t)
	codec := adapter.NativeTransferCodec{}
	plan, e := codec.Canonicalize(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	for at := uint32(1); at <= 7; at++ {
		parent, cancel := context.WithCancel(context.Background())
		ctx := &nativeCancelAt{Context: parent, cancel: cancel, at: at}
		if at <= 4 {
			p, e := codec.Canonicalize(ctx, q)
			requireZeroNativePlan(t, p, e)
		}
		cancel()
		parent, cancel = context.WithCancel(context.Background())
		ctx = &nativeCancelAt{Context: parent, cancel: cancel, at: at}
		if at <= 2 {
			d, e := codec.Decode(ctx, plan)
			if e == nil || d != (model.DecodedNativeTransfer{}) {
				t.Fatal("partial decode escaped", at)
			}
		}
		cancel()
		parent, cancel = context.WithCancel(context.Background())
		ctx = &nativeCancelAt{Context: parent, cancel: cancel, at: at}
		if codec.Verify(ctx, q, plan) == nil {
			t.Fatal("canceled verification succeeded", at)
		}
		cancel()
	}
}

type nativePlanVector struct {
	Name    string
	Input   struct{ Operation, ChainID, Nonce, From, To, Amount, NativeValue, Data, GasLimit, Fee, Tip string }
	CBORHex string
	HashHex string
}

func nativePlanVectors(t testing.TB) []nativePlanVector {
	t.Helper()
	b, e := os.ReadFile("../../canonicalcbor/testdata/evm-plan-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var f struct{ Vectors []nativePlanVector }
	if e = json.Unmarshal(b, &f); e != nil || len(f.Vectors) != 6 {
		t.Fatal("frozen vectors unavailable", e)
	}
	return f.Vectors
}
func TestNativeTransferDecodeMatchesFrozenIndependentPlanVectors(t *testing.T) {
	bytesCodec, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		t.Fatal(e)
	}
	codec := adapter.NativeTransferCodec{}
	count := 0
	for _, v := range nativePlanVectors(t) {
		if v.Input.Operation != string(model.NativeTransfer) {
			continue
		}
		count++
		encoded, e := hex.DecodeString(v.CBORHex)
		if e != nil {
			t.Fatal(e)
		}
		p, e := bytesCodec.DecodePlan(encoded)
		if e != nil {
			t.Fatal(e)
		}
		d, e := codec.Decode(context.Background(), p)
		if e != nil {
			t.Fatal(e)
		}
		from, _ := d.Parameters().From.Hex()
		to, _ := d.To().Hex()
		amount, _ := d.Amount().Decimal()
		nonce, _ := d.Parameters().Nonce.Uint64()
		gas, _ := d.Parameters().GasLimit.Uint64()
		fee, _ := d.Parameters().MaxFeePerGas.Decimal()
		tip, _ := d.Parameters().MaxPriorityFeePerGas.Decimal()
		if d.Header().Binding.Selection.Chain.Reference != v.Input.ChainID || from != v.Input.From || to != v.Input.To || amount != v.Input.Amount || strconv.FormatUint(nonce, 10) != v.Input.Nonce || strconv.FormatUint(gas, 10) != v.Input.GasLimit || fee != v.Input.Fee || tip != v.Input.Tip {
			t.Fatal("independent native meaning differs", v.Name)
		}
		hash, e := bytesCodec.HashPlan(p)
		if e != nil || hex.EncodeToString(hash[:]) != v.HashHex {
			t.Fatal("frozen hash changed")
		}
	}
	if count != 2 {
		t.Fatal("native vector coverage changed")
	}
}
func FuzzNativeTransferPlanAgreement(f *testing.F) {
	f.Add([]byte{1}, uint64(0), uint32(0), uint8(0))
	f.Add(make([]byte, 32), uint64(7), uint32(100), uint8(7))
	f.Add([]byte{255}, ^uint64(0), uint32(1), uint8(2))
	bytesCodec, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	codec := adapter.NativeTransferCodec{}
	f.Fuzz(func(t *testing.T, input []byte, nonce uint64, offset uint32, bit uint8) {
		q := nativeInput(t)
		fields := q.Intent.Fields()
		var value [32]byte
		copy(value[:], input)
		fields.Amount = model.Uint256FromBytes(value)
		var to [20]byte
		copy(to[:], input)
		fields.To = model.NewAddress(to)
		intent, err := model.NewEVMNativeTransferIntent(fields)
		if err != nil {
			return
		}
		q.Intent = intent
		q.Parameters.Nonce, err = model.NewNonce(nonce)
		if err != nil {
			p, e := codec.Canonicalize(context.Background(), q)
			requireZeroNativePlan(t, p, e)
			return
		}
		p, e := codec.Canonicalize(context.Background(), q)
		if e != nil || codec.Verify(context.Background(), q, p) != nil {
			t.Fatal("valid public preparation failed", e)
		}
		encoded, e := bytesCodec.EncodePlan(p)
		if e != nil {
			t.Fatal(e)
		}
		encoded[int(offset)%len(encoded)] ^= 1 << (bit % 8)
		changed, e := bytesCodec.DecodePlan(encoded)
		if e != nil {
			return
		}
		if codec.Verify(context.Background(), q, changed) == nil {
			t.Fatal("mutated canonical plan matched original intent/parameters")
		}
	})
}
func FuzzNativeTransferSemanticDecode(f *testing.F) {
	for _, v := range nativePlanVectors(f) {
		b, e := hex.DecodeString(v.CBORHex)
		if e != nil {
			f.Fatal(e)
		}
		f.Add(b)
	}
	bytesCodec, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	codec := adapter.NativeTransferCodec{}
	f.Fuzz(func(t *testing.T, b []byte) {
		p, e := bytesCodec.DecodePlan(b)
		if e != nil {
			return
		}
		d, e := codec.Decode(context.Background(), p)
		gas, _ := p.Parameters().GasLimit.Uint64()
		want := p.OperationKind() == model.NativeTransfer && gas >= model.NativeTransferBaseGas
		if e != nil {
			if want || d != (model.DecodedNativeTransfer{}) {
				t.Fatal("invalid/partial native decode", e)
			}
			return
		}
		if !want || d.Validate() != nil || d.Header() != p.Header() || d.Parameters() != p.Parameters() || d.To() != p.To() || d.Amount() != p.Value() || p.Data().Len() != 0 {
			t.Fatal("wrong operation interpreted as native transfer")
		}
	})
}

func TestNativeTransferBaseGasMatchesPinnedGeth(t *testing.T) {
	if model.NativeTransferBaseGas != gethparams.TxGas {
		t.Fatal("native base gas drifted from reviewed SDK")
	}
}
