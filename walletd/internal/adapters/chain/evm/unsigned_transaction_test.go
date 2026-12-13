package evm_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/core/types"
	crypto "github.com/ethereum/go-ethereum/crypto"
)

type unsignedVector struct {
	Name, PlanVector, UnsignedHex, SigningDigestHex string
	Input                                           *struct {
		Operation, ChainID, Nonce, From, To, Amount, NativeValue, Data, GasLimit, Fee, Tip, DataRepeatHex string
		DataRepeatCount                                                                                   int
	}
}

func unsignedVectors(t testing.TB) []unsignedVector {
	t.Helper()
	raw, e := os.ReadFile("testdata/eip1559-unsigned-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Schema  string
		Vectors []unsignedVector
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Schema != "walletd/eip1559-unsigned/v1" || len(doc.Vectors) != 14 {
		t.Fatal("bad unsigned corpus")
	}
	return doc.Vectors
}
func unsignedVectorPlan(t testing.TB, v unsignedVector) model.TransactionPlan {
	t.Helper()
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		t.Fatal(e)
	}
	for _, old := range nativePlanVectors(t) {
		if old.Name == v.PlanVector {
			raw, _ := hex.DecodeString(old.CBORHex)
			p, e := wire.DecodePlan(raw)
			if e != nil {
				t.Fatal(e)
			}
			return p
		}
	}
	if v.Input == nil {
		t.Fatal("missing unsigned vector input")
	}
	var h model.PlanHeader
	for _, old := range nativePlanVectors(t) {
		if old.Name == "native" {
			raw, _ := hex.DecodeString(old.CBORHex)
			p, e := wire.DecodePlan(raw)
			if e != nil {
				t.Fatal(e)
			}
			h = p.Header()
			break
		}
	}
	i := v.Input
	h.Binding.Selection.Chain.Reference = i.ChainID
	number := func(text string) model.Uint256 {
		n, e := model.ParseUint256(text)
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	address := func(text string) model.Address {
		a, e := model.ParseCanonicalAddress(text)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	nonceValue, e := strconv.ParseUint(i.Nonce, 10, 64)
	if e != nil {
		t.Fatal(e)
	}
	nonce, e := model.NewNonce(nonceValue)
	if e != nil {
		t.Fatal(e)
	}
	gas, e := model.ParseGasLimit(i.GasLimit)
	if e != nil {
		t.Fatal(e)
	}
	params := model.EIP1559Parameters{From: address(i.From), Nonce: nonce, GasLimit: gas, MaxFeePerGas: number(i.Fee), MaxPriorityFeePerGas: number(i.Tip)}
	if i.Operation == string(model.NativeTransfer) {
		p, e := model.NewNativeTransferPlan(h, params, model.NativeTransferPlanFields{To: address(i.To), Amount: number(i.NativeValue)})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	var data model.Calldata
	if i.DataRepeatHex != "" {
		block, e := hex.DecodeString(i.DataRepeatHex)
		if e != nil || i.DataRepeatCount < 0 || len(block) == 0 || i.DataRepeatCount > model.MaxCalldataBytes/len(block) {
			t.Fatal("unbounded fixture pattern")
		}
		data, e = model.NewCalldata(bytes.Repeat(block, i.DataRepeatCount))
		if e != nil {
			t.Fatal(e)
		}
	} else {
		data, e = model.ParseCalldata(i.Data)
		if e != nil {
			t.Fatal(e)
		}
	}
	p, e := model.NewTrustedContractCallPlan(h, params, model.TrustedContractCallPlanFields{ContractAddress: address(i.To), NativeValue: number(i.NativeValue), Data: data})
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func requireZeroUnsigned(t testing.TB, u model.UnsignedTransaction, e error) {
	t.Helper()
	if e == nil || !reflect.ValueOf(u).IsZero() {
		t.Fatal("failed build returned partial unsigned artifact", e)
	}
}
func TestEIP1559UnsignedMatchesIndependentRLPAndDigestVectors(t *testing.T) {
	c := adapter.EIP1559UnsignedCodec{}
	ctx := context.Background()
	for _, v := range unsignedVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			p := unsignedVectorPlan(t, v)
			u, e := c.BuildUnsigned(ctx, p)
			if e != nil {
				t.Fatal(e)
			}
			if !u.Plan().Equal(p) || c.VerifyUnsigned(ctx, p, u) != nil {
				t.Fatal("full plan binding lost")
			}
			raw, e := u.Bytes()
			if e != nil || hex.EncodeToString(raw) != v.UnsignedHex {
				t.Fatal("independent unsigned bytes mismatch", e)
			}
			digest, e := u.SigningDigest().Bytes32()
			if e != nil || hex.EncodeToString(digest[:]) != v.SigningDigestHex {
				t.Fatal("independent digest mismatch", e)
			}
			direct, e := c.BuildSigningDigest(ctx, p)
			if e != nil || direct != u.SigningDigest() {
				t.Fatal("digest API differs", e)
			}
			if digest == [32]byte(crypto.Keccak256Hash(raw)) || digest == sha256.Sum256(raw) {
				t.Fatal("unsigned serialization incorrectly used as signing preimage")
			}
			var tx types.Transaction
			if e = tx.UnmarshalBinary(raw); e != nil {
				t.Fatal(e)
			}
			if tx.Type() != types.DynamicFeeTxType || tx.To() == nil || len(tx.AccessList()) != 0 || raw[0] != 2 {
				t.Fatal("wrong transaction envelope")
			}
			rv, rr, rs := tx.RawSignatureValues()
			if rv.Sign() != 0 || rr.Sign() != 0 || rs.Sign() != 0 {
				t.Fatal("unsigned transaction contains signature")
			}
			id, ok := new(big.Int).SetString(p.Header().Binding.Selection.Chain.Reference, 10)
			if !ok {
				t.Fatal("bad chain fixture")
			}
			signer := types.NewLondonSigner(id)
			if _, e = types.Sender(signer, &tx); e == nil {
				t.Fatal("unsigned output unexpectedly has a valid sender signature")
			}
			// Geth objects and their borrowed getters are private to adapters. Mutating
			// a separately decoded test object or any output buffer cannot affect u.
			tx.ChainId().SetInt64(999)
			if len(tx.Data()) > 0 {
				tx.Data()[0] ^= 1
			}
			raw[0] = 1
			again, _ := u.Bytes()
			if hex.EncodeToString(again) != v.UnsignedHex {
				t.Fatal("SDK/output alias escaped")
			}
		})
	}
}
func TestEIP1559UnsignedDoesNotTreatHashableERC20AsVerifiedMeaning(t *testing.T) {
	ctx := context.Background()
	token := adapter.ERC20TransferCodec{}
	q := tokenInput(t)
	base, e := token.Canonicalize(ctx, q)
	if e != nil {
		t.Fatal(e)
	}
	c := adapter.EIP1559UnsignedCodec{}
	for _, edit := range []func(*model.ERC20TransferPlanFields){func(f *model.ERC20TransferPlanFields) {
		raw, _ := f.Data.Bytes()
		raw[0] = 0
		f.Data, _ = model.NewCalldata(raw)
	}, func(f *model.ERC20TransferPlanFields) { f.Recipient = model.NewAddress([20]byte{1}) }, func(f *model.ERC20TransferPlanFields) { f.Amount, _ = model.ParseUint256("10000001") }, func(f *model.ERC20TransferPlanFields) {
		raw, _ := f.Data.Bytes()
		raw[4] = 1
		f.Data, _ = model.NewCalldata(raw)
	}} {
		f, _ := base.ERC20Transfer()
		edit(&f)
		p, e := model.NewERC20TransferPlan(base.Header(), base.Parameters(), f)
		if e != nil {
			t.Fatal(e)
		}
		wire, _ := canonicalcbor.NewEVMPlanCodec()
		if _, e = wire.HashPlan(p); e != nil {
			t.Fatal("fixture is not structurally hashable")
		}
		out, e := c.BuildUnsigned(ctx, p)
		requireZeroUnsigned(t, out, e)
		d, e := c.BuildSigningDigest(ctx, p)
		if e == nil || d != (model.SigningDigest{}) {
			t.Fatal("unverified ABI returned digest")
		}
	}
	out, e := c.BuildUnsigned(ctx, model.TransactionPlan{})
	requireZeroUnsigned(t, out, e)
}
func TestEIP1559BusinessMetadataAndOperationRemainBoundOutsideDigest(t *testing.T) {
	ctx := context.Background()
	c := adapter.EIP1559UnsignedCodec{}
	native := adapter.NativeTransferCodec{}
	base, e := native.Canonicalize(ctx, nativeInput(t))
	if e != nil {
		t.Fatal(e)
	}
	first, e := c.BuildUnsigned(ctx, base)
	if e != nil {
		t.Fatal(e)
	}
	firstBytes, _ := first.Bytes()
	wire, _ := canonicalcbor.NewEVMPlanCodec()
	firstHash, _ := wire.HashPlan(base)
	edits := []func(*model.PlanHeader, *model.EIP1559Parameters){
		func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.Wallet.InstanceID = "other" }, func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.Wallet.WalletID = "other" }, func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.AddressID = "other" }, func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.KeyRef = "other" }, func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.BackendID = "other/v1" }, func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.DerivationPath = "m/1" }, func(h *model.PlanHeader, _ *model.EIP1559Parameters) { h.Binding.RootIdentityHash[31]++ }, func(_ *model.PlanHeader, p *model.EIP1559Parameters) { p.From = model.NewAddress([20]byte{1}) },
	}
	for i, edit := range edits {
		h := base.Header()
		p := base.Parameters()
		edit(&h, &p)
		plan, e := model.NewNativeTransferPlan(h, p, model.NativeTransferPlanFields{To: base.To(), Amount: base.Value()})
		if e != nil {
			t.Fatal(e)
		}
		u, e := c.BuildUnsigned(ctx, plan)
		if e != nil {
			t.Fatal(e)
		}
		raw, _ := u.Bytes()
		if u.SigningDigest() != first.SigningDigest() || !bytes.Equal(raw, firstBytes) {
			t.Fatal("off-chain metadata leaked into Ethereum digest", i)
		}
		if c.VerifyUnsigned(ctx, plan, first) == nil || c.VerifyUnsigned(ctx, base, u) == nil {
			t.Fatal("same digest bypassed business binding", i)
		}
		hash, _ := wire.HashPlan(plan)
		if hash == firstHash {
			t.Fatal("metadata missing from PlanHash")
		}
	}
	empty, _ := model.NewCalldata(nil)
	call, e := model.NewTrustedContractCallPlan(base.Header(), base.Parameters(), model.TrustedContractCallPlanFields{ContractAddress: base.To(), NativeValue: base.Value(), Data: empty})
	if e != nil {
		t.Fatal(e)
	}
	other, e := c.BuildUnsigned(ctx, call)
	if e != nil {
		t.Fatal(e)
	}
	if other.SigningDigest() != first.SigningDigest() || base.Equal(call) || c.VerifyUnsigned(ctx, call, first) == nil {
		t.Fatal("identical chain bytes collapsed accounting/operation")
	}
}
func TestEIP1559UnsignedRejectsForgedWireAndDigestArtifacts(t *testing.T) {
	ctx := context.Background()
	c := adapter.EIP1559UnsignedCodec{}
	p, e := (adapter.NativeTransferCodec{}).Canonicalize(ctx, nativeInput(t))
	if e != nil {
		t.Fatal(e)
	}
	u, e := c.BuildUnsigned(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := u.Bytes()
	forgedBytes := bytes.Clone(raw)
	forgedBytes[len(forgedBytes)-1] ^= 1
	for _, b := range [][]byte{{2, 0xc0}, forgedBytes, append(bytes.Clone(raw), 0)} {
		fake, e := model.NewUnsignedTransaction(p, b, u.SigningDigest())
		if e != nil {
			t.Fatal(e)
		}
		if c.VerifyUnsigned(ctx, p, fake) == nil {
			t.Fatal("forged wire accepted")
		}
	}
	digest, _ := u.SigningDigest().Bytes32()
	digest[0] ^= 1
	fake, e := model.NewUnsignedTransaction(p, raw, model.NewSigningDigest(digest))
	if e != nil {
		t.Fatal(e)
	}
	if c.VerifyUnsigned(ctx, p, fake) == nil {
		t.Fatal("forged digest accepted")
	}
	if c.VerifyUnsigned(ctx, p, model.UnsignedTransaction{}) == nil {
		t.Fatal("missing artifact accepted")
	}
	for _, prefix := range []byte{0, 1, 3, 4, 0x7f, 0xf8} {
		b := bytes.Clone(raw)
		b[0] = prefix
		if _, e = model.NewUnsignedTransaction(p, b, u.SigningDigest()); e == nil {
			t.Fatal("unsupported type accepted")
		}
	}
}
func TestEIP1559UnsignedContextAtAllPublicationsAndConcurrentUse(t *testing.T) {
	c := adapter.EIP1559UnsignedCodec{}
	ctx := context.Background()
	p, e := (adapter.NativeTransferCodec{}).Canonicalize(ctx, nativeInput(t))
	if e != nil {
		t.Fatal(e)
	}
	u, e := c.BuildUnsigned(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	checks := []struct {
		n   uint32
		run func(context.Context) error
	}{
		{4, func(ctx context.Context) error {
			v, e := c.BuildUnsigned(ctx, p)
			if e != nil && !reflect.ValueOf(v).IsZero() {
				t.Fatal("partial unsigned")
			}
			return e
		}},
		{5, func(ctx context.Context) error {
			v, e := c.BuildSigningDigest(ctx, p)
			if e != nil && v != (model.SigningDigest{}) {
				t.Fatal("partial digest")
			}
			return e
		}},
		{6, func(ctx context.Context) error { return c.VerifyUnsigned(ctx, p, u) }},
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
				v, e := c.BuildUnsigned(ctx, p)
				if e != nil || c.VerifyUnsigned(ctx, p, v) != nil {
					t.Error("concurrent build failed", e)
				}
			}
		})
	}
	wg.Wait()
}

func TestEIP1559DigestChangesWithEveryEncodedTransactionField(t *testing.T) {
	ctx := context.Background()
	codec := adapter.EIP1559UnsignedCodec{}
	data, _ := model.ParseCalldata("0x010203")
	q := callInput(t, data)
	p, e := (adapter.TrustedContractCallCodec{}).Canonicalize(ctx, q)
	if e != nil {
		t.Fatal(e)
	}
	before, e := codec.BuildUnsigned(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	beforeBytes, _ := before.Bytes()
	edits := []func(*model.PlanHeader, *model.EIP1559Parameters, *model.TrustedContractCallPlanFields){
		func(h *model.PlanHeader, _ *model.EIP1559Parameters, _ *model.TrustedContractCallPlanFields) {
			h.Binding.Selection.Chain.Reference = "10"
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.TrustedContractCallPlanFields) {
			p.Nonce, _ = model.NewNonce(8)
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.TrustedContractCallPlanFields) {
			p.GasLimit, _ = model.NewGasLimit(110000)
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.TrustedContractCallPlanFields) {
			p.MaxFeePerGas, _ = model.ParseUint256("21000000000")
		},
		func(_ *model.PlanHeader, p *model.EIP1559Parameters, _ *model.TrustedContractCallPlanFields) {
			p.MaxPriorityFeePerGas, _ = model.ParseUint256("1100000000")
		},
		func(_ *model.PlanHeader, _ *model.EIP1559Parameters, f *model.TrustedContractCallPlanFields) {
			f.ContractAddress = model.NewAddress([20]byte{1})
		},
		func(_ *model.PlanHeader, _ *model.EIP1559Parameters, f *model.TrustedContractCallPlanFields) {
			f.NativeValue, _ = model.ParseUint256("100000000000000001")
		},
		func(_ *model.PlanHeader, _ *model.EIP1559Parameters, f *model.TrustedContractCallPlanFields) {
			f.Data, _ = model.ParseCalldata("0x010204")
		},
	}
	for i, edit := range edits {
		h := p.Header()
		params := p.Parameters()
		f, _ := p.TrustedContractCall()
		edit(&h, &params, &f)
		changed, e := model.NewTrustedContractCallPlan(h, params, f)
		if e != nil {
			t.Fatal(e)
		}
		u, e := codec.BuildUnsigned(ctx, changed)
		if e != nil {
			t.Fatal(e)
		}
		raw, _ := u.Bytes()
		if u.SigningDigest() == before.SigningDigest() || bytes.Equal(raw, beforeBytes) || codec.VerifyUnsigned(ctx, changed, before) == nil {
			t.Fatal("encoded field mutation not bound", i)
		}
	}
}
