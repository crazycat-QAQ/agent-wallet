package evm_test

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func FuzzEIP1559UnsignedPlanAgreement(f *testing.F) {
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	for _, v := range unsignedVectors(f) {
		p := unsignedVectorPlan(f, v)
		raw, e := wire.EncodePlan(p)
		if e != nil {
			f.Fatal(e)
		}
		f.Add(raw, uint32(0), uint8(0))
	}
	codec := adapter.EIP1559UnsignedCodec{}
	f.Fuzz(func(t *testing.T, raw []byte, offset uint32, bit uint8) {
		p, e := wire.DecodePlan(raw)
		if e != nil {
			return
		}
		gas, _ := p.Parameters().GasLimit.Uint64()
		want := gas >= model.NativeTransferBaseGas
		if p.OperationKind() == model.ERC20Transfer {
			fields, _ := p.ERC20Transfer()
			b, _ := fields.Data.Bytes()
			args, ok := referenceTransferArgs(b)
			want = want && ok && args.Recipient == fields.Recipient && args.Amount == fields.Amount
		}
		u, e := codec.BuildUnsigned(context.Background(), p)
		if e != nil {
			if want || !reflect.ValueOf(u).IsZero() {
				t.Fatal("wrong build rejection/partial artifact", e)
			}
			return
		}
		if !want || !u.Plan().Equal(p) || codec.VerifyUnsigned(context.Background(), p, u) != nil {
			t.Fatal("wrong unsigned binding")
		}
		digest, e := codec.BuildSigningDigest(context.Background(), p)
		if e != nil || digest != u.SigningDigest() {
			t.Fatal("digest API drift")
		}
		encoded, _ := u.Bytes()
		encoded[int(offset)%len(encoded)] ^= 1 << (bit % 8)
		forged, e := model.NewUnsignedTransaction(p, encoded, u.SigningDigest())
		if e != nil {
			return
		}
		if codec.VerifyUnsigned(context.Background(), p, forged) == nil {
			t.Fatal("mutated wire artifact verified")
		}
	})
}
func FuzzEIP1559DigestFieldSensitivity(f *testing.F) {
	f.Add([]byte{}, uint64(0), uint8(0))
	f.Add([]byte{1, 2, 3}, ^uint64(0)-1, uint8(7))
	f.Add([]byte{0xff}, ^uint64(0), uint8(1))
	data, _ := model.NewCalldata(nil)
	base := callInput(f, data)
	codec := adapter.EIP1559UnsignedCodec{}
	semantic := adapter.TrustedContractCallCodec{}
	f.Fuzz(func(t *testing.T, raw []byte, nonce uint64, field uint8) {
		data, e := model.NewCalldata(raw)
		if e != nil {
			return
		}
		q := base
		facts := q.Intent.Fields()
		facts.Calldata = data
		q.Intent, e = model.NewEVMTrustedContractCallIntent(facts)
		if e != nil {
			t.Fatal(e)
		}
		q.Parameters.Nonce, e = model.NewNonce(nonce)
		if e != nil {
			return
		}
		p, e := semantic.Canonicalize(context.Background(), q)
		if e != nil {
			t.Fatal(e)
		}
		before, e := codec.BuildUnsigned(context.Background(), p)
		if e != nil {
			t.Fatal(e)
		}
		h := p.Header()
		params := p.Parameters()
		fields, _ := p.TrustedContractCall()
		switch field % 8 {
		case 0:
			h.Binding.Selection.Chain.Reference = "10"
		case 1:
			next := nonce + 1
			if next == ^uint64(0) {
				next = 0
			}
			params.Nonce, _ = model.NewNonce(next)
		case 2:
			params.GasLimit, _ = model.NewGasLimit(100001)
		case 3:
			params.MaxFeePerGas, _ = model.ParseUint256("21000000000")
		case 4:
			params.MaxPriorityFeePerGas, _ = model.ParseUint256("1100000000")
		case 5:
			fields.ContractAddress = model.NewAddress([20]byte{7})
		case 6:
			fields.NativeValue, _ = model.ParseUint256("100000000000000001")
		case 7:
			changed := bytes.Clone(raw)
			if len(changed) == 0 {
				changed = []byte{1}
			} else {
				changed[0] ^= 1
			}
			fields.Data, _ = model.NewCalldata(changed)
		}
		changed, e := model.NewTrustedContractCallPlan(h, params, fields)
		if e != nil {
			t.Fatal(e)
		}
		after, e := codec.BuildUnsigned(context.Background(), changed)
		if e != nil {
			t.Fatal(e)
		}
		if before.SigningDigest() == after.SigningDigest() || codec.VerifyUnsigned(context.Background(), changed, before) == nil {
			t.Fatal("changed transaction field did not change/bind digest")
		}
	})
}
