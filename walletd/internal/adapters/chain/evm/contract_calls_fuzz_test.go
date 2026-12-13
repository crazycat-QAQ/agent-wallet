package evm_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Independent test-only static-word interpretation. Production uses Geth ABI.
func referenceTransferArgs(raw []byte) (model.ERC20TransferArguments, bool) {
	if len(raw) != 68 || !bytes.Equal(raw[:4], []byte{0xa9, 0x05, 0x9c, 0xbb}) || !bytes.Equal(raw[4:16], make([]byte, 12)) {
		return model.ERC20TransferArguments{}, false
	}
	var to [20]byte
	var value [32]byte
	copy(to[:], raw[16:36])
	copy(value[:], raw[36:68])
	return model.ERC20TransferArguments{Recipient: model.NewAddress(to), Amount: model.Uint256FromBytes(value)}, true
}
func FuzzERC20TransferABIStrict(f *testing.F) {
	for _, v := range transferVectors(f) {
		b, _ := hex.DecodeString(v.DataHex[2:])
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{0xa9, 0x05, 0x9c, 0xbb})
	codec := adapter.ERC20TransferCodec{}
	f.Fuzz(func(t *testing.T, raw []byte) {
		data, e := model.NewCalldata(raw)
		if e != nil {
			return
		}
		want, valid := referenceTransferArgs(raw)
		got, e := codec.DecodeTransfer(context.Background(), data)
		if e != nil {
			if valid || got != (model.ERC20TransferArguments{}) {
				t.Fatal("wrong ABI rejection/partial output", e)
			}
			return
		}
		if !valid || got != want {
			t.Fatal("noncanonical ABI accepted")
		}
		encoded, e := codec.EncodeTransfer(context.Background(), got)
		if e != nil || !encoded.Equal(data) {
			t.Fatal("canonical word mismatch", e)
		}
	})
}
func FuzzERC20TransferPlanAgreement(f *testing.F) {
	f.Add([]byte{}, uint64(0), uint32(0), uint8(0))
	f.Add(bytes.Repeat([]byte{255}, 32), ^uint64(0)-1, uint32(60), uint8(7))
	f.Add([]byte{1}, ^uint64(0), uint32(1), uint8(0))
	base := tokenInput(f)
	codec := adapter.ERC20TransferCodec{}
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	f.Fuzz(func(t *testing.T, raw []byte, nonce uint64, offset uint32, bit uint8) {
		q := base
		fields := q.Intent.Fields()
		var to [20]byte
		var value [32]byte
		copy(to[:], raw)
		copy(value[:], raw)
		fields.To = model.NewAddress(to)
		fields.Amount = model.Uint256FromBytes(value)
		intent, e := model.NewERC20TransferIntent(fields)
		if e != nil {
			t.Fatal(e)
		}
		q.Intent = intent
		q.Parameters.Nonce, e = model.NewNonce(nonce)
		if e != nil {
			p, e := codec.Canonicalize(context.Background(), q)
			requireZeroNativePlan(t, p, e)
			return
		}
		p, e := codec.Canonicalize(context.Background(), q)
		if e != nil || codec.Verify(context.Background(), q, p) != nil {
			t.Fatal("valid token preparation failed", e)
		}
		encoded, e := wire.EncodePlan(p)
		if e != nil {
			t.Fatal(e)
		}
		encoded[int(offset)%len(encoded)] ^= 1 << (bit % 8)
		changed, e := wire.DecodePlan(encoded)
		if e != nil {
			return
		}
		if codec.Verify(context.Background(), q, changed) == nil {
			t.Fatal("modified token plan matched original")
		}
	})
}
func FuzzTrustedContractCallPlanAgreement(f *testing.F) {
	f.Add([]byte{}, uint64(0), uint32(0), uint8(0))
	f.Add([]byte{0x09, 0x5e, 0xa7, 0xb3}, uint64(7), uint32(100), uint8(7))
	f.Add([]byte{1, 2, 3}, ^uint64(0), uint32(1), uint8(0))
	empty, _ := model.NewCalldata(nil)
	base := callInput(f, empty)
	codec := adapter.TrustedContractCallCodec{}
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	f.Fuzz(func(t *testing.T, raw []byte, nonce uint64, offset uint32, bit uint8) {
		data, e := model.NewCalldata(raw)
		if e != nil {
			return
		}
		q := base
		fields := q.Intent.Fields()
		fields.Calldata = data
		q.Intent, e = model.NewEVMTrustedContractCallIntent(fields)
		if e != nil {
			t.Fatal(e)
		}
		q.Parameters.Nonce, e = model.NewNonce(nonce)
		if e != nil {
			p, e := codec.Canonicalize(context.Background(), q)
			requireZeroNativePlan(t, p, e)
			return
		}
		p, e := codec.Canonicalize(context.Background(), q)
		if e != nil || codec.Verify(context.Background(), q, p) != nil || !p.Data().Equal(data) {
			t.Fatal("valid raw call failed", e)
		}
		encoded, e := wire.EncodePlan(p)
		if e != nil {
			t.Fatal(e)
		}
		encoded[int(offset)%len(encoded)] ^= 1 << (bit % 8)
		changed, e := wire.DecodePlan(encoded)
		if e != nil {
			return
		}
		if codec.Verify(context.Background(), q, changed) == nil {
			t.Fatal("modified raw call matched original")
		}
	})
}
func FuzzContractCallSemanticDecode(f *testing.F) {
	for _, v := range nativePlanVectors(f) {
		raw, _ := hex.DecodeString(v.CBORHex)
		f.Add(raw)
	}
	token := adapter.ERC20TransferCodec{}
	call := adapter.TrustedContractCallCodec{}
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, e := wire.DecodePlan(raw)
		if e != nil {
			return
		}
		gas, _ := p.Parameters().GasLimit.Uint64()
		args, valid := model.ERC20TransferArguments{}, false
		if p.OperationKind() == model.ERC20Transfer {
			fields, _ := p.ERC20Transfer()
			b, _ := fields.Data.Bytes()
			args, valid = referenceTransferArgs(b)
			valid = valid && gas >= model.NativeTransferBaseGas && args.Recipient == fields.Recipient && args.Amount == fields.Amount
		}
		td, e := token.Decode(context.Background(), p)
		if e != nil {
			if valid || td != (model.DecodedERC20Transfer{}) {
				t.Fatal("wrong token decode rejection", e)
			}
		} else {
			if !valid || td.Header() != p.Header() || td.Parameters() != p.Parameters() || td.TokenContract() != p.To() || td.Recipient() != args.Recipient || td.Amount() != args.Amount {
				t.Fatal("wrong token meaning")
			}
		}
		wantCall := p.OperationKind() == model.TrustedContractCall && gas >= model.NativeTransferBaseGas
		cd, e := call.Decode(context.Background(), p)
		if e != nil {
			if wantCall || !reflect.ValueOf(cd).IsZero() {
				t.Fatal("wrong call decode rejection", e)
			}
			return
		}
		if !wantCall || cd.Header() != p.Header() || cd.Parameters() != p.Parameters() || cd.ContractAddress() != p.To() || cd.NativeValue() != p.Value() || !cd.Data().Equal(p.Data()) || cd.AccountingMode() != model.OuterTransactionOnly {
			t.Fatal("wrong outer call meaning")
		}
	})
}
