package evm_test

import (
	"context"
	"math/big"
	"reflect"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	crypto "github.com/ethereum/go-ethereum/crypto"
)

func FuzzEVMSignatureRecoveryAgreement(f *testing.F) {
	var plans []model.TransactionPlan
	var results []signing.SignatureResult
	rows := evmSignatureVectors(f)
	for _, index := range []int{0, 1, 2, 5, 14, 15} {
		p, result := signatureCase(f, rows[index])
		plans, results = append(plans, p), append(results, result)
		f.Add([]byte{}, uint8(len(plans)-1), uint8(0), result.Signature[64])
	}
	f.Add([]byte{1}, uint8(0), uint8(31), uint8(0))
	f.Add([]byte{}, uint8(1), uint8(0), uint8(27))
	f.Add([]byte{0xff, 0xfe}, uint8(2), uint8(63), uint8(255))
	a := evmSignatureAdapter(f)
	f.Fuzz(func(t *testing.T, patch []byte, choice, offset, recovery byte) {
		if len(patch) > 65 {
			return
		}
		index := int(choice) % len(plans)
		p, result := plans[index], results[index]
		for i, b := range patch {
			result.Signature[(i+int(offset))%65] ^= b
		}
		result.Signature[64] = recovery
		// Independent call path: use public Geth primitives directly, without
		// the injected verifier or transaction Sender machinery under test.
		rInt, sInt := new(big.Int).SetBytes(result.Signature[:32]), new(big.Int).SetBytes(result.Signature[32:64])
		want := crypto.ValidateSignatureValues(recovery, rInt, sInt, true)
		if want {
			key, e := crypto.SigToPub(result.Input.SigningDigest[:], result.Signature[:])
			want = e == nil && string(crypto.CompressPubkey(key)) == string(result.PublicKey[:])
		}
		got, e := a.AdaptSignature(context.Background(), p, result)
		if !want {
			requireZeroSignature(t, got, e)
		} else {
			if e != nil {
				t.Fatal("valid recoverable signature rejected", e)
			}
			compact, _ := got.Compact()
			if compact != result.Signature {
				t.Fatal("signature silently rewritten")
			}
		}
		forged, ce := model.NewTransactionSignature(p, model.NewSigningDigest(result.Input.SigningDigest), result.PublicKey, result.Signature)
		if ce != nil {
			if want {
				t.Fatal(ce)
			}
			return
		}
		addr, e := a.RecoverSender(context.Background(), p, forged)
		if want {
			if e != nil || addr != p.Parameters().From {
				t.Fatal("valid sender lost", e)
			}
		} else if e == nil || addr != (model.Address{}) {
			t.Fatal("invalid forged artifact recovered")
		}
	})
}

func FuzzEVMSignatureFullPlanBinding(f *testing.F) {
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	var plans []model.TransactionPlan
	var results []signing.SignatureResult
	for _, v := range evmSignatureVectors(f)[:5] {
		p, result := signatureCase(f, v)
		raw, e := wire.EncodePlan(p)
		if e != nil {
			f.Fatal(e)
		}
		plans, results = append(plans, p), append(results, result)
		f.Add(raw, uint8(len(plans)-1))
	}
	a := evmSignatureAdapter(f)
	f.Fuzz(func(t *testing.T, raw []byte, choice byte) {
		p, e := wire.DecodePlan(raw)
		if e != nil {
			return
		}
		index := int(choice) % len(plans)
		got, e := a.AdaptSignature(context.Background(), p, results[index])
		if !p.Equal(plans[index]) {
			if e == nil || !reflect.ValueOf(got).IsZero() {
				t.Fatal("signature reused for a different full plan")
			}
			return
		}
		if e != nil {
			t.Fatal(e)
		}
		addr, e := a.RecoverSender(context.Background(), p, got)
		if e != nil || addr != p.Parameters().From {
			t.Fatal("matching full plan rejected", e)
		}
	})
}
