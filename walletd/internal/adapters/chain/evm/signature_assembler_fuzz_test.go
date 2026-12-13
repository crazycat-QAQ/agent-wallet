package evm_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func FuzzEVMAssembledWireAgreement(f *testing.F) {
	var plans []model.TransactionPlan
	var signatures []model.TransactionSignature
	var encodings [][]byte
	rows := assemblyVectors(f)
	for _, index := range []int{0, 1, 2, 3, 4, 5, 13, 14, 15} {
		p, sig := assemblyCase(f, rows[index])
		raw, e := hex.DecodeString(rows[index].SignedHex)
		if e != nil {
			f.Fatal(e)
		}
		plans, signatures, encodings = append(plans, p), append(signatures, sig), append(encodings, raw)
		f.Add(raw, uint8(len(plans)-1))
	}
	f.Add([]byte{2, 0xc0}, uint8(0))
	f.Add([]byte{2, 0xff, 255, 255, 255, 255, 255, 255, 255, 255}, uint8(1))
	f.Add(append(bytes.Clone(encodings[0]), 0), uint8(0))
	a := evmSignatureAssembler(f)
	f.Fuzz(func(t *testing.T, raw []byte, choice byte) {
		index := int(choice) % len(plans)
		want := bytes.Equal(raw, encodings[index])
		candidate, e := model.NewAssembledTransaction(signatures[index], raw)
		if e != nil {
			if want {
				t.Fatal("valid byte fixture rejected at shape boundary", e)
			}
			return
		}
		e = a.Verify(context.Background(), plans[index], candidate)
		// A fixed full Plan and exact signature have one canonical Type-2
		// encoding. The oracle is the independent fixed fixture, not SDK decode.
		if (e == nil) != want {
			t.Fatal("wire verification differs from exact independent canonical encoding", e)
		}
	})
}

func FuzzEVMAssemblyFullPlanBinding(f *testing.F) {
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	var plans []model.TransactionPlan
	var signatures []model.TransactionSignature
	for _, row := range assemblyVectors(f)[:5] {
		p, sig := assemblyCase(f, row)
		encoded, e := wire.EncodePlan(p)
		if e != nil {
			f.Fatal(e)
		}
		plans, signatures = append(plans, p), append(signatures, sig)
		f.Add(encoded, uint8(len(plans)-1))
	}
	a := evmSignatureAssembler(f)
	f.Fuzz(func(t *testing.T, raw []byte, choice byte) {
		p, e := wire.DecodePlan(raw)
		if e != nil {
			return
		}
		index := int(choice) % len(plans)
		got, e := a.Assemble(context.Background(), p, signatures[index])
		if !p.Equal(plans[index]) {
			requireZeroAssembly(t, got, e)
			return
		}
		if e != nil || a.Verify(context.Background(), p, got) != nil {
			t.Fatal("matching full Plan failed assembly/verification", e)
		}
	})
}
