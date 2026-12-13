package evm_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func FuzzEVMSignedPayloadHashAgreement(f *testing.F) {
	var plans []model.TransactionPlan
	var txs []model.AssembledTransaction
	var raws [][]byte
	var hashes [][32]byte
	rows := payloadVectors(f)
	for _, index := range []int{0, 1, 2, 5, 13, 14, 15} {
		p, tx := payloadCase(f, rows[index])
		raw, _ := tx.Bytes()
		b, e := hex.DecodeString(rows[index].ExpectedTxHash[2:])
		if e != nil || len(b) != 32 {
			f.Fatal("invalid fixed hash")
		}
		plans, txs, raws, hashes = append(plans, p), append(txs, tx), append(raws, raw), append(hashes, [32]byte(b))
		f.Add(raw, []byte{}, uint8(len(plans)-1))
	}
	f.Add(raws[0], []byte{1}, uint8(0))
	f.Add(raws[0], hashes[0][:], uint8(0)) // Explicit all-zero claimed hash.
	f.Add([]byte{2, 0xc0}, []byte{}, uint8(1))
	c := evmSignedPayloadCodec(f)
	f.Fuzz(func(t *testing.T, raw, patch []byte, choice byte) {
		if len(patch) > 32 {
			return
		}
		index := int(choice) % len(plans)
		hash := hashes[index]
		for i, b := range patch {
			hash[i] ^= b
		}
		want := bytes.Equal(raw, raws[index]) && hash == hashes[index]
		tx, e := model.NewAssembledTransaction(txs[index].Signature(), raw)
		if e != nil {
			if want {
				t.Fatal(e)
			}
			return
		}
		payload, e := model.NewSignedPayload(tx, model.NewTransactionHash(hash))
		if e != nil {
			t.Fatal(e)
		}
		e = c.VerifySignedPayload(context.Background(), plans[index], payload)
		if (e == nil) != want {
			t.Fatal("payload verification differs from independent exact bytes/hash", e)
		}
	})
}

func FuzzEVMSignedPayloadFullPlanBinding(f *testing.F) {
	wire, e := canonicalcbor.NewEVMPlanCodec()
	if e != nil {
		f.Fatal(e)
	}
	var plans []model.TransactionPlan
	var txs []model.AssembledTransaction
	for _, row := range payloadVectors(f)[:5] {
		p, tx := payloadCase(f, row)
		encoded, e := wire.EncodePlan(p)
		if e != nil {
			f.Fatal(e)
		}
		plans, txs = append(plans, p), append(txs, tx)
		f.Add(encoded, uint8(len(plans)-1))
	}
	c := evmSignedPayloadCodec(f)
	f.Fuzz(func(t *testing.T, raw []byte, choice byte) {
		p, e := wire.DecodePlan(raw)
		if e != nil {
			return
		}
		index := int(choice) % len(plans)
		got, e := c.BuildSignedPayload(context.Background(), p, txs[index])
		if !p.Equal(plans[index]) {
			requireZeroPayload(t, got, e)
			return
		}
		if e != nil || c.VerifySignedPayload(context.Background(), p, got) != nil {
			t.Fatal("matching full Plan lost output binding", e)
		}
	})
}
