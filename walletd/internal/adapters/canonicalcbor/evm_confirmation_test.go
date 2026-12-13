package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"os"
	"testing"
	"time"
)

func confirmationVectors(t testing.TB) (*EVMConfirmationCodec, [][]byte) {
	t.Helper()
	raw, e := os.ReadFile("../../../../protocol/testdata/transaction-confirmation-v1/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var vs []struct {
		Name, Environment, Instance, Wallet, Request, Cbor, Hash string
		Generation                                               uint64
		ValidUntil                                               *string `json:"valid_until"`
	}
	if e = json.Unmarshal(raw, &vs); e != nil {
		t.Fatal(e)
	}
	c, e := NewEVMConfirmationCodec()
	if e != nil {
		t.Fatal(e)
	}
	var inputs [][]byte
	for _, v := range vs {
		raw, e := hex.DecodeString(v.Cbor)
		if e != nil {
			t.Fatal(e)
		}
		b, e := c.DecodeConfirmation(raw)
		if e != nil {
			t.Fatal(v.Name, e)
		}
		if b.Ref != (model.JobRef{Environment: v.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(v.Instance), WalletID: core.WalletID(v.Wallet)}, RequestID: v.Request}) || b.JobVersion != 2 || b.NonceGeneration != core.StateVersion(v.Generation) {
			t.Fatal("reference fields differ")
		}
		if v.ValidUntil == nil {
			if !b.ValidUntil.IsZero() {
				t.Fatal("legacy deadline")
			}
		} else {
			if b.ValidUntil.UTC().Format(confirmationTimeLayout) != *v.ValidUntil {
				t.Fatal("deadline precision")
			}
		}
		encoded, e := c.EncodeConfirmation(b)
		if e != nil || !bytes.Equal(raw, encoded) {
			t.Fatal("independent encoding mismatch", e)
		}
		hash, e := c.HashConfirmation(b)
		if e != nil || hex.EncodeToString(hash[:]) != v.Hash {
			t.Fatal("independent hash mismatch", e)
		}
		inputs = append(inputs, raw)
	}
	return c, inputs
}
func TestEVMConfirmationIndependentVectors(t *testing.T) {
	c, inputs := confirmationVectors(t)
	for _, raw := range inputs {
		b, e := c.DecodeConfirmation(raw)
		if e != nil {
			t.Fatal(e)
		}
		hash, _ := c.HashConfirmation(b)
		changes := []func(*evm.ConfirmBody){func(v *evm.ConfirmBody) { v.Ref.Environment += "x" }, func(v *evm.ConfirmBody) { v.Ref.RequestID += "x" }, func(v *evm.ConfirmBody) {
			if v.NonceGeneration == 1 {
				v.NonceGeneration++
			} else {
				v.NonceGeneration--
			}
		}, func(v *evm.ConfirmBody) {
			if v.ValidUntil.IsZero() {
				v.ValidUntil = time.Date(2026, 11, 2, 1, 0, 0, 0, time.UTC)
			} else {
				v.ValidUntil = v.ValidUntil.Add(time.Nanosecond)
			}
		}}
		for _, change := range changes {
			other := b
			change(&other)
			h, e := c.HashConfirmation(other)
			if e != nil || h == hash {
				t.Fatal("field missing from commitment", e)
			}
		}
		// Embedded Plan must be canonical itself; hashing only the envelope fields
		// or only a nonce/fee subset would fail these distinct Plan commitments.
		dto, e := planWire(b.Plan)
		if e != nil {
			t.Fatal(e)
		}
		dto.Transaction.Nonce++
		planRaw, e := c.plans.modes.enc.Marshal(dto)
		if e != nil {
			t.Fatal(e)
		}
		other, e := c.plans.DecodePlan(planRaw)
		if e == nil {
			changed := b
			changed.Plan = other
			h, e := c.HashConfirmation(changed)
			if e != nil || h == hash {
				t.Fatal("complete Plan not committed")
			}
		}
		for _, bad := range [][]byte{append(append([]byte{}, raw...), 0), append([]byte{0xb8, 9}, raw[1:]...), raw[:len(raw)-1]} {
			if _, e = c.DecodeConfirmation(bad); e == nil {
				t.Fatal("noncanonical accepted")
			}
		}
		var outer evmConfirmationDTO
		if e = c.modes.dec.Unmarshal(raw, &outer); e != nil {
			t.Fatal(e)
		}
		outer.Plan = append(outer.Plan, 0)
		bad, e := c.modes.enc.Marshal(outer)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = c.DecodeConfirmation(bad); e == nil {
			t.Fatal("noncanonical embedded Plan accepted")
		}
	}
}
func FuzzEVMConfirmationCanonical(f *testing.F) {
	c, raws := confirmationVectors(f)
	for _, raw := range raws {
		f.Add(raw)
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, e := c.DecodeConfirmation(raw)
		if e != nil {
			return
		}
		encoded, e := c.EncodeConfirmation(b)
		if e != nil || !bytes.Equal(encoded, raw) {
			t.Fatal("canonical roundtrip changed input")
		}
	})
}
