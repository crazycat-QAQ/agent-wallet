package evm_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func TestTransactionHashPresenceHexOwnershipAndExplicitEncoding(t *testing.T) {
	if (model.TransactionHash{}).Validate() == nil {
		t.Fatal("missing transaction hash accepted")
	}
	zero := model.NewTransactionHash([32]byte{})
	if b, e := zero.Bytes32(); e != nil || b != ([32]byte{}) {
		t.Fatal("explicit zero hash confused with missing", e)
	}
	h := model.NewTransactionHash([32]byte{31: 1})
	text, e := h.Hex()
	if e != nil || text != "0x0000000000000000000000000000000000000000000000000000000000000001" {
		t.Fatal("hash hex is not fixed-width canonical")
	}
	b, _ := h.Bytes32()
	b[31] = 7
	again, _ := h.Bytes32()
	if again[31] != 1 {
		t.Fatal("hash alias")
	}
	if fmt.Sprintf("%#v", h) != "EVMTransactionHash{bytes:32}" || h.LogValue().String() != "EVMTransactionHash{bytes:32}" {
		t.Fatal("implicit hash/body logging")
	}
	if b, e := json.Marshal(h); e == nil || len(b) != 0 {
		t.Fatal("implicit hash JSON")
	}
	if json.Unmarshal([]byte(`{}`), &h) == nil || !reflect.ValueOf(h).IsZero() {
		t.Fatal("stale hash survived invalid decoding")
	}
	if s, e := h.Hex(); e == nil || s != "" {
		t.Fatal("missing hash returned hex")
	}
}

func TestSignedPayloadOwnsBoundedBytesHashAndRejectsImplicitRelease(t *testing.T) {
	p := modelUnsignedPlan(t)
	sig, _ := model.NewTransactionSignature(p, model.NewSigningDigest([32]byte{1}), [33]byte{2, 1}, [65]byte{31: 1, 63: 1})
	raw := []byte{2, 0xc0}
	tx, e := model.NewAssembledTransaction(sig, raw)
	if e != nil {
		t.Fatal(e)
	}
	hash := model.NewTransactionHash([32]byte{1})
	payload, e := model.NewSignedPayload(tx, hash)
	if e != nil || !payload.Plan().Equal(p) || payload.ExpectedTxHash() != hash {
		t.Fatal("payload binding lost", e)
	}
	// Shape alone cannot prove these deliberately invalid transaction bytes/hash.
	raw[1] = 0
	output, e := payload.RawSignedBytes()
	hex, he := payload.RawSignedHex()
	if e != nil || he != nil || output[1] != 0xc0 || hex != "0x02c0" {
		t.Fatal("explicit output changed", e, he)
	}
	output[1] = 0
	copy, _ := payload.Transaction().Bytes()
	copy[1] = 0
	again, _ := payload.RawSignedBytes()
	if again[1] != 0xc0 {
		t.Fatal("payload output/snapshot alias")
	}
	for _, bad := range []struct {
		tx   model.AssembledTransaction
		hash model.TransactionHash
	}{{model.AssembledTransaction{}, hash}, {tx, model.TransactionHash{}}} {
		got, e := model.NewSignedPayload(bad.tx, bad.hash)
		if e == nil || !reflect.ValueOf(got).IsZero() {
			t.Fatal("invalid payload released partial result")
		}
	}
	if fmt.Sprintf("%#v", payload) != "EVMSignedPayload{type:2}" || payload.LogValue().String() != "EVMSignedPayload{type:2}" {
		t.Fatal("signed bytes leaked into logs")
	}
	if b, e := json.Marshal(payload); e == nil || len(b) != 0 {
		t.Fatal("implicit JSON released signed payload")
	}
	if json.Unmarshal([]byte(`{}`), &payload) == nil || !reflect.ValueOf(payload).IsZero() {
		t.Fatal("stale payload survived invalid JSON")
	}
	if b, e := payload.RawSignedBytes(); e == nil || b != nil {
		t.Fatal("missing payload returned bytes")
	}
	if s, e := payload.RawSignedHex(); e == nil || s != "" {
		t.Fatal("missing payload returned hex")
	}
}
