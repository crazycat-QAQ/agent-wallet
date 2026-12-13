package evm_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func TestAssembledTransactionIsBoundedOwnedShapeWithoutImplicitEncoding(t *testing.T) {
	p := modelUnsignedPlan(t)
	signature, e := model.NewTransactionSignature(p, model.NewSigningDigest([32]byte{1}), [33]byte{2, 1}, [65]byte{31: 1, 63: 1})
	if e != nil {
		t.Fatal(e)
	}
	raw := []byte{2, 0xc0}
	v, e := model.NewAssembledTransaction(signature, raw)
	if e != nil || !v.Plan().Equal(p) || v.Signature().PublicKey() != signature.PublicKey() {
		t.Fatal("lost full signature/plan snapshot", e)
	}
	// The constructor only bounds shape. This deliberately invalid RLP cannot
	// become a verified transaction or authority by constructing a public value.
	raw[1] = 0
	copy, e := v.Bytes()
	if e != nil || copy[1] != 0xc0 {
		t.Fatal("input alias")
	}
	copy[1] = 0
	again, _ := v.Bytes()
	if again[1] != 0xc0 {
		t.Fatal("output alias")
	}
	for _, raw := range [][]byte{nil, {2}, {1, 0xc0}, {3, 0xc0}, {4, 0xc0}, {0xf8, 0}, append([]byte{2}, make([]byte, model.MaxAssembledTransactionBytes)...)} {
		got, e := model.NewAssembledTransaction(signature, raw)
		if e == nil || !reflect.ValueOf(got).IsZero() {
			t.Fatal("invalid encoding shape returned partial value")
		}
	}
	if got, e := model.NewAssembledTransaction(model.TransactionSignature{}, again); e == nil || !reflect.ValueOf(got).IsZero() {
		t.Fatal("missing signature accepted")
	}
	if fmt.Sprintf("%#v", v) != "EVMAssembledTransaction{type:2,bytes:2}" || v.LogValue().String() != "EVMAssembledTransaction{type:2,bytes:2}" {
		t.Fatal("assembled transaction leaked into logs")
	}
	if b, e := json.Marshal(v); e == nil || len(b) != 0 {
		t.Fatal("implicit assembled transaction JSON")
	}
	if json.Unmarshal([]byte(`{}`), &v) == nil || !reflect.ValueOf(v).IsZero() {
		t.Fatal("stale signed bytes survived invalid decode")
	}
	if b, e := v.Bytes(); e == nil || b != nil {
		t.Fatal("missing artifact returned bytes")
	}
}
