package evm_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func modelUnsignedPlan(t testing.TB) evm.TransactionPlan {
	t.Helper()
	p, e := evm.NewNativeTransferPlan(planHeader(), planParameters(t), evm.NativeTransferPlanFields{To: evm.NewAddress([20]byte{2}), Amount: amount(t, "42")})
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestSigningDigestPresenceCopiesAndNoImplicitEncoding(t *testing.T) {
	if (evm.SigningDigest{}).Validate() == nil {
		t.Fatal("missing digest accepted")
	}
	d := evm.NewSigningDigest([32]byte{})
	value, e := d.Bytes32()
	if e != nil || value != ([32]byte{}) {
		t.Fatal("explicit zero digest lost")
	}
	d = evm.NewSigningDigest([32]byte{1})
	value, _ = d.Bytes32()
	value[0] = 2
	again, _ := d.Bytes32()
	if again[0] != 1 {
		t.Fatal("digest buffer aliased")
	}
	if b, e := json.Marshal(d); e == nil || len(b) != 0 {
		t.Fatal("implicit digest JSON")
	}
	if json.Unmarshal([]byte(`{}`), &d) == nil || d.Validate() == nil {
		t.Fatal("stale digest survived")
	}
}
func TestUnsignedModelIsOwnedBoundedPublicShapeOnly(t *testing.T) {
	p := modelUnsignedPlan(t)
	raw := []byte{2, 0xc0}
	digest := evm.NewSigningDigest([32]byte{1})
	u, e := evm.NewUnsignedTransaction(p, raw, digest)
	if e != nil {
		t.Fatal(e)
	}
	// The model only checks shape. Real SDK bytes/digest validation is performed
	// by the codec; constructing this public value cannot authorize signing.
	raw[1] = 0
	copy, e := u.Bytes()
	if e != nil || copy[1] != 0xc0 {
		t.Fatal("input alias")
	}
	copy[1] = 0
	again, _ := u.Bytes()
	if again[1] != 0xc0 || !u.Plan().Equal(p) || u.SigningDigest() != digest {
		t.Fatal("result alias/binding")
	}
	for _, input := range [][]byte{nil, {2}, {1, 0xc0}, {3, 0xc0}, {4, 0xc0}, {0xf8, 0}, append([]byte{2}, make([]byte, evm.MaxUnsignedTransactionBytes)...)} {
		v, e := evm.NewUnsignedTransaction(p, input, digest)
		if e == nil || !reflect.ValueOf(v).IsZero() {
			t.Fatal("invalid unsigned shape returned partial value")
		}
	}
	if _, e = evm.NewUnsignedTransaction(evm.TransactionPlan{}, again, digest); e == nil {
		t.Fatal("absent plan accepted")
	}
	if _, e = evm.NewUnsignedTransaction(p, again, evm.SigningDigest{}); e == nil {
		t.Fatal("absent digest accepted")
	}
	if b, e := json.Marshal(u); e == nil || len(b) != 0 {
		t.Fatal("implicit unsigned JSON")
	}
	if strings.Contains(fmt.Sprintf("%#v", u), "root-key") {
		t.Fatal("unsigned logs exposed input snapshot")
	}
	if json.Unmarshal([]byte(`{}`), &u) == nil || u.Validate() == nil {
		t.Fatal("stale unsigned value survived")
	}
	if b, e := u.Bytes(); e == nil || b != nil {
		t.Fatal("zero value returned bytes")
	}
}
func TestPlanEqualityIncludesBusinessBindingAndBranchMeaning(t *testing.T) {
	p := modelUnsignedPlan(t)
	if !p.Equal(p) {
		t.Fatal("reflexive equality")
	}
	h := p.Header()
	h.Binding.KeyRef = "other"
	other, e := evm.NewNativeTransferPlan(h, p.Parameters(), evm.NativeTransferPlanFields{To: p.To(), Amount: p.Value()})
	if e != nil || p.Equal(other) {
		t.Fatal("key binding ignored")
	}
	empty, _ := evm.NewCalldata(nil)
	call, e := evm.NewTrustedContractCallPlan(p.Header(), p.Parameters(), evm.TrustedContractCallPlanFields{ContractAddress: p.To(), NativeValue: p.Value(), Data: empty})
	if e != nil || p.Equal(call) {
		t.Fatal("same chain fields collapsed different accounting/operation")
	}
	data, _ := p.Data().Bytes()
	callData, _ := call.Data().Bytes()
	if !bytes.Equal(data, callData) {
		t.Fatal("wire-equivalent fixture not equivalent")
	}
}
