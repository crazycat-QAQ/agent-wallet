package evm_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func TestTransactionSignatureOwnsPublicComponentsAndRejectsImplicitEncoding(t *testing.T) {
	p := modelUnsignedPlan(t)
	d := model.NewSigningDigest([32]byte{})
	public := [33]byte{2, 9}
	sig := [65]byte{31: 1, 63: 2, 64: 1}
	v, e := model.NewTransactionSignature(p, d, public, sig)
	if e != nil || !v.Plan().Equal(p) || v.SigningDigest() != d || v.PublicKey() != public {
		t.Fatal("public binding lost", e)
	}
	// Shape checks deliberately cannot prove the point, signature or authority.
	public[1], sig[31] = 7, 8
	compact, e := v.Compact()
	r, s, parity, ce := v.Components()
	if e != nil || ce != nil || compact[31] != 1 || r != ([32]byte{31: 1}) || s != ([32]byte{31: 2}) || parity != 1 || v.PublicKey()[1] != 9 {
		t.Fatal("fixed-width components aliased or truncated")
	}
	compact[31] = 4
	again, _ := v.Compact()
	if again[31] != 1 {
		t.Fatal("output alias")
	}
	for _, bad := range []struct {
		p   model.TransactionPlan
		d   model.SigningDigest
		key [33]byte
		sig [65]byte
	}{
		{model.TransactionPlan{}, d, v.PublicKey(), again},
		{p, model.SigningDigest{}, v.PublicKey(), again},
		{p, d, [33]byte{4}, again},
		{p, d, v.PublicKey(), [65]byte{}},
		{p, d, v.PublicKey(), [65]byte{31: 1, 63: 2, 64: 27}},
	} {
		got, err := model.NewTransactionSignature(bad.p, bad.d, bad.key, bad.sig)
		if err == nil || !reflect.ValueOf(got).IsZero() {
			t.Fatal("bad shape released partial signature")
		}
	}
	if fmt.Sprintf("%#v", v) != "EVMTransactionSignature{bytes:65}" || v.LogValue().String() != "EVMTransactionSignature{bytes:65}" {
		t.Fatal("signature logged full snapshot or components")
	}
	if raw, err := json.Marshal(v); err == nil || len(raw) != 0 {
		t.Fatal("implicit signature JSON")
	}
	if json.Unmarshal([]byte(`{}`), &v) == nil || !reflect.ValueOf(v).IsZero() {
		t.Fatal("stale signature survived decode failure")
	}
	if got, err := v.Compact(); err == nil || got != ([65]byte{}) {
		t.Fatal("missing signature returned bytes")
	}
	if r, s, parity, err := v.Components(); err == nil || r != ([32]byte{}) || s != ([32]byte{}) || parity != 0 {
		t.Fatal("missing signature returned components")
	}
}
