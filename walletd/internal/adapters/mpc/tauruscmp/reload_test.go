package tauruscmp

import (
	"bytes"
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"os"
	"testing"
)

type reshuffledWire struct {
	mpc.MessageIO
	duplicate bool
	held      []byte
	round     m.Round
}

func (w *reshuffledWire) Send(c context.Context, r m.Round, b []byte) error {
	if r.Number != 2 {
		return w.MessageIO.Send(c, r, b)
	}
	if w.duplicate {
		if e := w.MessageIO.Send(c, r, b); e != nil {
			return e
		}
		return w.MessageIO.Send(c, r, b)
	}
	if w.held == nil {
		w.held = bytes.Clone(b)
		w.round = r
		return nil
	}
	if e := w.MessageIO.Send(c, r, b); e != nil {
		return e
	}
	return w.MessageIO.Send(c, w.round, w.held)
}
func TestHistoricalSharesSignWhenDeliveryOrderChanges(t *testing.T) {
	f := newOperationFixture(t)
	for i, name := range []string{"config-a.cbor", "config-b.cbor"} {
		raw, e := os.ReadFile("testdata/v0.7.0-alpha/" + name)
		if e != nil {
			t.Fatal(e)
		}
		packed := append(configPrefix(f.scopes[i]), raw...)
		clear(raw)
		blob, e := secret.NewSecretBytes(packed)
		clear(packed)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(blob.Destroy)
		f.blobs[i] = blob
	}
	for _, dup := range []bool{false, true} {
		var values [2]signing.SignatureResult
		errs := exercisePair(t, f.d, func(c context.Context, i int, w mpc.MessageIO) error {
			if i == 1 {
				inject := &reshuffledWire{MessageIO: w, duplicate: dup}
				defer func() { clear(inject.held) }()
				w = inject
			}
			v, e := directSign(c, f.d, f.scopes[i].Role, f.params, f.read(i), w, recordedCommit)
			values[i] = v
			return e
		})
		if dup {
			if errs[0] == nil || values[0] != (signing.SignatureResult{}) {
				t.Fatal("duplicate accepted", errs)
			}
		} else if errs != [2]error{} || values[0] != values[1] || values[0].PublicKey != f.params.PublicKey {
			t.Fatal("reordered valid messages", errs)
		}
	}
}
func TestDirectSignRequiresPolicyGate(t *testing.T) {
	f := newOperationFixture(t)
	_, e := NewDirectSign(core.RolePolicy, f.read(1), func(context.Context, m.Descriptor) (mpc.SignParameters, error) { return f.params, nil }, nil, func(context.Context, m.Descriptor, signing.SignatureResult) error { return nil })
	if e == nil {
		t.Fatal("ungated signer constructed")
	}
}
