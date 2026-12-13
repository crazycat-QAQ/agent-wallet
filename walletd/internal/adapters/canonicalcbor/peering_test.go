package canonicalcbor

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"reflect"
	"strings"
	"testing"
)

func TestPeeringControlClosedCanonical(t *testing.T) {
	c, _ := NewPeeringCodec()
	b := model.Command{Action: model.CertificateIssue, Environment: "test", Instance: "local-a", PairingID: strings.Repeat("a", 64), OperationID: "issue", Version: 1}
	raw, e := c.EncodePeerCommand(b)
	if e != nil {
		t.Fatal(e)
	}
	v, e := c.DecodePeerCommand(raw)
	if e != nil || !reflect.DeepEqual(v.Payload, []byte{}) || v.Action != b.Action {
		t.Fatal(e)
	}
	again, e := c.EncodePeerCommand(v)
	if e != nil || !bytes.Equal(raw, again) {
		t.Fatal("canonical mismatch")
	}
	for _, bad := range [][]byte{nil, {0xa0}, append(raw, 0)} {
		v, e := c.DecodePeerCommand(bad)
		if e == nil || !reflect.ValueOf(v).IsZero() {
			t.Fatal("bad command accepted")
		}
	}
	b.Action = "unknown"
	if _, e = c.EncodePeerCommand(b); e == nil {
		t.Fatal("unknown action")
	}
}
func FuzzPeeringCanonical(f *testing.F) {
	c, _ := NewPeeringCodec()
	b := model.Command{Action: model.CertificateIssue, Environment: "test", Instance: core.InstanceID("a"), PairingID: strings.Repeat("a", 64), OperationID: "issue", Version: 1}
	raw, _ := c.EncodePeerCommand(b)
	f.Add(raw)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if v, e := c.DecodePeerCommand(raw); e == nil {
			again, x := c.EncodePeerCommand(v)
			if x != nil || !bytes.Equal(raw, again) {
				t.Fatal("command normalization")
			}
			h, x := c.HashPeerCommand(v)
			if x != nil || h == (identity.MessageDigest{}) {
				t.Fatal("hash")
			}
		} else if !reflect.ValueOf(v).IsZero() {
			t.Fatal("partial command")
		}
		if v, e := c.DecodePeerRecord(raw); e == nil {
			again, x := c.EncodePeerRecord(v)
			if x != nil || !bytes.Equal(raw, again) {
				t.Fatal("record normalization")
			}
		} else if !reflect.ValueOf(v).IsZero() {
			t.Fatal("partial record")
		}
		if v, e := c.DecodeCertificateStatement(raw); e == nil {
			again, x := c.EncodeCertificateStatement(v)
			if x != nil || !bytes.Equal(raw, again) {
				t.Fatal("certificate normalization")
			}
		} else if !reflect.ValueOf(v).IsZero() {
			t.Fatal("partial statement")
		}
	})
}
