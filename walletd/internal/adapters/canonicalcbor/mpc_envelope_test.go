package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
)

type mpcVector struct {
	Name          string `json:"name"`
	KeyIndex      int    `json:"key_index"`
	HeaderHex     string `json:"header_hex"`
	HeaderHashHex string `json:"header_hash_hex"`
	PayloadHex    string `json:"payload_hex"`
	EnvelopeHex   string `json:"envelope_hex"`
	SignatureHex  string `json:"signature_hex"`
}

func mpcVectors(t testing.TB) []mpcVector {
	t.Helper()
	raw, err := os.ReadFile("../../../../protocol/testdata/mpc-envelope-v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []mpcVector `json:"vectors"`
	}
	if json.Unmarshal(raw, &f) != nil || len(f.Vectors) != 6 {
		t.Fatal("MPC fixture contract")
	}
	return f.Vectors
}
func mpcHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMPCSharedIndependentGoldenVectors(t *testing.T) {
	c, err := NewMPCEnvelopeCodec()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range mpcVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			raw := mpcHex(t, v.HeaderHex)
			h, err := c.DecodeMPCHeader(raw)
			if err != nil {
				t.Fatal(err)
			}
			again, err := c.EncodeMPCHeader(h)
			if err != nil || !bytes.Equal(raw, again) {
				t.Fatal("header wire")
			}
			hash, err := c.HashMPCHeader(h)
			if err != nil || hex.EncodeToString(hash[:]) != v.HeaderHashHex {
				t.Fatal("header digest")
			}
			if h.Scope.WalletID != "wallet-1" || h.Scope.KeyRef != "key-1" || h.Scope.ParticipantSet != [2]string{"party-a", "party-b"} || h.Sender.PartyID != h.Scope.ParticipantSet[v.KeyIndex] || h.Round > 5 {
				t.Fatal("field mapping")
			}
			raw = mpcHex(t, v.EnvelopeHex)
			e, err := c.DecodeMPCEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Destroy()
			again, err = c.EncodeMPCEnvelope(e)
			if err != nil || !bytes.Equal(raw, again) || e.Header != h || !bytes.Equal(e.PayloadBytes(), mpcHex(t, v.PayloadHex)) {
				t.Fatal("envelope mapping")
			}
		})
	}
}

func TestMPCStrictWireRejections(t *testing.T) {
	c, _ := NewMPCEnvelopeCodec()
	v := mpcVectors(t)[0]
	raw := mpcHex(t, v.HeaderHex)
	var fields map[uint64]any
	if c.m.dec.Unmarshal(raw, &fields) != nil {
		t.Fatal("fixture")
	}
	delete(fields, 8)
	missing, _ := c.m.enc.Marshal(fields)
	fields[8] = false
	fields[99] = "unknown"
	unknown, _ := c.m.enc.Marshal(fields)
	duplicates := append([]byte{0xad}, raw[1:]...)
	duplicates = append(duplicates, 0x05, 0x00)
	badHeaders := [][]byte{nil, {0xa0}, append(append([]byte{}, raw...), 0), append([]byte{0xb8, 0x0c}, raw[1:]...), append([]byte{0xc0}, raw...), missing, unknown, duplicates, make([]byte, model.MaxHeaderBytes+1)}
	for _, bad := range badHeaders {
		if h, err := c.DecodeMPCHeader(bad); err == nil || h != (model.Header{}) {
			t.Fatal("malformed header published")
		}
	}
	wire := mpcHex(t, v.EnvelopeHex)
	var d mpcEnvelopeDTO
	if c.m.dec.Unmarshal(wire, &d) != nil {
		t.Fatal("fixture")
	}
	d.Payload[0] ^= 1
	tampered, _ := c.m.enc.Marshal(d)
	d.Payload[0] ^= 1
	d.Signature = nil
	unsigned, _ := c.m.enc.Marshal(d)
	for _, bad := range [][]byte{nil, {0xa0}, tampered, unsigned, append(append([]byte{}, wire...), 0), make([]byte, model.MaxEnvelopeBytes+1)} {
		if e, err := c.DecodeMPCEnvelope(bad); err == nil || !reflect.ValueOf(e).IsZero() {
			t.Fatal("malformed envelope published")
		}
	}
}

func TestMPCPayloadBoundAndHash(t *testing.T) {
	c, _ := NewMPCEnvelopeCodec()
	h, err := c.DecodeMPCHeader(mpcHex(t, mpcVectors(t)[0].HeaderHex))
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, model.MaxPayloadBytes} {
		payload := bytes.Repeat([]byte{0xa5}, size)
		h.PayloadBytes = uint64(size)
		h.PayloadHash, _ = c.HashMPCPayload(payload)
		e, err := model.NewEnvelope(h, payload, identity.MessageSignature{1})
		if err != nil {
			t.Fatal(err)
		}
		wire, err := c.EncodeMPCEnvelope(e)
		e.Destroy()
		if err != nil || len(wire) > model.MaxEnvelopeBytes {
			t.Fatal("valid bound", err)
		}
		decoded, err := c.DecodeMPCEnvelope(wire)
		if err != nil {
			t.Fatal(err)
		}
		decoded.Destroy()
		clear(wire)
	}
	if h, err := c.HashMPCPayload(make([]byte, model.MaxPayloadBytes+1)); err == nil || h != (identity.MessageDigest{}) {
		t.Fatal("payload bound")
	}
}

func FuzzMPCEnvelopeCanonical(f *testing.F) {
	c, _ := NewMPCEnvelopeCodec()
	for _, v := range mpcVectors(f) {
		f.Add(mpcHex(f, v.HeaderHex))
		f.Add(mpcHex(f, v.EnvelopeHex))
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if h, err := c.DecodeMPCHeader(raw); err == nil {
			again, err := c.EncodeMPCHeader(h)
			if err != nil || !bytes.Equal(raw, again) {
				t.Fatal("header normalization")
			}
		} else if h != (model.Header{}) {
			t.Fatal("partial header")
		}
		if e, err := c.DecodeMPCEnvelope(raw); err == nil {
			defer e.Destroy()
			again, err := c.EncodeMPCEnvelope(e)
			if err != nil || !bytes.Equal(raw, again) {
				t.Fatal("envelope normalization")
			}
			clear(again)
		} else if !reflect.ValueOf(e).IsZero() {
			t.Fatal("partial envelope")
		}
	})
}
