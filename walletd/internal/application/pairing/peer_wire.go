package pairing

import (
	"bytes"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type signedPeerRecordWire struct {
	Body  []byte `json:"body"`
	Proof []byte `json:"proof"`
}

func encodeSignedPeerRecord(c protocol.PeeringCodec, id protocol.CanonicalCodec, r model.SignedRecord) ([]byte, error) {
	b, e := c.EncodePeerRecord(r.Body)
	if e != nil {
		return nil, e
	}
	p, e := id.EncodeSignedPeerEnvelope(r.Proof)
	if e != nil {
		return nil, e
	}
	return json.Marshal(signedPeerRecordWire{b, p})
}
func decodeSignedPeerRecord(c protocol.PeeringCodec, id protocol.CanonicalCodec, raw []byte) (model.SignedRecord, error) {
	if len(raw) > 131072 {
		return model.SignedRecord{}, core.ErrInvalidMessageEncoding
	}
	var w signedPeerRecordWire
	if json.Unmarshal(raw, &w) != nil {
		return model.SignedRecord{}, core.ErrInvalidMessageEncoding
	}
	// The wrapper is an opaque versioned protocol value emitted by our encoder.
	// Reject duplicate/unknown fields and alternate JSON/base64 spellings.
	canonical, e := json.Marshal(w)
	if e != nil || !bytes.Equal(canonical, raw) {
		return model.SignedRecord{}, core.ErrInvalidMessageEncoding
	}
	b, e := c.DecodePeerRecord(w.Body)
	if e != nil {
		return model.SignedRecord{}, e
	}
	p, e := id.DecodeSignedPeerEnvelope(w.Proof)
	if e != nil {
		return model.SignedRecord{}, e
	}
	return model.SignedRecord{Body: b, Proof: p}, nil
}
