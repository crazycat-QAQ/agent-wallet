package canonicalcbor

import (
	"bytes"
	"crypto/sha256"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"time"
)

const AuditMaxBytes = 4096
const auditTime = "2006-01-02T15:04:05.000000000Z"

type auditDTO struct {
	Domain       string `cbor:"1,keyasint"`
	Version      uint64 `cbor:"2,keyasint"`
	Environment  string `cbor:"3,keyasint"`
	Instance     string `cbor:"4,keyasint"`
	Wallet       string `cbor:"5,keyasint"`
	Actor        string `cbor:"6,keyasint"`
	EventID      string `cbor:"7,keyasint"`
	Sequence     uint64 `cbor:"8,keyasint"`
	Previous     []byte `cbor:"9,keyasint"`
	Related      []byte `cbor:"10,keyasint"`
	Kind         string `cbor:"11,keyasint"`
	Subject      string `cbor:"12,keyasint"`
	StateVersion uint64 `cbor:"13,keyasint"`
	StateHash    []byte `cbor:"14,keyasint"`
	KeyID        []byte `cbor:"15,keyasint"`
	KeyVersion   uint64 `cbor:"16,keyasint"`
	Created      string `cbor:"17,keyasint"`
}
type signedAuditDTO struct {
	Body      []byte `cbor:"1,keyasint"`
	Signature []byte `cbor:"2,keyasint"`
}
type AuditCodec struct{ m modes }

func NewAuditCodec() (*AuditCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &AuditCodec{m}, nil
}
func (c *AuditCodec) EncodeAudit(e audit.Event) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if e.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(auditDTO{audit.Domain, e.Version, e.Chain.Environment, string(e.Chain.Wallet.InstanceID), string(e.Chain.Wallet.WalletID), string(e.Chain.Actor), e.EventID, uint64(e.Sequence), e.PreviousHash[:], e.RelatedHash[:], string(e.Fact.Kind), e.Fact.SubjectID, uint64(e.Fact.Version), e.Fact.StateHash[:], e.KeyID[:], uint64(e.KeyVersion), e.CreatedAt.UTC().Format(auditTime)})
}
func auditDigest(domain string, b []byte) audit.Hash {
	h := sha256.New()
	h.Write([]byte(domain + "\x00"))
	h.Write(b)
	return audit.Hash(h.Sum(nil))
}
func (c *AuditCodec) HashAudit(e audit.Event) (audit.Hash, error) {
	b, x := c.EncodeAudit(e)
	if x != nil {
		return audit.Hash{}, x
	}
	return auditDigest(audit.Domain, b), nil
}
func (c *AuditCodec) DecodeAudit(raw []byte) (audit.Event, error) {
	var e audit.Event
	bad := func() (audit.Event, error) { return audit.Event{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return e, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, AuditMaxBytes) != nil {
		return bad()
	}
	var d auditDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != audit.Domain || len(d.Previous) != 32 || len(d.Related) != 32 || len(d.StateHash) != 32 || len(d.KeyID) != 32 {
		return bad()
	}
	e = audit.Event{Version: d.Version, Chain: audit.Chain{Environment: d.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}, Actor: core.NodeRole(d.Actor)}, EventID: d.EventID, Sequence: core.StateVersion(d.Sequence), Fact: audit.Fact{Kind: audit.Kind(d.Kind), SubjectID: d.Subject, Version: core.StateVersion(d.StateVersion)}, KeyVersion: core.StateVersion(d.KeyVersion)}
	copy(e.PreviousHash[:], d.Previous)
	copy(e.RelatedHash[:], d.Related)
	copy(e.Fact.StateHash[:], d.StateHash)
	copy(e.KeyID[:], d.KeyID)
	var x error
	e.CreatedAt, x = time.Parse(auditTime, d.Created)
	if x != nil {
		return bad()
	}
	b, x := c.EncodeAudit(e)
	if x != nil || !bytes.Equal(raw, b) {
		return bad()
	}
	return e, nil
}
func (c *AuditCodec) EncodeSignedAudit(e audit.SignedEvent) ([]byte, error) {
	if e.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	b, x := c.EncodeAudit(e.Event)
	if x != nil {
		return nil, x
	}
	return c.m.enc.Marshal(signedAuditDTO{b, e.Signature[:]})
}
func (c *AuditCodec) DecodeSignedAudit(raw []byte) (audit.SignedEvent, error) {
	var out audit.SignedEvent
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, AuditMaxBytes) != nil {
		return out, core.ErrInvalidMessageEncoding
	}
	var d signedAuditDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || len(d.Signature) != 64 {
		return out, core.ErrInvalidMessageEncoding
	}
	e, x := c.DecodeAudit(d.Body)
	if x != nil {
		return out, x
	}
	out.Event = e
	copy(out.Signature[:], d.Signature)
	b, x := c.EncodeSignedAudit(out)
	if x != nil || !bytes.Equal(b, raw) {
		return audit.SignedEvent{}, core.ErrInvalidMessageEncoding
	}
	return out, nil
}
func (c *AuditCodec) HashSignedAudit(e audit.SignedEvent) (audit.Hash, error) {
	b, x := c.EncodeSignedAudit(e)
	if x != nil {
		return audit.Hash{}, x
	}
	return auditDigest(audit.SignedDomain, b), nil
}
