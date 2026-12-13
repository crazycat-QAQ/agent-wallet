package canonicalcbor

import (
	"bytes"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	"time"
)

type criticalDTO struct {
	Fields    auditDTO `cbor:"1,keyasint"`
	DeviceID  string   `cbor:"2,keyasint"`
	AuditHash []byte   `cbor:"3,keyasint"`
}
type CriticalCodec struct{ m modes }

func NewCriticalCodec() (*CriticalCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &CriticalCodec{m}, nil
}
func (c *CriticalCodec) EncodeCritical(r journal.Record) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if r.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(criticalDTO{Fields: auditDTO{journal.Domain, r.Version, r.Chain.Environment, string(r.Chain.Wallet.InstanceID), string(r.Chain.Wallet.WalletID), string(r.Chain.Actor), r.EventID, uint64(r.Sequence), r.PreviousHash[:], make([]byte, 32), string(r.Fact.Kind), r.Fact.SubjectID, uint64(r.Fact.Version), r.Fact.StateHash[:], r.KeyID[:], uint64(r.KeyVersion), r.CreatedAt.UTC().Format(auditTime)}, DeviceID: r.DeviceID, AuditHash: r.AuditHash[:]})
}
func (c *CriticalCodec) HashCritical(r journal.Record) (journal.Hash, error) {
	b, e := c.EncodeCritical(r)
	if e != nil {
		return journal.Hash{}, e
	}
	return journal.Hash(auditDigest(journal.Domain, b)), nil
}
func (c *CriticalCodec) DecodeCritical(raw []byte) (journal.Record, error) {
	var r journal.Record
	bad := func() (journal.Record, error) { return journal.Record{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return r, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, AuditMaxBytes) != nil {
		return bad()
	}
	var d criticalDTO
	if c.m.dec.Unmarshal(raw, &d) != nil {
		return bad()
	}
	f := d.Fields
	if f.Domain != journal.Domain || len(f.Previous) != 32 || len(f.Related) != 32 || !bytes.Equal(f.Related, make([]byte, 32)) || len(f.StateHash) != 32 || len(f.KeyID) != 32 || len(d.AuditHash) != 32 {
		return bad()
	}
	r = journal.Record{Version: f.Version, Chain: audit.Chain{Environment: f.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(f.Instance), WalletID: core.WalletID(f.Wallet)}, Actor: core.NodeRole(f.Actor)}, EventID: f.EventID, Sequence: core.StateVersion(f.Sequence), Fact: audit.Fact{Kind: audit.Kind(f.Kind), SubjectID: f.Subject, Version: core.StateVersion(f.StateVersion)}, DeviceID: d.DeviceID, KeyVersion: core.StateVersion(f.KeyVersion)}
	copy(r.PreviousHash[:], f.Previous)
	copy(r.AuditHash[:], d.AuditHash)
	copy(r.Fact.StateHash[:], f.StateHash)
	copy(r.KeyID[:], f.KeyID)
	var e error
	r.CreatedAt, e = time.Parse(auditTime, f.Created)
	if e != nil {
		return bad()
	}
	b, e := c.EncodeCritical(r)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return r, nil
}
func (c *CriticalCodec) EncodeSignedCritical(r journal.SignedRecord) ([]byte, error) {
	if r.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	b, e := c.EncodeCritical(r.Record)
	if e != nil {
		return nil, e
	}
	return c.m.enc.Marshal(signedAuditDTO{b, r.Signature[:]})
}
func (c *CriticalCodec) DecodeSignedCritical(raw []byte) (journal.SignedRecord, error) {
	var r journal.SignedRecord
	if c == nil || c.m.dec == nil {
		return r, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, AuditMaxBytes) != nil {
		return r, core.ErrInvalidMessageEncoding
	}
	var d signedAuditDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || len(d.Signature) != 64 {
		return r, core.ErrInvalidMessageEncoding
	}
	v, e := c.DecodeCritical(d.Body)
	if e != nil {
		return r, e
	}
	r.Record = v
	copy(r.Signature[:], d.Signature)
	b, e := c.EncodeSignedCritical(r)
	if e != nil || !bytes.Equal(b, raw) {
		return journal.SignedRecord{}, core.ErrInvalidMessageEncoding
	}
	return r, nil
}
func (c *CriticalCodec) HashSignedCritical(r journal.SignedRecord) (journal.Hash, error) {
	b, e := c.EncodeSignedCritical(r)
	if e != nil {
		return journal.Hash{}, e
	}
	return journal.Hash(auditDigest(journal.SignedDomain, b)), nil
}
