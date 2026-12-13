package canonicalcbor

import (
	"bytes"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type managementDTO struct {
	BackupProfile string `cbor:"21,keyasint,omitempty"`
	Config        []byte `cbor:"20,keyasint,omitempty"`
	AfterID       string `cbor:"18,keyasint,omitempty"`
	Limit         uint32 `cbor:"19,keyasint,omitempty"`
	Domain        string `cbor:"1,keyasint"`
	Version       uint64 `cbor:"2,keyasint"`
	Action        string `cbor:"3,keyasint"`
	Environment   string `cbor:"4,keyasint"`
	Instance      string `cbor:"5,keyasint"`
	Wallet        string `cbor:"6,keyasint"`
	Operation     string `cbor:"7,keyasint"`
	Creation      string `cbor:"8,keyasint"`
	Input         string `cbor:"9,keyasint"`
	Expected      uint64 `cbor:"10,keyasint"`
	Duration      uint64 `cbor:"11,keyasint"`
	Curve         string `cbor:"12,keyasint"`
	Public        []byte `cbor:"13,keyasint"`
	Chain         []byte `cbor:"14,keyasint"`
	Policy        []byte `cbor:"15,keyasint"`
	Package       []byte `cbor:"16,keyasint"`
	Verification  string `cbor:"17,keyasint"`
}
type ManagementCodec struct{ m modes }

func NewManagementCodec() (*ManagementCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &ManagementCodec{m}, nil
}
func (c *ManagementCodec) EncodeManagement(b model.Body) ([]byte, error) {
	if c == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	var cfg []byte
	if b.ConfigID != [32]byte{} {
		cfg = b.ConfigID[:]
	}
	return c.m.enc.Marshal(managementDTO{BackupProfile: b.BackupProfile, Config: cfg, Domain: model.Domain, Version: 1, Action: string(b.Action), Environment: b.Environment, Instance: string(b.Instance), Wallet: string(b.Wallet), Operation: string(b.Operation), Creation: string(b.Creation), Input: b.InputID, Expected: uint64(b.ExpectedVersion), Duration: b.DurationSeconds, Curve: string(b.Root.Curve), Public: b.Root.PublicKey[:], Chain: b.Root.ChainCode[:], Policy: b.PolicyHash[:], Package: b.PackageHash[:], Verification: string(b.VerificationID), AfterID: b.AfterID, Limit: b.Limit})
}
func (c *ManagementCodec) HashManagement(b model.Body) (identity.MessageDigest, error) {
	raw, e := c.EncodeManagement(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(model.Domain, raw)), nil
}
func (c *ManagementCodec) DecodeManagement(raw []byte) (out model.Body, err error) {
	bad := func() (model.Body, error) { return model.Body{}, core.ErrInvalidMessageEncoding }
	if c == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 8192) != nil {
		return bad()
	}
	var d managementDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.Domain || d.Version != 1 || len(d.Public) != 33 || len(d.Chain) != 32 || len(d.Policy) != 32 || len(d.Package) != 32 {
		return bad()
	}
	out = model.Body{BackupProfile: d.BackupProfile, Action: identity.APIAction(d.Action), Environment: d.Environment, Instance: core.InstanceID(d.Instance), Wallet: core.WalletID(d.Wallet), Operation: core.OperationID(d.Operation), Creation: core.OperationID(d.Creation), InputID: d.Input, ExpectedVersion: core.StateVersion(d.Expected), DurationSeconds: d.Duration, Root: wallet.LocalHDRootIdentity{Curve: d.Curve}, AfterID: d.AfterID, Limit: d.Limit, VerificationID: core.OperationID(d.Verification)}
	if len(d.Config) != 0 && len(d.Config) != 32 {
		return bad()
	}
	copy(out.ConfigID[:], d.Config)
	copy(out.Root.PublicKey[:], d.Public)
	copy(out.Root.ChainCode[:], d.Chain)
	copy(out.PolicyHash[:], d.Policy)
	copy(out.PackageHash[:], d.Package)
	want, e := c.EncodeManagement(out)
	if e != nil || !bytes.Equal(raw, want) {
		return bad()
	}
	return out, nil
}
