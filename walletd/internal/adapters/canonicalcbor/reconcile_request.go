package canonicalcbor

import (
	"bytes"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

type reconcileRequestDTO struct {
	Domain      string `cbor:"1,keyasint"`
	Version     uint64 `cbor:"2,keyasint"`
	Environment string `cbor:"3,keyasint"`
	Instance    string `cbor:"4,keyasint"`
	Wallet      string `cbor:"5,keyasint"`
	Request     string `cbor:"6,keyasint"`
	Operation   string `cbor:"7,keyasint"`
	Plan        []byte `cbor:"8,keyasint"`
}
type ReconcileRequestCodec struct{ m modes }

func NewReconcileRequestCodec() (*ReconcileRequestCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &ReconcileRequestCodec{m}, nil
}
func (c *ReconcileRequestCodec) EncodeReconcile(b evm.ReconcileBody) ([]byte, error) {
	if c == nil || b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return c.m.enc.Marshal(reconcileRequestDTO{evm.ReconcileRequestDomain, 1, b.Ref.Environment, string(b.Ref.Wallet.InstanceID), string(b.Ref.Wallet.WalletID), b.Ref.RequestID, string(b.OperationID), b.PlanHash[:]})
}
func (c *ReconcileRequestCodec) HashReconcile(b evm.ReconcileBody) (identity.MessageDigest, error) {
	raw, e := c.EncodeReconcile(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(evm.ReconcileRequestDomain, raw)), nil
}
func (c *ReconcileRequestCodec) DecodeReconcile(raw []byte) (evm.ReconcileBody, error) {
	bad := core.ErrInvalidMessageEncoding
	if c == nil || c.m.validateBounded(raw, 4096) != nil {
		return evm.ReconcileBody{}, bad
	}
	var d reconcileRequestDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != evm.ReconcileRequestDomain || d.Version != 1 || len(d.Plan) != 32 {
		return evm.ReconcileBody{}, bad
	}
	b := evm.ReconcileBody{Ref: job.JobRef{Environment: d.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}, RequestID: d.Request}, OperationID: core.OperationID(d.Operation)}
	copy(b.PlanHash[:], d.Plan)
	want, e := c.EncodeReconcile(b)
	if e != nil || !bytes.Equal(want, raw) {
		return evm.ReconcileBody{}, bad
	}
	return b, nil
}
