package canonicalcbor

import (
	"bytes"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

type broadcastDTO struct {
	Domain      string `cbor:"1,keyasint"`
	Version     uint64 `cbor:"2,keyasint"`
	Environment string `cbor:"3,keyasint"`
	Instance    string `cbor:"4,keyasint"`
	Wallet      string `cbor:"5,keyasint"`
	Request     string `cbor:"6,keyasint"`
	Report      string `cbor:"7,keyasint"`
	Plan        []byte `cbor:"8,keyasint"`
	Generation  uint64 `cbor:"9,keyasint"`
	Attempt     string `cbor:"10,keyasint"`
	Outcome     string `cbor:"11,keyasint"`
	Hash        []byte `cbor:"12,keyasint"`
	Failure     string `cbor:"13,keyasint"`
}
type BroadcastReportCodec struct{ m modes }

func NewBroadcastReportCodec() (*BroadcastReportCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &BroadcastReportCodec{m}, nil
}
func (c *BroadcastReportCodec) EncodeBroadcastReport(b evm.BroadcastReport) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	var hash []byte
	if b.TransactionHash != nil {
		h, _ := b.TransactionHash.Bytes32()
		hash = h[:]
	}
	return c.m.enc.Marshal(broadcastDTO{evm.BroadcastReportDomain, 1, b.Ref.Environment, string(b.Ref.Wallet.InstanceID), string(b.Ref.Wallet.WalletID), b.Ref.RequestID, b.ReportID, b.PlanHash[:], uint64(b.Generation), b.SigningAttemptID, string(b.Outcome), hash, string(b.Failure)})
}
func (c *BroadcastReportCodec) HashBroadcastReport(b evm.BroadcastReport) ([32]byte, error) {
	raw, e := c.EncodeBroadcastReport(b)
	if e != nil {
		return [32]byte{}, e
	}
	return auditDigest(evm.BroadcastReportDomain, raw), nil
}
func (c *BroadcastReportCodec) DecodeBroadcastReport(raw []byte) (out evm.BroadcastReport, err error) {
	bad := func() (evm.BroadcastReport, error) { return evm.BroadcastReport{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 4096) != nil {
		return bad()
	}
	var d broadcastDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != evm.BroadcastReportDomain || d.Version != 1 || len(d.Plan) != 32 || d.Hash != nil && len(d.Hash) != 32 {
		return bad()
	}
	out = evm.BroadcastReport{Ref: job.JobRef{Environment: d.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}, RequestID: d.Request}, ReportID: d.Report, Generation: core.StateVersion(d.Generation), SigningAttemptID: d.Attempt, Outcome: evm.BroadcastOutcome(d.Outcome), Failure: evm.BroadcastFailure(d.Failure)}
	copy(out.PlanHash[:], d.Plan)
	if d.Hash != nil {
		var h [32]byte
		copy(h[:], d.Hash)
		v := evm.NewTransactionHash(h)
		out.TransactionHash = &v
	}
	b, e := c.EncodeBroadcastReport(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
