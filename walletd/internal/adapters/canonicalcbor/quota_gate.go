package canonicalcbor

import (
	"bytes"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

type checkpointDTO struct {
	Session string `cbor:"1,keyasint"`
	Config  string `cbor:"2,keyasint"`
	Hash    []byte `cbor:"3,keyasint"`
}
type exposureDTO struct {
	RecoveryBatch []byte            `cbor:"12,keyasint,omitempty"`
	Domain        string            `cbor:"1,keyasint"`
	Version       uint64            `cbor:"2,keyasint"`
	Entry         quotaEntryDTO     `cbor:"3,keyasint"`
	Authorization []byte            `cbor:"4,keyasint"`
	Attempt       string            `cbor:"5,keyasint"`
	Mode          string            `cbor:"6,keyasint"`
	MPC           *checkpointDTO    `cbor:"7,keyasint"`
	Sequence      uint64            `cbor:"8,keyasint"`
	JobVersion    uint64            `cbor:"9,keyasint"`
	Authority     quotaAuthorityDTO `cbor:"10,keyasint"`
	LockedAt      string            `cbor:"11,keyasint"`
}
type ExposureCodec struct{ m modes }

func NewExposureCodec() (*ExposureCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &ExposureCodec{m}, nil
}
func (c *ExposureCodec) EncodeExposure(r quota.ExposureReceipt) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if r.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	q := r.Request
	d := exposureDTO{Domain: quota.ExposureDomain, Version: r.Version, Entry: quotaEntryWire(r.Reservation), Authorization: q.AuthorizationHash[:], Attempt: q.SigningAttemptID, Mode: string(q.Mode), Sequence: uint64(r.Sequence), JobVersion: uint64(r.JobVersion), Authority: quotaAuthorityWire(r.Authority), LockedAt: r.LockedAt.UTC().Format(auditTime)}
	if r.Reservation.Source == quota.SourceRecoveryCancel {
		d.RecoveryBatch = r.Reservation.GrantHash[:]
	}
	if q.MPC != nil {
		d.MPC = &checkpointDTO{q.MPC.SessionID, q.MPC.ActiveConfigID, q.MPC.Hash[:]}
	}
	return c.m.enc.Marshal(d)
}
func (c *ExposureCodec) HashExposure(r quota.ExposureReceipt) (quota.Hash, error) {
	b, e := c.EncodeExposure(r)
	if e != nil {
		return quota.Hash{}, e
	}
	return quota.Hash(auditDigest(quota.ExposureDomain, b)), nil
}
func (c *ExposureCodec) DecodeExposure(raw []byte) (out quota.ExposureReceipt, err error) {
	bad := func() (quota.ExposureReceipt, error) { return quota.ExposureReceipt{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, QuotaMaxBytes) != nil {
		return bad()
	}
	var d exposureDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != quota.ExposureDomain || len(d.Authorization) != 32 {
		return bad()
	}
	out.Version = d.Version
	if len(d.RecoveryBatch) == 32 {
		grant := [32]byte(d.RecoveryBatch)
		out.Reservation, err = d.Entry.withSource(quota.SourceRecoveryCancel, &grant)
	} else if len(d.RecoveryBatch) == 0 {
		out.Reservation, err = d.Entry.value()
	} else {
		return bad()
	}
	if err != nil {
		return bad()
	}
	out.Request = quota.LockExposureRequest{Ref: out.Reservation.Ref, ReservationID: out.Reservation.ID, PlanHash: out.Reservation.Plan.Hash, SigningAttemptID: d.Attempt, Mode: core.WalletMode(d.Mode)}
	copy(out.Request.AuthorizationHash[:], d.Authorization)
	if d.MPC != nil {
		if len(d.MPC.Hash) != 32 {
			return bad()
		}
		out.Request.MPC = &quota.MPCCheckpoint{SessionID: d.MPC.Session, ActiveConfigID: d.MPC.Config}
		copy(out.Request.MPC.Hash[:], d.MPC.Hash)
	}
	out.Sequence = core.StateVersion(d.Sequence)
	out.JobVersion = core.StateVersion(d.JobVersion)
	out.Authority, err = d.Authority.value()
	if err != nil {
		return bad()
	}
	out.LockedAt, err = time.Parse(auditTime, d.LockedAt)
	if err != nil {
		return bad()
	}
	b, e := c.EncodeExposure(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
func (c *ExposureCodec) EncodeSignedExposure(r quota.SignedExposure) ([]byte, error) {
	if r.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	b, e := c.EncodeExposure(r.Receipt)
	if e != nil {
		return nil, e
	}
	return c.m.enc.Marshal(signedAuditDTO{b, r.Signature[:]})
}
func (c *ExposureCodec) DecodeSignedExposure(raw []byte) (out quota.SignedExposure, err error) {
	bad := func() (quota.SignedExposure, error) { return quota.SignedExposure{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, QuotaMaxBytes) != nil {
		return bad()
	}
	var d signedAuditDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || len(d.Signature) != 64 {
		return bad()
	}
	out.Receipt, err = c.DecodeExposure(d.Body)
	if err != nil {
		return bad()
	}
	copy(out.Signature[:], d.Signature)
	b, e := c.EncodeSignedExposure(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
func (c *ExposureCodec) HashSignedExposure(r quota.SignedExposure) (quota.Hash, error) {
	b, e := c.EncodeSignedExposure(r)
	if e != nil {
		return quota.Hash{}, e
	}
	return quota.Hash(auditDigest(quota.SignedExposureDomain, b)), nil
}

type blockReferenceDTO struct {
	Number uint64 `cbor:"1,keyasint"`
	Hash   []byte `cbor:"2,keyasint"`
}
type finalizedDTO struct {
	Hash        []byte            `cbor:"1,keyasint"`
	Block       blockReferenceDTO `cbor:"2,keyasint"`
	Anchor      blockReferenceDTO `cbor:"3,keyasint"`
	Success     bool              `cbor:"4,keyasint"`
	Gas         []byte            `cbor:"5,keyasint"`
	Value       []byte            `cbor:"6,keyasint"`
	FeeContract evm.FeeContract   `cbor:"8,keyasint,omitempty"`
	TokenProven bool              `cbor:"7,keyasint"`
	Fees        [][]byte          `cbor:"9,keyasint,omitempty"`
}

func paidFeesWire(v evm.PaidFees) [][]byte {
	if v == (evm.PaidFees{}) {
		return nil
	}
	x, _ := v.Execution.Bytes32()
	y, _ := v.L1Data.Bytes32()
	z, _ := v.Operator.Bytes32()
	return [][]byte{x[:], y[:], z[:]}
}
func decodePaidFees(parts [][]byte) (evm.PaidFees, error) {
	var v evm.PaidFees
	if parts == nil {
		return v, nil
	}
	if len(parts) != 3 {
		return v, core.ErrInvalidMessageEncoding
	}
	for i, p := range []*evm.Uint256{&v.Execution, &v.L1Data, &v.Operator} {
		n, e := planUint256(parts[i])
		if e != nil {
			return v, e
		}
		*p = n
	}
	return v, nil
}

type settlementDTO struct {
	Domain      string       `cbor:"1,keyasint"`
	Version     uint64       `cbor:"2,keyasint"`
	Environment string       `cbor:"3,keyasint"`
	Instance    string       `cbor:"4,keyasint"`
	Wallet      string       `cbor:"5,keyasint"`
	Request     string       `cbor:"6,keyasint"`
	Plan        []byte       `cbor:"7,keyasint"`
	Exposure    []byte       `cbor:"8,keyasint"`
	EVM         finalizedDTO `cbor:"9,keyasint"`
	Sequence    uint64       `cbor:"10,keyasint"`
	AcceptedAt  string       `cbor:"11,keyasint"`
}
type SettlementCodec struct{ m modes }

func NewSettlementCodec() (*SettlementCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &SettlementCodec{m}, nil
}
func (c *SettlementCodec) EncodeSettlement(r quota.SettlementRecord) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if r.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	v := r.EVM
	gas, _ := v.ActualGas.Bytes32()
	value, _ := v.OuterValueSpent.Bytes32()
	return c.m.enc.Marshal(settlementDTO{quota.SettlementDomain, r.Version, r.Ref.Environment, string(r.Ref.Wallet.InstanceID), string(r.Ref.Wallet.WalletID), r.Ref.RequestID, r.PlanHash[:], r.ExposureHash[:], finalizedDTO{v.TransactionHash[:], blockReferenceDTO{v.ReceiptBlock.Number, v.ReceiptBlock.Hash[:]}, blockReferenceDTO{v.FinalityAnchor.Number, v.FinalityAnchor.Hash[:]}, v.Success, gas[:], value[:], v.FeeContract, v.TokenTransferProven, paidFeesWire(v.Fees)}, uint64(r.Sequence), r.AcceptedAt.UTC().Format(auditTime)})
}
func (c *SettlementCodec) HashSettlement(r quota.SettlementRecord) (quota.Hash, error) {
	b, e := c.EncodeSettlement(r)
	if e != nil {
		return quota.Hash{}, e
	}
	return quota.Hash(auditDigest(quota.SettlementDomain, b)), nil
}
func (c *SettlementCodec) DecodeSettlement(raw []byte) (out quota.SettlementRecord, err error) {
	bad := func() (quota.SettlementRecord, error) {
		return quota.SettlementRecord{}, core.ErrInvalidMessageEncoding
	}
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, QuotaMaxBytes) != nil {
		return bad()
	}
	var d settlementDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != quota.SettlementDomain || len(d.Plan) != 32 || len(d.Exposure) != 32 || len(d.EVM.Hash) != 32 || len(d.EVM.Block.Hash) != 32 || len(d.EVM.Anchor.Hash) != 32 {
		return bad()
	}
	out = quota.SettlementRecord{Version: d.Version, Ref: job.JobRef{Environment: d.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(d.Instance), WalletID: core.WalletID(d.Wallet)}, RequestID: d.Request}, Sequence: core.StateVersion(d.Sequence)}
	copy(out.PlanHash[:], d.Plan)
	copy(out.ExposureHash[:], d.Exposure)
	v := &out.EVM
	v.FeeContract = d.EVM.FeeContract
	v.Fees, err = decodePaidFees(d.EVM.Fees)
	if err != nil {
		return bad()
	}
	copy(v.TransactionHash[:], d.EVM.Hash)
	v.ReceiptBlock = evm.BlockReference{Number: d.EVM.Block.Number}
	copy(v.ReceiptBlock.Hash[:], d.EVM.Block.Hash)
	v.FinalityAnchor = evm.BlockReference{Number: d.EVM.Anchor.Number}
	copy(v.FinalityAnchor.Hash[:], d.EVM.Anchor.Hash)
	v.Success = d.EVM.Success
	v.TokenTransferProven = d.EVM.TokenProven
	v.ActualGas, err = planUint256(d.EVM.Gas)
	if err != nil {
		return bad()
	}
	v.OuterValueSpent, err = planUint256(d.EVM.Value)
	if err != nil {
		return bad()
	}
	out.AcceptedAt, err = time.Parse(auditTime, d.AcceptedAt)
	if err != nil {
		return bad()
	}
	b, e := c.EncodeSettlement(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
