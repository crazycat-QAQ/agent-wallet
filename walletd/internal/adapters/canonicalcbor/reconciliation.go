package canonicalcbor

import (
	"bytes"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	"time"
)

type nonceGroupDTO struct {
	Environment string `cbor:"1,keyasint"`
	Instance    string `cbor:"2,keyasint"`
	Wallet      string `cbor:"3,keyasint"`
	Namespace   string `cbor:"4,keyasint"`
	Chain       string `cbor:"5,keyasint"`
	Address     []byte `cbor:"6,keyasint"`
	Nonce       uint64 `cbor:"7,keyasint"`
	Generation  uint64 `cbor:"8,keyasint"`
	Anchor      string `cbor:"9,keyasint"`
}

func nonceGroupWire(slot quota.Slot, anchor evm.NonceLeaseRef) nonceGroupDTO {
	a, _ := slot.Account.Address.Bytes20()
	return nonceGroupDTO{slot.Account.Environment, string(slot.Account.InstanceID), string(anchor.Wallet.WalletID), slot.Account.Chain.Namespace, slot.Account.Chain.Reference, a[:], slot.Nonce, uint64(slot.Generation), anchor.RequestID}
}
func (d nonceGroupDTO) value() (quota.Slot, evm.NonceLeaseRef, error) {
	a, e := planAddress(d.Address)
	if e != nil {
		return quota.Slot{}, evm.NonceLeaseRef{}, e
	}
	s := quota.Slot{Account: evm.NonceAccount{InstanceID: core.InstanceID(d.Instance), Environment: d.Environment, Chain: chain.Ref{Namespace: d.Namespace, Reference: d.Chain}, Address: a}, Nonce: d.Nonce, Generation: core.StateVersion(d.Generation)}
	anchor := evm.NonceLeaseRef{Wallet: core.WalletRef{InstanceID: s.Account.InstanceID, WalletID: core.WalletID(d.Wallet)}, RequestID: d.Anchor}
	if s.Validate() != nil || anchor.Validate() != nil {
		return quota.Slot{}, evm.NonceLeaseRef{}, core.ErrInvalidMessageEncoding
	}
	return s, anchor, nil
}

type resolutionDTO struct {
	Ref         replacementRef `cbor:"1,keyasint"`
	Hash        []byte         `cbor:"2,keyasint"`
	Previous    string         `cbor:"3,keyasint"`
	Version     uint64         `cbor:"4,keyasint"`
	Disposition string         `cbor:"5,keyasint"`
}
type groupFinalityDTO struct {
	Domain      string          `cbor:"1,keyasint"`
	Version     uint64          `cbor:"2,keyasint"`
	Slot        nonceGroupDTO   `cbor:"3,keyasint"`
	SlotVersion uint64          `cbor:"4,keyasint"`
	Query       replacementRef  `cbor:"5,keyasint"`
	Plan        []byte          `cbor:"6,keyasint"`
	Winner      *replacementRef `cbor:"7,keyasint"`
	EVM         finalizedDTO    `cbor:"8,keyasint"`
	Resolutions []resolutionDTO `cbor:"9,keyasint"`
	HeadVersion uint64          `cbor:"10,keyasint"`
	HeadCount   uint64          `cbor:"11,keyasint"`
	HeadUpdated string          `cbor:"12,keyasint"`
	Accepted    string          `cbor:"13,keyasint"`
}
type chainObservationDTO struct {
	Domain      string            `cbor:"1,keyasint"`
	Version     uint64            `cbor:"2,keyasint"`
	Slot        nonceGroupDTO     `cbor:"3,keyasint"`
	State       string            `cbor:"4,keyasint"`
	Reason      string            `cbor:"5,keyasint"`
	Head        blockReferenceDTO `cbor:"6,keyasint"`
	Anchor      blockReferenceDTO `cbor:"7,keyasint"`
	Receipt     blockReferenceDTO `cbor:"8,keyasint"`
	Hash        []byte            `cbor:"9,keyasint"`
	At          string            `cbor:"10,keyasint"`
	FeeConflict [][]byte          `cbor:"11,keyasint,omitempty"`
}
type ReconciliationCodec struct{ m modes }

func NewReconciliationCodec() (*ReconciliationCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &ReconciliationCodec{m}, nil
}
func (c *ReconciliationCodec) EncodeFinality(f model.Finality) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if f.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	pc, _ := NewEVMPlanCodec()
	plan, e := pc.EncodePlan(f.QueryPlan)
	if e != nil {
		return nil, e
	}
	v := f.EVM
	gas, _ := v.ActualGas.Bytes32()
	value, _ := v.OuterValueSpent.Bytes32()
	d := groupFinalityDTO{Domain: model.FinalityDomain, Version: 1, Slot: nonceGroupWire(f.Slot, f.Anchor), SlotVersion: uint64(f.SlotVersion), Query: replacementRefWire(f.QueryRef), Plan: plan, EVM: finalizedDTO{v.TransactionHash[:], blockReferenceDTO{v.ReceiptBlock.Number, v.ReceiptBlock.Hash[:]}, blockReferenceDTO{v.FinalityAnchor.Number, v.FinalityAnchor.Hash[:]}, v.Success, gas[:], value[:], v.FeeContract, v.TokenTransferProven, paidFeesWire(v.Fees)}, Resolutions: []resolutionDTO{}, HeadVersion: uint64(f.QuotaHead.Version), HeadCount: f.QuotaHead.Count, HeadUpdated: optionalReplacementTime(f.QuotaHead.UpdatedAt), Accepted: f.AcceptedAt.UTC().Format(auditTime)}
	if f.Winner != nil {
		r := replacementRefWire(*f.Winner)
		d.Winner = &r
	}
	for _, r := range f.Resolutions {
		d.Resolutions = append(d.Resolutions, resolutionDTO{replacementRefWire(r.Ref), r.EntryHash[:], string(r.Previous), uint64(r.PreviousVersion), string(r.Disposition)})
	}
	raw, e := c.m.enc.Marshal(d)
	if e != nil || len(raw) > 128<<10 {
		return nil, core.ErrInvalidMessageEncoding
	}
	return raw, nil
}
func (c *ReconciliationCodec) HashFinality(f model.Finality) ([32]byte, error) {
	b, e := c.EncodeFinality(f)
	if e != nil {
		return [32]byte{}, e
	}
	return auditDigest(model.FinalityDomain, b), nil
}
func (c *ReconciliationCodec) DecodeFinality(raw []byte) (out model.Finality, err error) {
	bad := func() (model.Finality, error) { return model.Finality{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	var d groupFinalityDTO
	if c.m.validateBounded(raw, 128<<10) != nil || c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.FinalityDomain || d.Version != 1 || len(d.Resolutions) > 17 || len(d.EVM.Hash) != 32 || len(d.EVM.Block.Hash) != 32 || len(d.EVM.Anchor.Hash) != 32 {
		return bad()
	}
	out.Slot, out.Anchor, err = d.Slot.value()
	if err != nil {
		return bad()
	}
	out.SlotVersion = core.StateVersion(d.SlotVersion)
	out.QueryRef = d.Query.value()
	pc, _ := NewEVMPlanCodec()
	out.QueryPlan, err = pc.DecodePlan(d.Plan)
	if err != nil {
		return bad()
	}
	if d.Winner != nil {
		x := d.Winner.value()
		out.Winner = &x
	}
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
	for _, r := range d.Resolutions {
		if len(r.Hash) != 32 {
			return bad()
		}
		x := model.Resolution{Ref: r.Ref.value(), Previous: quota.State(r.Previous), PreviousVersion: core.StateVersion(r.Version), Disposition: model.Disposition(r.Disposition)}
		copy(x.EntryHash[:], r.Hash)
		out.Resolutions = append(out.Resolutions, x)
	}
	out.QuotaHead = quota.Head{Scope: quota.ScopeOf(out.QueryRef), Version: core.StateVersion(d.HeadVersion), Count: d.HeadCount}
	out.QuotaHead.UpdatedAt, err = parseReplacementTime(d.HeadUpdated)
	if err != nil {
		return bad()
	}
	out.AcceptedAt, err = time.Parse(auditTime, d.Accepted)
	if err != nil {
		return bad()
	}
	b, e := c.EncodeFinality(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
func (c *ReconciliationCodec) EncodeObservation(o model.Observation) ([]byte, error) {
	if c == nil || c.m.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if o.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	var conflict [][]byte
	if o.FeeConflict.Valid() {
		ceiling, _ := o.FeeConflict.Ceiling.Bytes32()
		conflict = append(paidFeesWire(o.FeeConflict.Fees), ceiling[:])
	}
	return c.m.enc.Marshal(chainObservationDTO{model.ObservationDomain, 1, nonceGroupWire(o.Slot, o.Anchor), string(o.State), string(o.Reason), blockReferenceDTO{o.Head.Number, o.Head.Hash[:]}, blockReferenceDTO{o.FinalityAnchor.Number, o.FinalityAnchor.Hash[:]}, blockReferenceDTO{o.ReceiptBlock.Number, o.ReceiptBlock.Hash[:]}, o.TransactionHash[:], o.ObservedAt.UTC().Format(auditTime), conflict})
}
func (c *ReconciliationCodec) HashObservation(o model.Observation) ([32]byte, error) {
	b, e := c.EncodeObservation(o)
	if e != nil {
		return [32]byte{}, e
	}
	return auditDigest(model.ObservationDomain, b), nil
}
func (c *ReconciliationCodec) DecodeObservation(raw []byte) (out model.Observation, err error) {
	bad := func() (model.Observation, error) { return model.Observation{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.m.dec == nil {
		return out, core.ErrCanonicalCodecUnavailable
	}
	var d chainObservationDTO
	if c.m.validateBounded(raw, 4096) != nil || c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.ObservationDomain || d.Version != 1 || len(d.Head.Hash) != 32 || len(d.Anchor.Hash) != 32 || len(d.Receipt.Hash) != 32 || len(d.Hash) != 32 {
		return bad()
	}
	out.Slot, out.Anchor, err = d.Slot.value()
	if err != nil {
		return bad()
	}
	if d.FeeConflict != nil {
		if len(d.FeeConflict) != 4 {
			return bad()
		}
		out.FeeConflict.Fees, err = decodePaidFees(d.FeeConflict[:3])
		if err != nil {
			return bad()
		}
		out.FeeConflict.Ceiling, err = planUint256(d.FeeConflict[3])
		if err != nil {
			return bad()
		}
	}
	out.State = evm.EvidenceState(d.State)
	out.Reason = evm.EvidenceReason(d.Reason)
	out.Head.Number = d.Head.Number
	copy(out.Head.Hash[:], d.Head.Hash)
	out.FinalityAnchor.Number = d.Anchor.Number
	copy(out.FinalityAnchor.Hash[:], d.Anchor.Hash)
	out.ReceiptBlock.Number = d.Receipt.Number
	copy(out.ReceiptBlock.Hash[:], d.Receipt.Hash)
	copy(out.TransactionHash[:], d.Hash)
	out.ObservedAt, err = time.Parse(auditTime, d.At)
	if err != nil {
		return bad()
	}
	b, e := c.EncodeObservation(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
