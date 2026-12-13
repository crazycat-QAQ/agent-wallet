package canonicalcbor

import (
	"bytes"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

type replacementRef struct {
	Environment string `cbor:"1,keyasint"`
	Instance    string `cbor:"2,keyasint"`
	Wallet      string `cbor:"3,keyasint"`
	Request     string `cbor:"4,keyasint"`
}

func replacementRefWire(r job.JobRef) replacementRef {
	return replacementRef{r.Environment, string(r.Wallet.InstanceID), string(r.Wallet.WalletID), r.RequestID}
}
func (r replacementRef) value() job.JobRef {
	return job.JobRef{Environment: r.Environment, Wallet: core.WalletRef{InstanceID: core.InstanceID(r.Instance), WalletID: core.WalletID(r.Wallet)}, RequestID: r.Request}
}

type grantAgentDTO struct {
	ID         string `cbor:"1,keyasint"`
	Credential uint64 `cbor:"2,keyasint"`
	Binding    uint64 `cbor:"3,keyasint"`
	Key        []byte `cbor:"4,keyasint"`
}
type repairGrantDTO struct {
	Domain      string            `cbor:"1,keyasint"`
	Version     uint64            `cbor:"2,keyasint"`
	Source      replacementRef    `cbor:"3,keyasint"`
	ID          string            `cbor:"4,keyasint"`
	Plan        []byte            `cbor:"5,keyasint"`
	Generation  uint64            `cbor:"6,keyasint"`
	Kind        string            `cbor:"7,keyasint"`
	Fees        policyFeesDTO     `cbor:"8,keyasint"`
	Total       []byte            `cbor:"9,keyasint"`
	Max         uint64            `cbor:"10,keyasint"`
	Native      policyMetadataDTO `cbor:"11,keyasint"`
	Agent       *grantAgentDTO    `cbor:"12,keyasint"`
	Expires     uint64            `cbor:"13,keyasint"`
	FeeContract evm.FeeContract   `cbor:"14,keyasint,omitempty"`
}
type replacementPrepareDTO struct {
	Domain     string         `cbor:"1,keyasint"`
	Version    uint64         `cbor:"2,keyasint"`
	Source     replacementRef `cbor:"3,keyasint"`
	Plan       []byte         `cbor:"4,keyasint"`
	Generation uint64         `cbor:"5,keyasint"`
	Kind       string         `cbor:"6,keyasint"`
	Grant      string         `cbor:"7,keyasint"`
	GrantHash  []byte         `cbor:"8,keyasint"`
	Intent     []byte         `cbor:"9,keyasint"`
}
type replacementProofDTO struct {
	Actor string `cbor:"1,keyasint"`
	Wire  []byte `cbor:"2,keyasint"`
}
type replacementRecordDTO struct {
	Domain           string               `cbor:"1,keyasint"`
	Version          uint64               `cbor:"2,keyasint"`
	Request          []byte               `cbor:"3,keyasint"`
	Proof            replacementProofDTO  `cbor:"4,keyasint"`
	Plan             []byte               `cbor:"5,keyasint"`
	Anchor           string               `cbor:"6,keyasint"`
	Owns             bool                 `cbor:"7,keyasint"`
	State            string               `cbor:"8,keyasint"`
	RecordVersion    uint64               `cbor:"9,keyasint"`
	Created          string               `cbor:"10,keyasint"`
	Updated          string               `cbor:"11,keyasint"`
	Operation        string               `cbor:"12,keyasint"`
	Confirmation     *replacementProofDTO `cbor:"13,keyasint"`
	ConfirmationHash []byte               `cbor:"14,keyasint"`
	ConfirmOperation string               `cbor:"15,keyasint"`
	Confirmed        string               `cbor:"16,keyasint"`
	Abort            *replacementProofDTO `cbor:"17,keyasint"`
	AbortReason      string               `cbor:"18,keyasint"`
	AbortOperation   string               `cbor:"19,keyasint"`
	Aborted          string               `cbor:"20,keyasint"`
}
type replacementEntryDTO struct {
	Entry  quotaEntryDTO `cbor:"1,keyasint"`
	Source string        `cbor:"2,keyasint"`
	Grant  []byte        `cbor:"3,keyasint"`
}
type replacementCertificateDTO struct {
	Domain        string              `cbor:"1,keyasint"`
	Version       uint64              `cbor:"2,keyasint"`
	Stage         string              `cbor:"3,keyasint"`
	Ref           replacementRef      `cbor:"4,keyasint"`
	Kind          string              `cbor:"5,keyasint"`
	Principal     string              `cbor:"6,keyasint"`
	Entry         replacementEntryDTO `cbor:"7,keyasint"`
	Anchor        string              `cbor:"8,keyasint"`
	Grant         []byte              `cbor:"9,keyasint"`
	Rules         []byte              `cbor:"10,keyasint"`
	Wallet        uint64              `cbor:"11,keyasint"`
	Agent         uint64              `cbor:"12,keyasint"`
	Owner         uint64              `cbor:"13,keyasint"`
	Sequence      uint64              `cbor:"14,keyasint"`
	Attempt       string              `cbor:"15,keyasint"`
	Authorization []byte              `cbor:"16,keyasint"`
	Created       string              `cbor:"17,keyasint"`
}
type replacementSignedDTO struct {
	Body   []byte `cbor:"1,keyasint"`
	Device []byte `cbor:"2,keyasint"`
}
type ReplacementCodec struct{ m modes }

func NewReplacementCodec() (*ReplacementCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, e
	}
	return &ReplacementCodec{m}, nil
}
func (c *ReplacementCodec) ready() bool { return c != nil && c.m.enc != nil && c.m.dec != nil }
func (c *ReplacementCodec) proof(p model.Proof) (replacementProofDTO, error) {
	if p.Validate() != nil {
		return replacementProofDTO{}, core.ErrInvalidArgument
	}
	pc, e := New()
	if e != nil {
		return replacementProofDTO{}, e
	}
	var wire []byte
	if p.Agent != nil {
		wire, e = pc.EncodeSignedAgentRequest(*p.Agent)
	} else {
		wire, e = pc.EncodeSignedOwnerCommand(*p.Owner)
	}
	return replacementProofDTO{string(p.Principal()), wire}, e
}
func (d replacementProofDTO) value() (model.Proof, error) {
	pc, e := New()
	if e != nil {
		return model.Proof{}, e
	}
	switch identity.PrincipalType(d.Actor) {
	case identity.PrincipalAgent:
		p, e := pc.DecodeSignedAgentRequest(d.Wire)
		return model.Proof{Agent: &p}, e
	case identity.PrincipalOwner:
		p, e := pc.DecodeSignedOwnerCommand(d.Wire)
		return model.Proof{Owner: &p}, e
	}
	return model.Proof{}, core.ErrInvalidMessageEncoding
}
func (c *ReplacementCodec) EncodeGrant(g model.Grant) ([]byte, error) {
	if !c.ready() {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if g.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	total, _ := g.TotalGas.Bytes32()
	gas, _ := g.Fees.MaxGasLimit.Uint64()
	fee, _ := g.Fees.MaxFeePerGas.Bytes32()
	tip, _ := g.Fees.MaxPriorityFeePerGas.Bytes32()
	d := repairGrantDTO{model.GrantDomain, 1, replacementRefWire(g.Source), g.GrantID, g.SourcePlanHash[:], uint64(g.Generation), string(g.Kind), policyFeesDTO{gas, fee[:], tip[:]}, total[:], g.MaxVariants, policyMetadataWire(g.NativeMetadata), nil, uint64(g.ExpiresAt), g.FeeContract}
	if g.Agent != nil {
		a := g.Agent
		d.Agent = &grantAgentDTO{a.Credential.AgentID, uint64(a.Credential.CredentialVersion), uint64(a.BindingVersion), a.KeyID[:]}
	}
	return c.m.enc.Marshal(d)
}
func (c *ReplacementCodec) HashGrant(g model.Grant) ([32]byte, error) {
	b, e := c.EncodeGrant(g)
	if e != nil {
		return [32]byte{}, e
	}
	return auditDigest(model.GrantDomain, b), nil
}
func (c *ReplacementCodec) DecodeGrant(raw []byte) (out model.Grant, err error) {
	bad := func() (model.Grant, error) { return model.Grant{}, core.ErrInvalidMessageEncoding }
	if !c.ready() {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 8192) != nil {
		return bad()
	}
	var d repairGrantDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.GrantDomain || d.Version != 1 || len(d.Plan) != 32 || d.Native.Decimals > 255 {
		return bad()
	}
	out = model.Grant{FeeContract: d.FeeContract, Source: d.Source.value(), GrantID: d.ID, Generation: core.StateVersion(d.Generation), Kind: model.Kind(d.Kind), MaxVariants: d.Max, NativeMetadata: evm.PolicyAssetMetadata{Decimals: uint8(d.Native.Decimals), Version: core.StateVersion(d.Native.Version)}, ExpiresAt: identity.MessageTime(d.Expires)}
	copy(out.SourcePlanHash[:], d.Plan)
	out.TotalGas, err = planUint256(d.Total)
	if err != nil {
		return bad()
	}
	gas, e := evm.NewGasLimit(d.Fees.GasLimit)
	if e != nil {
		return bad()
	}
	fee, e := planUint256(d.Fees.MaxFee)
	if e != nil {
		return bad()
	}
	tip, e := planUint256(d.Fees.PriorityFee)
	if e != nil {
		return bad()
	}
	out.Fees = evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	if d.Agent != nil {
		if len(d.Agent.Key) != 32 {
			return bad()
		}
		out.Agent = &job.AgentBinding{Credential: identity.AgentCredentialRef{Wallet: out.Source.Wallet, AgentID: d.Agent.ID, CredentialVersion: identity.CredentialVersion(d.Agent.Credential)}, BindingVersion: core.StateVersion(d.Agent.Binding)}
		copy(out.Agent.KeyID[:], d.Agent.Key)
	}
	b, e := c.EncodeGrant(out)
	if e != nil || !bytes.Equal(raw, b) {
		return bad()
	}
	return out, nil
}
func (c *ReplacementCodec) EncodeReplacement(b model.PrepareBody) ([]byte, error) {
	if !c.ready() {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	ic, e := NewEVMIntentCodec()
	if e != nil {
		return nil, e
	}
	intent, e := ic.EncodeIntent(b.Intent)
	if e != nil {
		return nil, e
	}
	return c.m.enc.Marshal(replacementPrepareDTO{model.PrepareDomain, 1, replacementRefWire(b.Source), b.SourcePlanHash[:], uint64(b.Generation), string(b.Kind), b.GrantID, b.GrantHash[:], intent})
}
func (c *ReplacementCodec) HashReplacement(b model.PrepareBody) ([32]byte, error) {
	raw, e := c.EncodeReplacement(b)
	if e != nil {
		return [32]byte{}, e
	}
	return auditDigest(model.PrepareDomain, raw), nil
}
func (c *ReplacementCodec) DecodeReplacement(raw []byte) (out model.PrepareBody, err error) {
	bad := func() (model.PrepareBody, error) { return model.PrepareBody{}, core.ErrInvalidMessageEncoding }
	if !c.ready() {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, 96<<10) != nil {
		return bad()
	}
	var d replacementPrepareDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.PrepareDomain || d.Version != 1 || len(d.Plan) != 32 || len(d.GrantHash) != 32 {
		return bad()
	}
	out = model.PrepareBody{Source: d.Source.value(), Generation: core.StateVersion(d.Generation), Kind: model.Kind(d.Kind), GrantID: d.Grant}
	copy(out.SourcePlanHash[:], d.Plan)
	copy(out.GrantHash[:], d.GrantHash)
	ic, _ := NewEVMIntentCodec()
	out.Intent, err = ic.DecodeIntent(d.Intent)
	if err != nil {
		return bad()
	}
	b, e := c.EncodeReplacement(out)
	if e != nil || !bytes.Equal(raw, b) {
		return bad()
	}
	return out, nil
}
func optionalReplacementTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(auditTime)
}
func parseReplacementTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(auditTime, s)
}
func (c *ReplacementCodec) EncodeReplacementRecord(r model.Record) ([]byte, error) {
	if !c.ready() {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if r.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	request, e := c.EncodeReplacement(r.Request.Body)
	if e != nil {
		return nil, e
	}
	proof, e := c.proof(r.Request.Proof)
	if e != nil {
		return nil, e
	}
	cc, _ := NewEVMConfirmationCodec()
	plan, e := cc.EncodeConfirmation(evm.ConfirmBody{Ref: r.Ref, Plan: r.Plan, NonceGeneration: r.Slot.Generation, JobVersion: 2, ValidUntil: r.ValidUntil})
	if e != nil {
		return nil, e
	}
	d := replacementRecordDTO{Domain: model.RecordDomain, Version: 1, Request: request, Proof: proof, Plan: plan, Anchor: r.Anchor.RequestID, Owns: r.OwnsSlot, State: string(r.State), RecordVersion: uint64(r.Version), Created: r.CreatedAt.UTC().Format(auditTime), Updated: r.UpdatedAt.UTC().Format(auditTime), Operation: string(r.Operation.OperationID), ConfirmationHash: r.ConfirmationHash[:], ConfirmOperation: string(r.ConfirmationOperation.OperationID), Confirmed: optionalReplacementTime(r.ConfirmedAt), AbortReason: string(r.AbortReason), AbortOperation: string(r.AbortOperation.OperationID), Aborted: optionalReplacementTime(r.AbortedAt)}
	if r.Confirmation != nil {
		v, e := c.proof(*r.Confirmation)
		if e != nil {
			return nil, e
		}
		d.Confirmation = &v
	}
	if r.Abort != nil {
		v, e := c.proof(*r.Abort)
		if e != nil {
			return nil, e
		}
		d.Abort = &v
	}
	raw, e := c.m.enc.Marshal(d)
	if e != nil || len(raw) > model.MaxRecordBytes {
		return nil, core.ErrInvalidMessageEncoding
	}
	return raw, nil
}
func (c *ReplacementCodec) DecodeReplacementRecord(raw []byte) (out model.Record, err error) {
	bad := func() (model.Record, error) { return model.Record{}, core.ErrInvalidMessageEncoding }
	if !c.ready() {
		return out, core.ErrCanonicalCodecUnavailable
	}
	if c.m.validateBounded(raw, model.MaxRecordBytes) != nil {
		return bad()
	}
	var d replacementRecordDTO
	if c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.RecordDomain || d.Version != 1 || len(d.ConfirmationHash) != 32 {
		return bad()
	}
	body, e := c.DecodeReplacement(d.Request)
	if e != nil {
		return bad()
	}
	proof, e := d.Proof.value()
	if e != nil {
		return bad()
	}
	cc, _ := NewEVMConfirmationCodec()
	plan, e := cc.DecodeConfirmation(d.Plan)
	if e != nil {
		return bad()
	}
	phc, _ := NewEVMPlanCodec()
	hash, e := phc.HashPlan(plan.Plan)
	if e != nil {
		return bad()
	}
	out = model.Record{Ref: plan.Ref, Request: model.PrepareRequest{Body: body, Proof: proof}, Plan: plan.Plan, PlanHash: hash, Slot: quota.Slot{Account: evm.NonceAccount{InstanceID: plan.Ref.Wallet.InstanceID, Environment: plan.Ref.Environment, Chain: plan.Plan.Header().Binding.Selection.Chain, Address: plan.Plan.Parameters().From}, Generation: plan.NonceGeneration}, Anchor: evm.NonceLeaseRef{Wallet: plan.Ref.Wallet, RequestID: d.Anchor}, OwnsSlot: d.Owns, State: model.State(d.State), Version: core.StateVersion(d.RecordVersion), ValidUntil: plan.ValidUntil, AbortReason: evm.AbortReason(d.AbortReason)}
	out.Slot.Nonce, _ = plan.Plan.Parameters().Nonce.Uint64()
	scope := core.OperationScope{InstanceID: out.Ref.Wallet.InstanceID, WalletID: out.Ref.Wallet.WalletID}
	out.Operation = core.OperationRef{Scope: scope, OperationID: core.OperationID(d.Operation)}
	out.CreatedAt, err = time.Parse(auditTime, d.Created)
	if err != nil {
		return bad()
	}
	out.UpdatedAt, err = time.Parse(auditTime, d.Updated)
	if err != nil {
		return bad()
	}
	copy(out.ConfirmationHash[:], d.ConfirmationHash)
	if d.Confirmation != nil {
		p, e := d.Confirmation.value()
		if e != nil {
			return bad()
		}
		out.Confirmation = &p
		out.ConfirmationOperation = core.OperationRef{Scope: scope, OperationID: core.OperationID(d.ConfirmOperation)}
	}
	out.ConfirmedAt, err = parseReplacementTime(d.Confirmed)
	if err != nil {
		return bad()
	}
	if d.Abort != nil {
		p, e := d.Abort.value()
		if e != nil {
			return bad()
		}
		out.Abort = &p
		out.AbortOperation = core.OperationRef{Scope: scope, OperationID: core.OperationID(d.AbortOperation)}
	}
	out.AbortedAt, err = parseReplacementTime(d.Aborted)
	if err != nil {
		return bad()
	}
	b, e := c.EncodeReplacementRecord(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
func (c *ReplacementCodec) EncodeCertificateBody(b model.CertificateBody) ([]byte, error) {
	if !c.ready() {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if b.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	var grant []byte
	if b.Reservation.GrantHash != nil {
		grant = b.Reservation.GrantHash[:]
	}
	return c.m.enc.Marshal(replacementCertificateDTO{model.CertificateDomain, 1, b.Stage, replacementRefWire(b.Ref), string(b.Kind), string(b.Principal), replacementEntryDTO{quotaEntryWire(b.Reservation), b.Reservation.Source, grant}, b.Anchor.RequestID, b.GrantHash[:], b.RulesHash[:], uint64(b.WalletVersion), uint64(b.AgentVersion), uint64(b.OwnerVersion), uint64(b.Sequence), b.AttemptID, b.AuthorizationHash[:], b.CreatedAt.UTC().Format(auditTime)})
}
func (c *ReplacementCodec) HashCertificateBody(b model.CertificateBody) ([32]byte, error) {
	raw, e := c.EncodeCertificateBody(b)
	if e != nil {
		return [32]byte{}, e
	}
	return auditDigest(model.CertificateDomain, raw), nil
}
func (c *ReplacementCodec) decodeCertificateBody(raw []byte) (out model.CertificateBody, err error) {
	bad := func() (model.CertificateBody, error) { return model.CertificateBody{}, core.ErrInvalidMessageEncoding }
	var d replacementCertificateDTO
	if c.m.validateBounded(raw, 8192) != nil || c.m.dec.Unmarshal(raw, &d) != nil || d.Domain != model.CertificateDomain || d.Version != 1 || len(d.Grant) != 32 || len(d.Rules) != 32 || len(d.Authorization) != 32 || d.Entry.Grant != nil && len(d.Entry.Grant) != 32 {
		return bad()
	}
	var grant *[32]byte
	if d.Entry.Grant != nil {
		grant = new([32]byte)
		copy(grant[:], d.Entry.Grant)
	}
	entry, e := d.Entry.Entry.withSource(d.Entry.Source, grant)
	if e != nil {
		return bad()
	}
	out = model.CertificateBody{Stage: d.Stage, Ref: d.Ref.value(), Kind: model.Kind(d.Kind), Principal: identity.PrincipalType(d.Principal), Reservation: entry, Anchor: evm.NonceLeaseRef{Wallet: entry.Ref.Wallet, RequestID: d.Anchor}, WalletVersion: core.StateVersion(d.Wallet), AgentVersion: core.StateVersion(d.Agent), OwnerVersion: core.StateVersion(d.Owner), Sequence: core.StateVersion(d.Sequence), AttemptID: d.Attempt}
	copy(out.GrantHash[:], d.Grant)
	copy(out.RulesHash[:], d.Rules)
	copy(out.AuthorizationHash[:], d.Authorization)
	out.CreatedAt, err = time.Parse(auditTime, d.Created)
	if err != nil {
		return bad()
	}
	b, e := c.EncodeCertificateBody(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
func (c *ReplacementCodec) EncodeCertificate(s model.Certificate) ([]byte, error) {
	if !c.ready() {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if s.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	body, e := c.EncodeCertificateBody(s.Body)
	if e != nil {
		return nil, e
	}
	hash, e := c.HashCertificateBody(s.Body)
	if e != nil || s.Device.Record.Fact.StateHash != hash {
		return nil, core.ErrInvalidArgument
	}
	jc, _ := NewCriticalCodec()
	device, e := jc.EncodeSignedCritical(s.Device)
	if e != nil {
		return nil, e
	}
	return c.m.enc.Marshal(replacementSignedDTO{body, device})
}
func (c *ReplacementCodec) DecodeCertificate(raw []byte) (out model.Certificate, err error) {
	bad := func() (model.Certificate, error) { return model.Certificate{}, core.ErrInvalidMessageEncoding }
	if !c.ready() {
		return out, core.ErrCanonicalCodecUnavailable
	}
	var d replacementSignedDTO
	if c.m.validateBounded(raw, 16384) != nil || c.m.dec.Unmarshal(raw, &d) != nil {
		return bad()
	}
	out.Body, err = c.decodeCertificateBody(d.Body)
	if err != nil {
		return bad()
	}
	jc, _ := NewCriticalCodec()
	out.Device, err = jc.DecodeSignedCritical(d.Device)
	if err != nil {
		return bad()
	}
	b, e := c.EncodeCertificate(out)
	if e != nil || !bytes.Equal(b, raw) {
		return bad()
	}
	return out, nil
}
func (c *ReplacementCodec) HashCertificate(s model.Certificate) ([32]byte, error) {
	b, e := c.EncodeCertificate(s)
	if e != nil {
		return [32]byte{}, e
	}
	return auditDigest(model.SignedCertificateDomain, b), nil
}
