package canonicalcbor

import (
	"bytes"
	"crypto/sha256"

	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

const EVMPlanDomain = "walletd/evm-transaction-plan/v1"
const MaxEVMPlanEncodedBytes = 96 << 10

// EVMPlanCodec is a separate fixed format, sharing only private CBOR modes.
// Identity message limits/DTOs and signing preimages remain unchanged.
type EVMPlanCodec struct{ modes modes }

var _ evmports.PlanCodec = (*EVMPlanCodec)(nil)

func NewEVMPlanCodec() (*EVMPlanCodec, error) {
	m, err := newModes()
	if err != nil {
		return nil, domaincore.ErrCanonicalCodecUnavailable
	}
	return &EVMPlanCodec{modes: m}, nil
}
func (c *EVMPlanCodec) ready() bool { return c != nil && c.modes.enc != nil && c.modes.dec != nil }

func (c *EVMPlanCodec) EncodePlan(plan domainevm.TransactionPlan) ([]byte, error) {
	if !c.ready() {
		return nil, domaincore.ErrCanonicalCodecUnavailable
	}
	if err := plan.ValidateStructure(); err != nil {
		return nil, err
	}
	dto, err := planWire(plan)
	if err != nil {
		return nil, domaincore.ErrInvalidArgument
	}
	encoded, err := c.modes.enc.Marshal(dto)
	if err != nil || c.modes.validateBounded(encoded, MaxEVMPlanEncodedBytes) != nil {
		return nil, domaincore.ErrInvalidMessageEncoding
	}
	return encoded, nil
}

func (c *EVMPlanCodec) HashPlan(plan domainevm.TransactionPlan) (domainchain.PlanHash, error) {
	encoded, err := c.EncodePlan(plan)
	if err != nil {
		return domainchain.PlanHash{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(EVMPlanDomain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(encoded)
	var digest domainchain.PlanHash
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

func (c *EVMPlanCodec) DecodePlan(encoded []byte) (domainevm.TransactionPlan, error) {
	if !c.ready() {
		return domainevm.TransactionPlan{}, domaincore.ErrCanonicalCodecUnavailable
	}
	bad := func() (domainevm.TransactionPlan, error) {
		return domainevm.TransactionPlan{}, domaincore.ErrInvalidMessageEncoding
	}
	if c.modes.validateBounded(encoded, MaxEVMPlanEncodedBytes) != nil {
		return bad()
	}
	var dto evmPlanDTO
	if c.modes.dec.Unmarshal(encoded, &dto) != nil {
		return bad()
	}
	plan, err := dto.value()
	if err != nil {
		return bad()
	}
	// Reconstruct the complete fixed schema; enforce required keys, exact
	// scalar types/widths, explicit nulls, empty bstr/array and correlations.
	canonical, err := c.EncodePlan(plan)
	if err != nil || !bytes.Equal(encoded, canonical) {
		return bad()
	}
	return plan, nil
}
