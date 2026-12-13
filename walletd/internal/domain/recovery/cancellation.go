package recovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"strconv"
)

// One fixed Type-2 self-transfer per physical nonce. Binding contains the new
// Local instance and the derivation identity inherited from the old plan.
type Cancellation struct {
	Parent   string
	Binding  chain.PlanBinding
	Sender   evm.Address
	Nonce    uint64
	Fees     evm.EIP1559FeeBounds
	Contract evm.FeeContract `json:",omitempty"`
	Units    evm.AssetUnits  `json:",omitzero"`
	Quote    evm.FeeQuote    `json:",omitzero"`
}

// Reserve the full execution fee ceiling plus the authority's quoted rollup components.
func (v Cancellation) Cost() (evm.Uint256, error) {
	cost, e := v.Fees.MaxNativeFee()
	if e != nil || v.Contract != evm.AdditiveEstimateV1 {
		return cost, e
	}
	if v.Quote == (evm.FeeQuote{}) {
		return evm.Uint256{}, core.ErrInvalidArgument
	}
	cost, e = quota.Add(cost, v.Quote.L1DataFee)
	if e != nil {
		return cost, e
	}
	return quota.Add(cost, v.Quote.OperatorFee)
}
func (v Cancellation) Plan() (evm.TransactionPlan, error) {
	n, e := evm.NewNonce(v.Nonce)
	limit, err := v.Fees.MaxGasLimit.Uint64()
	if v.Binding.BackendID != wallet.MPCBackendID || e != nil || err != nil || limit < 21000 || !core.ValidToken(v.Parent, 128) || v.Fees.MaxFeePerGas.IsZero() {
		return evm.TransactionPlan{}, core.ErrInvalidArgument
	}
	return evm.NewNativeTransferPlan(evm.PlanHeader{Binding: v.Binding, PlanVersion: evm.PlanVersion, ParserVersion: evm.ParserVersion}, evm.EIP1559Parameters{FeeContract: v.Contract, Units: v.Units, Quote: v.Quote, From: v.Sender, Nonce: n, GasLimit: v.Fees.MaxGasLimit, MaxFeePerGas: v.Fees.MaxFeePerGas, MaxPriorityFeePerGas: v.Fees.MaxPriorityFeePerGas}, evm.NativeTransferPlanFields{To: v.Sender, Amount: quota.Zero()})
}

type CancellationBatch struct {
	RecipientPublic  [32]byte
	RecipientVersion uint32
	ID, Recovery     core.OperationID
	Environment      string
	Policy, Local    core.InstanceID
	Wallet           core.WalletID
	KeyRef           string
	Config           identity.MessageDigest
	Expiry           identity.MessageTime
	TotalGas         evm.Uint256
	Plans            []Cancellation
}

const MaxCancellationPlans = 16

func (b CancellationBatch) Digest() (identity.MessageDigest, error) {
	if b.RecipientVersion == 0 || b.RecipientPublic == ([32]byte{}) || !b.ID.Valid() || !b.Recovery.Valid() || !core.ValidToken(b.Environment, core.MaxEnvironmentBytes) || !b.Local.Valid() || !b.Policy.Valid() || b.Local == b.Policy || !b.Wallet.Valid() || !core.ValidToken(b.KeyRef, 128) || b.Config == (identity.MessageDigest{}) || b.Expiry <= 0 || b.TotalGas.Validate() != nil || len(b.Plans) == 0 || len(b.Plans) > MaxCancellationPlans {
		return identity.MessageDigest{}, core.ErrInvalidArgument
	}
	total := quota.Zero()
	for i, p := range b.Plans {
		if _, e := p.Plan(); e != nil || p.Binding.Wallet != (core.WalletRef{InstanceID: b.Local, WalletID: b.Wallet}) || p.Binding.KeyRef != b.KeyRef {
			return identity.MessageDigest{}, core.ErrScopeMismatch
		}
		if i > 0 && !BeforeCancellation(b.Plans[i-1], p) {
			return identity.MessageDigest{}, core.ErrInvalidArgument
		}
		cost, e := p.Cost()
		if e != nil {
			return identity.MessageDigest{}, e
		}
		total, e = quota.Add(total, cost)
		if e != nil {
			return identity.MessageDigest{}, e
		}
	}
	if quota.Compare(total, b.TotalGas) > 0 {
		return identity.MessageDigest{}, quota.Insufficient
	}
	raw, e := json.Marshal(b)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return sha256.Sum256(append([]byte("agent-wallet/recovery/cancellation-batch/v1\x00"), raw...)), nil
}
func BeforeCancellation(a, b Cancellation) bool {
	x, y := a.Binding.Selection.Chain.Reference, b.Binding.Selection.Chain.Reference
	if x != y {
		return x < y
	}
	s, _ := a.Sender.Hex()
	t, _ := b.Sender.Hex()
	if s != t {
		return s < t
	}
	return a.Nonce < b.Nonce
}
func CancellationID(hash identity.MessageDigest, index int) string {
	return "cancel-" + hex.EncodeToString(hash[:]) + "-" + strconv.Itoa(index)
}
