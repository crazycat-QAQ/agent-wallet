// Package replacement models same-nonce requests and narrowly scoped repair
// authority. Owner repair never impersonates an Agent or uses its confirmation.
package replacement

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"math/big"
	"time"
)

const PrepareDomain = "agent-wallet/replacement-prepare/v1"
const GrantDomain = "agent-wallet/nonce-repair-grant/v1"
const RecordDomain = "agent-wallet/replacement-record/v1"
const CertificateDomain = "agent-wallet/replacement-certificate/v1"
const SignedCertificateDomain = "agent-wallet/signed-replacement-certificate/v1"
const HardMaxVariants = 16
const MaxRecordBytes = 256 << 10

type Kind string

const Speedup Kind = "SPEEDUP"
const Cancel Kind = "CANCEL"
const CancelOwn Kind = "CANCEL_OWN"

// UsesWalletPolicy distinguishes standing Agent authority from an individual repair grant.
func (k Kind) UsesWalletPolicy() bool { return k == Speedup || k == CancelOwn }

const Fill Kind = "FILL"

type State string

const Prepared State = "PREPARED"
const Confirmed State = "CONFIRMED"
const Authorized State = "AUTHORIZED"
const Exposed State = "EXPOSED"
const Aborted State = "ABORTED"
const Settled State = "SETTLED"

type Proof struct {
	Agent *identity.SignedAgentRequest
	Owner *identity.SignedOwnerCommand
}

func (p Proof) Validate() error {
	if (p.Agent == nil) == (p.Owner == nil) {
		return core.ErrInvalidArgument
	}
	if p.Agent != nil {
		return p.Agent.Validate()
	}
	return p.Owner.Validate()
}
func (p Proof) Principal() identity.PrincipalType {
	if p.Agent != nil {
		return identity.PrincipalAgent
	}
	if p.Owner != nil {
		return identity.PrincipalOwner
	}
	return ""
}
func (p Proof) Header() identity.MessageHeader {
	if p.Agent != nil {
		return p.Agent.Message.Header
	}
	if p.Owner != nil {
		return p.Owner.Message.Header
	}
	return identity.MessageHeader{}
}
func (p Proof) Clone() Proof {
	if p.Agent != nil {
		x := *p.Agent
		p.Agent = &x
	}
	if p.Owner != nil {
		x := *p.Owner
		p.Owner = &x
	}
	return p
}

// A grant is a separate explicit Owner policy for ONE known slot. It confers
// only self/zero/empty repair and bounded fees, never general transfer access.
type Grant struct {
	FeeContract    evm.FeeContract `json:",omitempty"`
	Source         job.JobRef
	GrantID        string
	SourcePlanHash chain.PlanHash
	Generation     core.StateVersion
	Kind           Kind
	Fees           evm.EIP1559FeeBounds
	TotalGas       evm.Uint256
	MaxVariants    uint64
	NativeMetadata evm.PolicyAssetMetadata
	Agent          *job.AgentBinding // nil means Owner-only; no fake Agent is constructed.
	ExpiresAt      identity.MessageTime
}

func (g Grant) Validate() error {
	if g.FeeContract.Rule() == "" || g.FeeContract == evm.AdditiveCapV1 || g.Source.Validate() != nil || !core.ValidToken(g.GrantID, core.MaxIdentifierBytes) || g.SourcePlanHash == (chain.PlanHash{}) || g.Generation == 0 || uint64(g.Generation) > core.MaxVersion || g.Kind != Fill && g.Kind != Cancel || g.Fees.Validate() != nil || g.TotalGas.Validate() != nil || g.MaxVariants == 0 || g.MaxVariants > HardMaxVariants || g.NativeMetadata.Validate() != nil || g.ExpiresAt == 0 || g.ExpiresAt > identity.MaxMessageTime || g.Agent != nil && (g.Agent.Validate() != nil || g.Agent.Credential.Wallet != g.Source.Wallet) {
		return core.ErrInvalidArgument
	}
	cost, e := g.Fees.MaxNativeFee()
	if e != nil || g.FeeContract != evm.AdditiveEstimateV1 && quota.Compare(cost, g.TotalGas) > 0 {
		return core.ErrInvalidArgument
	}
	return nil
}

// FeeReservation requires an explicit estimate grant for rollup charges.
func (g Grant) FeeReservation(plan evm.TransactionPlan, quote evm.FeeQuote) (evm.Uint256, error) {
	p := plan.Parameters()
	if (g.FeeContract != p.FeeContract && !(g.FeeContract == "" && p.FeeContract == evm.ExecutionCapV1)) || (p.FeeContract != "" && p.Units.Native != g.NativeMetadata) {
		return evm.Uint256{}, core.ErrAuthorizationDenied
	}
	if p.FeeContract == evm.AdditiveEstimateV1 {
		if quote == (evm.FeeQuote{}) || quote.ValidateFor(p, plan.Header().Binding.Selection.Chain.Reference, plan.Value()) != nil {
			return evm.Uint256{}, core.ErrAuthorizationDenied
		}
		return quote.TotalFee, nil
	}
	return (evm.EIP1559FeeBounds{MaxGasLimit: p.GasLimit, MaxFeePerGas: p.MaxFeePerGas, MaxPriorityFeePerGas: p.MaxPriorityFeePerGas}).MaxNativeFee()
}

type GrantRecord struct {
	Body      Grant
	Proof     identity.SignedOwnerCommand
	Hash      [32]byte
	Operation core.OperationRef
	CreatedAt time.Time
}

func (g GrantRecord) Validate() error {
	if g.Body.Validate() != nil || g.Proof.Validate() != nil || g.Hash == [32]byte{} || g.Operation.Validate() != nil || g.Operation.Scope != (core.OperationScope{InstanceID: g.Body.Source.Wallet.InstanceID, WalletID: g.Body.Source.Wallet.WalletID}) || !core.ValidTime(g.CreatedAt) || g.CreatedAt.UnixMilli() >= int64(g.Body.ExpiresAt) {
		return core.ErrInvalidArgument
	}
	return nil
}

type PrepareBody struct {
	Source         job.JobRef
	SourcePlanHash chain.PlanHash
	Generation     core.StateVersion
	Kind           Kind
	GrantID        string
	GrantHash      [32]byte
	Intent         evm.TransactionIntent
}

func (b PrepareBody) Validate() error {
	if b.Source.Validate() != nil || b.SourcePlanHash == (chain.PlanHash{}) || b.Generation == 0 || uint64(b.Generation) > core.MaxVersion || b.Intent.Validate() != nil || b.Intent.Scope().From.Wallet != b.Source.Wallet {
		return core.ErrInvalidArgument
	}
	if b.Kind.UsesWalletPolicy() {
		if b.GrantID != "" || b.GrantHash != [32]byte{} {
			return core.ErrInvalidArgument
		}
	} else if b.Kind == Fill || b.Kind == Cancel {
		if !core.ValidToken(b.GrantID, core.MaxIdentifierBytes) || b.GrantHash == [32]byte{} {
			return core.ErrInvalidArgument
		}
	} else {
		return core.ErrInvalidArgument
	}
	return nil
}

type PrepareRequest struct {
	Body  PrepareBody
	Proof Proof
}

func (q PrepareRequest) Validate() error {
	if q.Body.Validate() != nil || q.Proof.Validate() != nil || q.Body.Kind.UsesWalletPolicy() && q.Proof.Principal() != identity.PrincipalAgent {
		return core.ErrInvalidArgument
	}
	return nil
}

type Record struct {
	Ref                              job.JobRef
	Request                          PrepareRequest
	Plan                             evm.TransactionPlan
	PlanHash                         chain.PlanHash
	Slot                             quota.Slot
	Anchor                           evm.NonceLeaseRef
	OwnsSlot                         bool
	State                            State
	Version                          core.StateVersion
	CreatedAt, UpdatedAt, ValidUntil time.Time
	Operation                        core.OperationRef
	Confirmation                     *Proof
	ConfirmationHash                 [32]byte
	ConfirmationOperation            core.OperationRef
	ConfirmedAt                      time.Time
	Abort                            *Proof
	AbortReason                      evm.AbortReason
	AbortOperation                   core.OperationRef
	AbortedAt                        time.Time
}

func (r Record) Validate() error {
	if r.Ref.Validate() != nil || r.Ref == r.Request.Body.Source || r.Request.Validate() != nil || r.Ref.Wallet != r.Request.Body.Source.Wallet || r.Ref.Environment != r.Request.Body.Source.Environment || r.Plan.ValidateStructure() != nil || r.Plan.Header().Binding.Wallet != r.Ref.Wallet || r.PlanHash == (chain.PlanHash{}) || r.Slot.Validate() != nil || r.Anchor.Validate() != nil || r.Anchor.Wallet != r.Ref.Wallet || r.Slot.Account.Environment != r.Ref.Environment || r.Plan.Header().Binding.Selection != r.Request.Body.Intent.Scope().Selection || !core.ValidTime(r.CreatedAt) || !core.ValidTime(r.UpdatedAt) || r.UpdatedAt.Before(r.CreatedAt) || !core.ValidTime(r.ValidUntil) || !r.ValidUntil.After(r.CreatedAt) || r.Operation.Validate() != nil || r.Operation.Scope != (core.OperationScope{InstanceID: r.Ref.Wallet.InstanceID, WalletID: r.Ref.Wallet.WalletID}) {
		return core.ErrInvalidArgument
	}
	n, _ := r.Plan.Parameters().Nonce.Uint64()
	if n != r.Slot.Nonce || r.Plan.Parameters().From != r.Slot.Account.Address || r.OwnsSlot && (r.Request.Body.Kind != Fill || r.Anchor.RequestID != r.Ref.RequestID) {
		return core.ErrInvalidArgument
	}
	if r.Confirmation != nil {
		if r.Confirmation.Validate() != nil || r.Confirmation.Principal() != r.Request.Proof.Principal() || r.ConfirmationHash == [32]byte{} || r.ConfirmationOperation.Validate() != nil || !core.ValidTime(r.ConfirmedAt) || r.ConfirmedAt.Before(r.CreatedAt) || !r.ConfirmedAt.Before(r.ValidUntil) {
			return core.ErrInvalidArgument
		}
	}
	switch r.State {
	case Prepared:
		if r.Version != 2 || r.Confirmation != nil || r.Abort != nil {
			return core.ErrInvalidArgument
		}
	case Confirmed:
		if r.Version != 3 || r.Confirmation == nil || r.Abort != nil {
			return core.ErrInvalidArgument
		}
	case Authorized:
		if r.Version != 4 || r.Confirmation == nil || r.Abort != nil {
			return core.ErrInvalidArgument
		}
	case Exposed:
		if r.Version != 5 || r.Confirmation == nil || r.Abort != nil {
			return core.ErrInvalidArgument
		}
	case Settled:
		if r.Version != 6 || r.Confirmation == nil || r.Abort != nil {
			return core.ErrInvalidArgument
		}
	case Aborted:
		if r.Version < 3 || r.Version > 5 || r.Abort == nil || r.Abort.Validate() != nil || r.AbortOperation.Validate() != nil || !core.ValidTime(r.AbortedAt) || r.AbortedAt.Before(r.CreatedAt) || r.AbortReason != evm.AbortCancel && r.AbortReason != evm.AbortExpire {
			return core.ErrInvalidArgument
		}
	default:
		return core.ErrInvalidArgument
	}
	return nil
}

type Receipt struct {
	Ref      job.JobRef
	PlanHash chain.PlanHash
	Version  core.StateVersion
	State    State
}

func (r Record) Receipt() Receipt { return Receipt{r.Ref, r.PlanHash, r.Version, r.State} }

type ConfirmRequest struct {
	Body  evm.ConfirmBody
	Proof Proof
}

func (q ConfirmRequest) Validate() error {
	if q.Body.Validate() != nil || q.Proof.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}

type AbortRequest struct {
	Body  evm.AbortBody
	Proof Proof
}

func (q AbortRequest) Validate() error {
	if q.Body.Validate() != nil || q.Proof.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}

type Assessment struct {
	Policy                                    policy.Head
	RulesHash                                 policy.RulesHash
	Rules                                     policy.Rules
	Usage                                     evm.PolicyUsage
	WalletVersion, AgentVersion, OwnerVersion core.StateVersion
	NativeMetadata                            evm.PolicyAssetMetadata
	MaxVariants                               uint64
}

// Certificate body is signed by the typed Device Critical Journal. Its exact
// hash is the journal fact; the signed envelope is an independent v1 receipt.
type CertificateBody struct {
	Stage                                     string
	Ref                                       job.JobRef
	Kind                                      Kind
	Principal                                 identity.PrincipalType
	Reservation                               quota.Entry
	Anchor                                    evm.NonceLeaseRef
	GrantHash                                 [32]byte
	RulesHash                                 policy.RulesHash
	WalletVersion, AgentVersion, OwnerVersion core.StateVersion
	Sequence                                  core.StateVersion
	AttemptID                                 string
	AuthorizationHash                         [32]byte
	CreatedAt                                 time.Time
}

func (c CertificateBody) Validate() error {
	if c.Ref.Validate() != nil || c.Reservation.Validate() != nil || c.Reservation.Ref != c.Ref || c.Reservation.State != quota.Reserved || c.Anchor.Validate() != nil || c.Anchor.Wallet != c.Ref.Wallet || !c.Kind.UsesWalletPolicy() && c.Kind != Fill && c.Kind != Cancel || c.Principal != identity.PrincipalAgent && c.Principal != identity.PrincipalOwner || c.WalletVersion == 0 || c.OwnerVersion == 0 || c.Sequence == 0 || uint64(c.Sequence) > core.MaxVersion || !core.ValidTime(c.CreatedAt) || c.CreatedAt.Before(c.Reservation.CreatedAt) || !c.CreatedAt.Before(c.Reservation.ValidUntil) {
		return core.ErrInvalidArgument
	}
	if c.Kind.UsesWalletPolicy() {
		if c.Principal != identity.PrincipalAgent || c.AgentVersion == 0 || c.GrantHash != [32]byte{} || c.RulesHash == (policy.RulesHash{}) {
			return core.ErrInvalidArgument
		}
	} else if c.GrantHash == [32]byte{} {
		return core.ErrInvalidArgument
	}
	if c.Stage == "AUTHORIZATION" {
		if c.AttemptID != "" || c.AuthorizationHash != [32]byte{} {
			return core.ErrInvalidArgument
		}
	} else if c.Stage == "EXPOSURE" {
		if !core.ValidToken(c.AttemptID, core.MaxIdentifierBytes) || c.AuthorizationHash == [32]byte{} {
			return core.ErrInvalidArgument
		}
	} else {
		return core.ErrInvalidArgument
	}
	return nil
}

type Certificate struct {
	Body   CertificateBody
	Device journal.SignedRecord
}

func (c Certificate) Validate() error {
	if c.Body.Validate() != nil || c.Device.Validate() != nil || c.Device.Record.Chain.Wallet != c.Body.Ref.Wallet || c.Device.Record.Chain.Environment != c.Body.Ref.Environment || c.Device.Record.Fact.SubjectID != c.Body.Ref.RequestID || c.Device.Record.Fact.Version != c.Body.Sequence {
		return core.ErrInvalidArgument
	}
	return nil
}

type Allocation struct {
	Expected    evm.NonceCursor
	Observation evm.AccountState
	ObservedAt  time.Time
	Lease       evm.NonceLease
}

func FeeBumped(old, next evm.Uint256) bool {
	a, e := old.Bytes32()
	if e != nil {
		return false
	}
	b, e := next.Bytes32()
	if e != nil {
		return false
	}
	want := new(big.Int).Mul(new(big.Int).SetBytes(a[:]), big.NewInt(110))
	want.Add(want, big.NewInt(99))
	want.Div(want, big.NewInt(100))
	if want.Sign() == 0 {
		want.SetInt64(1)
	}
	return want.BitLen() <= 256 && new(big.Int).SetBytes(b[:]).Cmp(want) >= 0
}
