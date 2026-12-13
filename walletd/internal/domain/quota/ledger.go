// Package quota defines exact, conservative accounting. Values are not signing permissions.
package quota

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"math/big"
	"time"
)

type Error string

func (e Error) Error() string { return string(e) }

const Insufficient Error = "QUOTA_INSUFFICIENT"
const Unavailable Error = "QUOTA_UNAVAILABLE"
const MaxEntries = 100000

type Scope struct {
	Environment string
	Wallet      core.WalletRef
}

func (s Scope) Validate() error {
	if !core.ValidToken(s.Environment, core.MaxEnvironmentBytes) || s.Wallet.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}
func ScopeOf(r job.JobRef) Scope { return Scope{r.Environment, r.Wallet} }

type Head struct {
	Scope     Scope
	Version   core.StateVersion
	Count     uint64
	UpdatedAt time.Time
}

func (h Head) Validate() error {
	if h.Scope.Validate() != nil || uint64(h.Version) > core.MaxVersion || h.Count > MaxEntries {
		return core.ErrInvalidArgument
	}
	if h.Version == 0 {
		if h.Count != 0 || !h.UpdatedAt.IsZero() {
			return core.ErrInvalidArgument
		}
	} else if h.Count == 0 || !core.ValidTime(h.UpdatedAt) || uint64(h.Version) < h.Count {
		return core.ErrInvalidArgument
	}
	return nil
}

type State string

const Reserved State = "RESERVED"
const Exposed State = "EXPOSURE_LOCKED"
const Released State = "RELEASED"
const Settled State = "SETTLED"

// A physical nonce counts once toward the outstanding limit. Each version keeps
// its complete usage in the ledger, including speedups that share funding.
type Slot struct {
	Account    evm.NonceAccount
	Nonce      uint64
	Generation core.StateVersion
}

func (s Slot) SameNonce(t Slot) bool { return s.Account == t.Account && s.Nonce == t.Nonce }

func (s Slot) Validate() error {
	_, e := evm.NewNonce(s.Nonce)
	if s.Account.Validate() != nil || e != nil || s.Generation == 0 || uint64(s.Generation) > core.MaxVersion {
		return core.ErrInvalidArgument
	}
	return nil
}

type Settlement struct {
	Cancellation bool `json:",omitempty"`
	Superseded   bool `json:",omitempty"`
	EvidenceHash [32]byte
	Success      bool
	ActualGas    evm.Uint256
	FinalizedAt  time.Time
}

const SourceVariant = "VARIANT_AGENT"
const SourceRecoveryCancel = "RECOVERY_CANCEL_OWNER"
const SourceRepairAgent = "NONCE_REPAIR_AGENT"
const SourceRepairOwner = "NONCE_REPAIR_OWNER"

type Entry struct {
	Source        string    `json:",omitempty"`
	GrantHash     *[32]byte `json:",omitempty"`
	Ref           job.JobRef
	ID            string
	Plan          job.PlanCommitment
	PolicyVersion core.StateVersion
	PolicyHash    policy.ManifestHash
	ProofHash     [32]byte
	EVM           evm.PolicyUsage
	Slot          Slot
	State         State
	Version       core.StateVersion
	CreatedAt     time.Time
	ValidUntil    time.Time
	UpdatedAt     time.Time
	Settlement    *Settlement
}

func (e Entry) Clone() Entry {
	if e.GrantHash != nil {
		v := *e.GrantHash
		e.GrantHash = &v
	}
	e.EVM = e.EVM.Clone()
	if e.Settlement != nil {
		v := *e.Settlement
		e.Settlement = &v
	}
	return e
}
func (e Entry) Validate() error {
	if e.Ref.Validate() != nil || !core.ValidToken(e.ID, core.MaxIdentifierBytes) || e.Plan.Validate() != nil || e.Plan.Binding.Wallet != e.Ref.Wallet || uint64(e.PolicyVersion) > core.MaxVersion || e.ProofHash == [32]byte{} || e.EVM.Validate() != nil || e.Slot.Validate() != nil || e.Slot.Account.InstanceID != e.Ref.Wallet.InstanceID || e.Slot.Account.Environment != e.Ref.Environment || e.Slot.Account.Chain != e.Plan.Binding.Selection.Chain || e.Version == 0 || uint64(e.Version) > core.MaxVersion || !core.ValidTime(e.CreatedAt) || !core.ValidTime(e.ValidUntil) || !e.ValidUntil.After(e.CreatedAt) || !core.ValidTime(e.UpdatedAt) || e.UpdatedAt.Before(e.CreatedAt) {
		return core.ErrInvalidArgument
	}
	switch e.Source {
	case "", SourceVariant:
		if e.PolicyVersion == 0 || e.PolicyHash == (policy.ManifestHash{}) || e.GrantHash != nil {
			return core.ErrInvalidArgument
		}
	case SourceRepairAgent, SourceRepairOwner, SourceRecoveryCancel:
		if e.GrantHash == nil || *e.GrantHash == [32]byte{} || (e.PolicyVersion == 0) != (e.PolicyHash == (policy.ManifestHash{})) || e.EVM.Operation != evm.NativeTransfer || !e.EVM.NativeValue.IsZero() || e.EVM.Token != nil || e.EVM.Trusted != nil {
			return core.ErrInvalidArgument
		}
	default:
		return core.ErrInvalidArgument
	}
	switch e.State {
	case Reserved:
		if e.Version != 1 || !e.UpdatedAt.Equal(e.CreatedAt) {
			return core.ErrInvalidArgument
		}
	case Exposed:
		if e.Version != 2 {
			return core.ErrInvalidArgument
		}
	case Released:
		if e.Version != 2 {
			return core.ErrInvalidArgument
		}
	case Settled:
		if e.Version != 3 {
			return core.ErrInvalidArgument
		}
	default:
		return core.ErrInvalidArgument
	}
	if (e.State == Settled) != (e.Settlement != nil) {
		return core.ErrInvalidArgument
	}
	if e.Settlement != nil {
		v := e.Settlement
		if v.Cancellation && (v.Superseded || e.Plan.Binding.BackendID != wallet.MPCBackendID) || v.Superseded && (v.Success || !v.ActualGas.IsZero()) || v.EvidenceHash == [32]byte{} || v.ActualGas.Validate() != nil || !core.ValidTime(v.FinalizedAt) || v.FinalizedAt.Before(e.CreatedAt) || v.FinalizedAt.After(e.UpdatedAt) || !v.Cancellation && e.EVM.FeeContract != evm.AdditiveEstimateV1 && Compare(v.ActualGas, e.EVM.MaximumGasCost) > 0 {
			return core.ErrInvalidArgument
		}
	}
	return nil
}

type Snapshot struct {
	// speedupParents comes from B's signed authorizations, including historical
	// ones. It is accounting metadata, never part of a signed reservation.
	speedupParents map[string]string
	Head           Head
	Entries        []Entry
}

func (s Snapshot) Validate() error {
	if s.Head.Validate() != nil || uint64(len(s.Entries)) != s.Head.Count {
		return Unavailable
	}
	seen := map[job.JobRef]bool{}
	ids := map[string]bool{}
	var versions uint64
	var latest time.Time
	for _, e := range s.Entries {
		if e.Validate() != nil || ScopeOf(e.Ref) != s.Head.Scope || seen[e.Ref] || ids[e.ID] || versions > core.MaxVersion-uint64(e.Version) {
			return Unavailable
		}
		seen[e.Ref] = true
		ids[e.ID] = true
		versions += uint64(e.Version)
		if e.UpdatedAt.After(latest) {
			latest = e.UpdatedAt
		}
	}
	if versions != uint64(s.Head.Version) || !latest.Equal(s.Head.UpdatedAt) {
		return Unavailable
	}
	return nil
}
func Zero() evm.Uint256 { return evm.Uint256FromBytes([32]byte{}) }
func Compare(a, b evm.Uint256) int {
	aa, _ := a.Bytes32()
	bb, _ := b.Bytes32()
	return new(big.Int).SetBytes(aa[:]).Cmp(new(big.Int).SetBytes(bb[:]))
}
func Add(a, b evm.Uint256) (evm.Uint256, error) {
	if a.Validate() != nil || b.Validate() != nil {
		return evm.Uint256{}, Unavailable
	}
	aa, _ := a.Bytes32()
	bb, _ := b.Bytes32()
	v := new(big.Int).Add(new(big.Int).SetBytes(aa[:]), new(big.Int).SetBytes(bb[:]))
	if v.BitLen() > 256 {
		return evm.Uint256{}, Unavailable
	}
	var out [32]byte
	v.FillBytes(out[:])
	return evm.Uint256FromBytes(out), nil
}
func Remaining(limit, used evm.Uint256) evm.Uint256 {
	if Compare(used, limit) >= 0 {
		return Zero()
	}
	a, _ := limit.Bytes32()
	b, _ := used.Bytes32()
	v := new(big.Int).Sub(new(big.Int).SetBytes(a[:]), new(big.Int).SetBytes(b[:]))
	var out [32]byte
	v.FillBytes(out[:])
	return evm.Uint256FromBytes(out)
}

type Amounts struct{ Native, Gas, Token evm.Uint256 }
type Balance struct {
	Used, Reserved                  Amounts
	Native, Gas, Token              evm.Uint256
	Transactions, Outstanding, Rate uint64
}

// Assess adds candidate once; Gate excludes its existing reservation before
// adding it back. It never mutates, frees by TTL, resets on policy version or
// treats a missing trusted-call token amount as a measured zero.
func Assess(r policy.Rules, s Snapshot, c Entry, now time.Time, exclude bool) (out Balance, err error) {
	if c.Validate() != nil || ScopeOf(c.Ref) != s.Head.Scope || now.Before(c.CreatedAt) {
		return Balance{}, Unavailable
	}
	return balance(r, s, c.Plan.Binding.Selection, c.EVM.Token, &c, now, exclude)
}

// Available uses the same occupied slots and finalized window as admission.
func Available(r policy.Rules, s Snapshot, selection chain.Selection, asset *evm.PolicyTokenUsage, now time.Time) (Balance, error) {
	return balance(r, s, selection, asset, nil, now, false)
}
func balance(r policy.Rules, s Snapshot, selection chain.Selection, asset *evm.PolicyTokenUsage, c *Entry, now time.Time, exclude bool) (out Balance, err error) {
	defer func() {
		if err != nil {
			out = Balance{}
		}
	}()
	if r.Validate() != nil || s.Validate() != nil || !core.ValidTime(now) || now.Before(s.Head.UpdatedAt) {
		return out, Unavailable
	}
	var rule *evm.PolicyRules
	for _, v := range r.EVM {
		if v.Selection == selection {
			x := v
			rule = &x
			break
		}
	}
	if rule == nil {
		return out, Insufficient
	}
	start := windowStart(r.Window, now)
	rateStart := now.Add(-time.Duration(r.Rate.WindowSeconds) * time.Second)
	used := Amounts{Zero(), Zero(), Zero()}
	held := used
	var count, rate uint64
	slots := map[Slot]bool{} // Generation does not create a second physical slot.
	var tokenLimit evm.Uint256
	if asset != nil {
		for _, t := range rule.Tokens {
			if t.Contract == asset.Contract {
				if t.Metadata != asset.Metadata {
					return out, Unavailable
				}
				tokenLimit = t.Amount.PerWindow
				break
			}
		}
		if tokenLimit.Validate() != nil {
			return out, Insufficient
		}
	}
	covered, err := s.coveredBySpeedupGroup(c)
	if err != nil {
		return out, err
	}
	add := func(dst *evm.Uint256, v evm.Uint256) error { n, e := Add(*dst, v); *dst = n; return e }
	consume := func(e Entry) error {
		if e.CreatedAt.After(now) || e.UpdatedAt.After(now) {
			return Unavailable
		}
		if !e.CreatedAt.Before(rateStart) {
			rate++
		}
		occupied := e.State == Reserved || e.State == Exposed
		finalized := e.State == Settled && !e.Settlement.FinalizedAt.Before(start)
		if !occupied && !finalized {
			return nil
		}
		if occupied || !e.Settlement.Superseded && (e.Settlement.Success || r.CountReverted) {
			count++
		}
		if e.Plan.Binding.Selection.Chain != selection.Chain {
			return nil
		}
		if occupied {
			slot := e.Slot
			slot.Generation = 1
			slots[slot] = true
		}
		if e.EVM.NativeMetadata != rule.NativeMetadata {
			return Unavailable
		}
		if occupied && covered[e.Ref.RequestID] {
			return nil
		}
		amounts := &used
		if occupied {
			amounts = &held
		}
		if occupied || e.Settlement.Success && !e.Settlement.Cancellation {
			if x := add(&amounts.Native, e.EVM.NativeValue); x != nil {
				return x
			}
		}
		g := e.EVM.MaximumGasCost
		if finalized {
			g = e.Settlement.ActualGas
		}
		if x := add(&amounts.Gas, g); x != nil {
			return x
		}
		if asset != nil && e.EVM.Token != nil && e.EVM.Token.Contract == asset.Contract && (occupied || e.Settlement.Success && !e.Settlement.Cancellation) {
			if e.EVM.Token.Metadata != asset.Metadata {
				return Unavailable
			}
			if x := add(&amounts.Token, e.EVM.Token.Amount); x != nil {
				return x
			}
		}
		return nil
	}
	found := false
	for _, e := range s.Entries {
		if e.Source == SourceRecoveryCancel {
			continue
		}
		if exclude && e.Ref == c.Ref {
			found = true
			if e.State != Reserved {
				return out, core.ErrInvalidTransition
			}
			continue
		}
		if x := consume(e); x != nil {
			return out, x
		}
	}
	if exclude && !found {
		return out, core.ErrNotFound
	}
	if c != nil {
		if x := consume(*c); x != nil {
			return out, x
		}
	}
	native, err := Add(used.Native, held.Native)
	if err != nil {
		return out, err
	}
	gas, err := Add(used.Gas, held.Gas)
	if err != nil {
		return out, err
	}
	token, err := Add(used.Token, held.Token)
	if err != nil {
		return out, err
	}
	if c != nil && (Compare(native, rule.NativeValue.PerWindow) > 0 || Compare(gas, rule.GasBudget.PerWindow) > 0 || asset != nil && Compare(token, tokenLimit) > 0 || count > r.TransactionCount || uint64(len(slots)) > rule.MaxOutstanding || rate > r.Rate.MaxRequests) {
		return out, Insufficient
	}
	out = Balance{Used: used, Reserved: held, Native: Remaining(rule.NativeValue.PerWindow, native), Gas: Remaining(rule.GasBudget.PerWindow, gas), Transactions: r.TransactionCount - min(r.TransactionCount, count), Outstanding: rule.MaxOutstanding - min(rule.MaxOutstanding, uint64(len(slots))), Rate: r.Rate.MaxRequests - min(r.Rate.MaxRequests, rate)}
	if asset != nil {
		out.Token = Remaining(tokenLimit, token)
	}
	return out, nil
}

func windowStart(window policy.Window, now time.Time) time.Time {
	start := now.Add(-24 * time.Hour)
	if window == policy.UTCDay {
		u := now.UTC()
		start = time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}
	return start
}
