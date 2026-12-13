package policy

import (
	"slices"
	"time"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type BindingChangeKind string

const (
	BindingKeep    BindingChangeKind = "keep"
	BindingEnroll  BindingChangeKind = "enroll"
	BindingReplace BindingChangeKind = "replace"
	BindingRotate  BindingChangeKind = "rotate"
	BindingSuspend BindingChangeKind = "suspend"
	BindingResume  BindingChangeKind = "resume"
	BindingRevoke  BindingChangeKind = "revoke"
)

// HistoryFields describes a consistent trusted read, not caller-supplied claims.
// nil means the corresponding history query returned exactly NOT_FOUND. A
// missing active credential must not erase a revoked subject's generations.
type BindingHistoryFields struct {
	Wallet        core.WalletRef
	TargetAgentID string
	TargetKeyID   identity.SigningKeyID
	LatestBinding *identity.AgentCredential
	Active        *identity.AgentCredential
	TargetLatest  *identity.AgentCredential
	TargetKeyUse  *identity.AgentCredential
}

type BindingHistory struct{ fields BindingHistoryFields }

func cloneCredential(v *identity.AgentCredential) *identity.AgentCredential {
	if v == nil {
		return nil
	}
	copy := v.Clone()
	return &copy
}
func (f BindingHistoryFields) clone() BindingHistoryFields {
	f.LatestBinding = cloneCredential(f.LatestBinding)
	f.Active = cloneCredential(f.Active)
	f.TargetLatest = cloneCredential(f.TargetLatest)
	f.TargetKeyUse = cloneCredential(f.TargetKeyUse)
	return f
}

func SameAgentCredential(a, b identity.AgentCredential) bool {
	return a.Ref == b.Ref && a.BindingVersion == b.BindingVersion && a.Key == b.Key && a.Status == b.Status && a.RecordVersion == b.RecordVersion && slices.Equal(a.Scopes, b.Scopes)
}
func sameOptionalCredential(a, b *identity.AgentCredential) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return SameAgentCredential(*a, *b)
}

func NewBindingHistory(f BindingHistoryFields) (BindingHistory, error) {
	h := BindingHistory{fields: f}
	if err := h.Validate(); err != nil {
		return BindingHistory{}, err
	}
	h.fields = f.clone()
	return h, nil
}
func (h BindingHistory) Fields() BindingHistoryFields { return h.fields.clone() }
func (h BindingHistory) Equal(other BindingHistory) bool {
	a, b := h.fields, other.fields
	return a.Wallet == b.Wallet && a.TargetAgentID == b.TargetAgentID && a.TargetKeyID == b.TargetKeyID && sameOptionalCredential(a.LatestBinding, b.LatestBinding) && sameOptionalCredential(a.Active, b.Active) && sameOptionalCredential(a.TargetLatest, b.TargetLatest) && sameOptionalCredential(a.TargetKeyUse, b.TargetKeyUse)
}
func (h BindingHistory) Validate() error {
	f := h.fields
	if f.Wallet.Validate() != nil || !core.ValidToken(f.TargetAgentID, core.MaxIdentifierBytes) || f.TargetKeyID == (identity.SigningKeyID{}) {
		return core.ErrInvalidArgument
	}
	for _, v := range []*identity.AgentCredential{f.LatestBinding, f.Active, f.TargetLatest, f.TargetKeyUse} {
		if v != nil && (v.Validate() != nil || v.Ref.Wallet != f.Wallet || v.Status == identity.CredentialCandidate) {
			return core.ErrInvalidArgument
		}
	}
	if f.LatestBinding == nil {
		if f.Active != nil || f.TargetLatest != nil || f.TargetKeyUse != nil {
			return core.ErrInvalidArgument
		}
		return nil
	}
	latest := f.LatestBinding
	if latest.Status == identity.CredentialActive {
		if !sameOptionalCredential(latest, f.Active) {
			return core.ErrInvalidArgument
		}
	} else if f.Active != nil {
		return core.ErrInvalidArgument
	}
	if f.TargetLatest != nil {
		target := f.TargetLatest
		if target.Ref.AgentID != f.TargetAgentID || target.BindingVersion > latest.BindingVersion {
			return core.ErrInvalidArgument
		}
		if latest.Ref.AgentID == f.TargetAgentID {
			if !sameOptionalCredential(latest, target) {
				return core.ErrInvalidArgument
			}
		} else if target.BindingVersion == latest.BindingVersion || target.Status != identity.CredentialRevoked {
			return core.ErrInvalidArgument
		}
	} else if latest.Ref.AgentID == f.TargetAgentID {
		return core.ErrInvalidArgument
	}
	if used := f.TargetKeyUse; used != nil {
		if f.TargetLatest == nil || used.Ref.AgentID != f.TargetAgentID || used.Key.KeyID != f.TargetKeyID || used.Ref.CredentialVersion > f.TargetLatest.Ref.CredentialVersion || used.BindingVersion > f.TargetLatest.BindingVersion {
			return core.ErrInvalidArgument
		}
		if used.Ref == f.TargetLatest.Ref && !SameAgentCredential(*used, *f.TargetLatest) {
			return core.ErrInvalidArgument
		}
		if used.Ref != f.TargetLatest.Ref && used.Status != identity.CredentialRevoked {
			return core.ErrInvalidArgument
		}
	}
	if f.TargetLatest != nil && f.TargetLatest.Key.KeyID == f.TargetKeyID && !sameOptionalCredential(f.TargetLatest, f.TargetKeyUse) {
		return core.ErrInvalidArgument
	}
	return nil
}

func (b AgentBinding) MatchesCredential(v identity.AgentCredential) bool {
	return b.AgentID == v.Ref.AgentID && b.Key == v.Key && b.CredentialVersion == v.Ref.CredentialVersion && b.BindingVersion == v.BindingVersion && b.Status == v.Status && slices.Equal(b.Scopes, v.Scopes)
}

type AgentBindingChange struct {
	history BindingHistory
	target  AgentBinding
	kind    BindingChangeKind
}

func PlanAgentBinding(history BindingHistory, target AgentBinding) (AgentBindingChange, error) {
	bad := func(err error) (AgentBindingChange, error) { return AgentBindingChange{}, err }
	if history.Validate() != nil || target.Validate() != nil || history.fields.TargetAgentID != target.AgentID || history.fields.TargetKeyID != target.Key.KeyID {
		return bad(core.ErrInvalidArgument)
	}
	h := history.fields
	change := AgentBindingChange{history: history, target: target}
	change.target.Scopes = slices.Clone(target.Scopes)
	if current := h.LatestBinding; current != nil {
		if target.MatchesCredential(*current) {
			change.kind = BindingKeep
			return change, nil
		}
		copy := current.Clone()
		copy.Status = target.Status
		if target.MatchesCredential(copy) {
			if !current.Status.CanTransitionTo(target.Status) || uint64(current.Version) >= core.MaxVersion {
				return bad(core.ErrInvalidTransition)
			}
			switch target.Status {
			case identity.CredentialSuspended:
				change.kind = BindingSuspend
			case identity.CredentialRevoked:
				change.kind = BindingRevoke
			case identity.CredentialActive:
				change.kind = BindingResume
			default:
				return bad(core.ErrInvalidTransition)
			}
			return change, nil
		}
	}
	// New identity/generation consumes exactly one wallet-global binding version.
	// Status-only changes use the existing credential CAS and cannot resurrect a
	// revoked generation. A replacement never resets the target subject history.
	if target.Status != identity.CredentialActive {
		return bad(core.ErrInvalidTransition)
	}
	var binding uint64
	var generation uint64
	if h.LatestBinding != nil {
		binding = uint64(h.LatestBinding.BindingVersion)
	}
	if h.TargetLatest != nil {
		generation = uint64(h.TargetLatest.Ref.CredentialVersion)
	}
	if binding >= core.MaxVersion || generation >= core.MaxVersion || uint64(target.BindingVersion) != binding+1 || uint64(target.CredentialVersion) != generation+1 {
		return bad(core.ErrVersionConflict)
	}
	if h.LatestBinding != nil && h.LatestBinding.Status != identity.CredentialRevoked && uint64(h.LatestBinding.Version) >= core.MaxVersion {
		return bad(core.ErrVersionConflict)
	}
	if used := h.TargetKeyUse; used != nil {
		// Retaining the current key for an explicitly signed scope change is
		// allowed; reusing an old/revoked key is not. Rotation never means reset.
		if !sameOptionalCredential(used, h.LatestBinding) || used.Status == identity.CredentialRevoked || slices.Equal(used.Scopes, target.Scopes) {
			return bad(core.ErrInvalidTransition)
		}
	}
	switch {
	case h.LatestBinding == nil:
		change.kind = BindingEnroll
	case h.LatestBinding.Ref.AgentID == target.AgentID:
		change.kind = BindingRotate
	default:
		change.kind = BindingReplace
	}
	return change, nil
}

func (c AgentBindingChange) Kind() BindingChangeKind { return c.kind }
func (c AgentBindingChange) Target() AgentBinding {
	b := c.target
	b.Scopes = slices.Clone(b.Scopes)
	return b
}
func (c AgentBindingChange) RequiresPossession() bool {
	return c.kind == BindingEnroll || c.kind == BindingReplace || c.kind == BindingRotate || c.kind == BindingResume
}
func (c AgentBindingChange) ChangesCredential() bool { return c.kind != "" && c.kind != BindingKeep }

// CredentialWrites are provisional, transaction-bound writes to the existing
// identity table. Only the enclosing policy activation may commit them.
type CredentialWrites struct {
	Candidate            *identity.AgentCredential
	Retired              *identity.AgentCredential
	Final                identity.AgentCredential
	ExpectedFinalVersion core.StateVersion
}

func (c AgentBindingChange) Stage(at time.Time) (CredentialWrites, error) {
	checked, err := PlanAgentBinding(c.history, c.target)
	if err != nil || c.kind == "" || checked.kind != c.kind || !core.ValidTime(at) {
		return CredentialWrites{}, core.ErrInvalidArgument
	}
	h := c.history.fields
	for _, v := range []*identity.AgentCredential{h.LatestBinding, h.TargetLatest} {
		if v != nil && at.Before(v.UpdatedAt) {
			return CredentialWrites{}, core.ErrVersionConflict
		}
	}
	if c.kind == BindingKeep {
		return CredentialWrites{Final: h.LatestBinding.Clone()}, nil
	}
	if c.kind == BindingSuspend || c.kind == BindingResume || c.kind == BindingRevoke {
		next := h.LatestBinding.Clone()
		next.Status = c.target.Status
		next.Version++
		next.UpdatedAt = at
		if err := h.LatestBinding.ValidateUpdate(h.LatestBinding.Version, next); err != nil {
			return CredentialWrites{}, err
		}
		return CredentialWrites{Final: next, ExpectedFinalVersion: h.LatestBinding.Version}, nil
	}
	next := identity.AgentCredential{Ref: identity.AgentCredentialRef{Wallet: h.Wallet, AgentID: c.target.AgentID, CredentialVersion: c.target.CredentialVersion}, BindingVersion: c.target.BindingVersion, Key: c.target.Key, Scopes: slices.Clone(c.target.Scopes), Status: identity.CredentialCandidate, RecordVersion: core.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}}
	if next.ValidateCreate() != nil {
		return CredentialWrites{}, core.ErrInvalidArgument
	}
	writes := CredentialWrites{Candidate: cloneCredential(&next), ExpectedFinalVersion: 1}
	if h.LatestBinding != nil && h.LatestBinding.Status != identity.CredentialRevoked {
		old := h.LatestBinding.Clone()
		old.Status = identity.CredentialRevoked
		old.Version++
		old.UpdatedAt = at
		if err := h.LatestBinding.ValidateUpdate(h.LatestBinding.Version, old); err != nil {
			return CredentialWrites{}, err
		}
		writes.Retired = &old
	}
	next.Status = identity.CredentialActive
	next.Version = 2
	writes.Final = next
	return writes, nil
}

// Match the same-Agent rotation body. This
// prevents a later activation orchestrator from using an unrelated old command
// or changing scopes/keys/versions outside the signed Manifest transition.
func (c AgentBindingChange) CheckRotationBody(b identity.AgentRotationBody) error {
	old := c.history.fields.LatestBinding
	if c.kind != BindingRotate || old == nil || old.Status != identity.CredentialActive || b.Validate() != nil || b.Wallet != old.Ref.Wallet || b.AgentID != c.target.AgentID || b.ExpectedCredentialVersion != old.Ref.CredentialVersion || b.ExpectedRecordVersion != old.Version || b.ExpectedBindingVersion != old.BindingVersion || b.PublicKey != c.target.Key.PublicKey || !slices.Equal(b.Scopes, c.target.Scopes) {
		return core.ErrScopeMismatch
	}
	return nil
}
