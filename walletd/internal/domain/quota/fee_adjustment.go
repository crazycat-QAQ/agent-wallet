package quota

import (
	"slices"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
)

// Recorded once on the winning resolution. Held covers the reservations that
// this physical nonce closes, net of sharing among live speedups.
type FeeAdjustment struct {
	Held, Additional, Released            evm.Uint256
	WindowLimit, WindowUsed, WindowExcess evm.Uint256
}

func (f FeeAdjustment) valid(actual evm.Uint256) bool {
	return f.Held.Validate() == nil && actual.Validate() == nil && f.WindowLimit.Validate() == nil && f.WindowUsed.Validate() == nil && Compare(f.WindowUsed, actual) >= 0 && f.Additional == Remaining(actual, f.Held) && f.Released == Remaining(f.Held, actual) && f.WindowExcess == Remaining(f.WindowUsed, f.WindowLimit)
}
func (s Snapshot) Adjustment(winner Entry, actual, limit evm.Uint256, window policy.Window, at time.Time) (FeeAdjustment, error) {
	before, err := s.coveredBySpeedupGroup(nil)
	if err != nil {
		return FeeAdjustment{}, err
	}
	projected := s
	projected.Entries = slices.Clone(s.Entries)
	for i, e := range projected.Entries {
		if e.Slot.SameNonce(winner.Slot) && e.State == Exposed {
			projected.Entries[i].State = Settled
		}
	}
	after, err := projected.coveredBySpeedupGroup(nil)
	if err != nil {
		return FeeAdjustment{}, err
	}
	held, used := Zero(), actual
	start := windowStart(window, at)
	for _, e := range s.Entries {
		if e.Source == SourceRecoveryCancel || e.Slot.Account.Chain != winner.Slot.Account.Chain {
			continue
		}
		switch e.State {
		case Settled:
			if !e.Settlement.FinalizedAt.Before(start) {
				used, err = Add(used, e.Settlement.ActualGas)
			}
		case Reserved, Exposed:
			if before[e.Ref.RequestID] {
				continue
			}
			if e.Slot.SameNonce(winner.Slot) && (e.State == Exposed || after[e.Ref.RequestID]) {
				held, err = Add(held, e.EVM.MaximumGasCost)
			} else {
				used, err = Add(used, e.EVM.MaximumGasCost)
			}
		}
		if err != nil {
			return FeeAdjustment{}, err
		}
	}
	return FeeAdjustment{Held: held, Additional: Remaining(actual, held), Released: Remaining(held, actual), WindowUsed: used, WindowLimit: limit, WindowExcess: Remaining(used, limit)}, nil
}
