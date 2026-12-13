package quota

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"

// LinkSpeedup records a fee-only replacement already verified by B.
func (s *Snapshot) LinkSpeedup(child, parent string) {
	if s.speedupParents == nil {
		s.speedupParents = make(map[string]string)
	}
	s.speedupParents[child] = parent
}

// Only the highest live gas ceiling in a pure-speedup family funds the
// shared transfer. Counts and rate limits still see every ledger entry.
func (s Snapshot) coveredBySpeedupGroup(candidate *Entry) (map[string]bool, error) {
	if len(s.speedupParents) == 0 {
		return nil, nil
	}
	entries := make(map[string]*Entry, len(s.Entries)+1)
	for i := range s.Entries {
		e := &s.Entries[i]
		entries[e.Ref.RequestID] = e
	}
	if candidate != nil {
		entries[candidate.Ref.RequestID] = candidate
	}

	// The authorized plan check includes To, Value, Data and GasLimit. Validate
	// the matching ledger scope and transfer amounts again. Strictly increasing fees
	// are verified in the signed plans. An estimate can fall as L1 fees change.
	for child, parent := range s.speedupParents {
		c, p := entries[child], entries[parent]
		if c == nil || p == nil || c.Plan.Binding.BackendID != wallet.MPCBackendID || c.Plan.Binding != p.Plan.Binding || c.Slot != p.Slot || c.EVM.FeeContract != evm.AdditiveEstimateV1 && Compare(c.EVM.MaximumGasCost, p.EVM.MaximumGasCost) <= 0 {
			return nil, Unavailable
		}
		usage := c.EVM
		usage.MaximumGasCost = p.EVM.MaximumGasCost
		if !SameUsage(usage, p.EVM) {
			return nil, Unavailable
		}
	}
	roots := make(map[string]string)
	for child := range s.speedupParents {
		var path []string
		id := child
		seen := map[string]bool{}
		for roots[id] == "" {
			if seen[id] {
				return nil, Unavailable
			}
			seen[id] = true
			path = append(path, id)
			parent, ok := s.speedupParents[id]
			if !ok {
				roots[id] = id
				break
			}
			id = parent
		}
		for _, v := range path {
			roots[v] = roots[id]
		}
	}
	highest := make(map[string]string)
	closed := make(map[string]bool)
	for id, root := range roots {
		e := entries[id]
		switch e.State {
		case Settled:
			// A reserved sibling can briefly remain after finality. Its gate is fenced.
			closed[root] = true
		case Reserved, Exposed:
			best := highest[root]
			if best == "" || Compare(e.EVM.MaximumGasCost, entries[best].EVM.MaximumGasCost) > 0 {
				highest[root] = id
			}
		}
	}
	skip := make(map[string]bool, len(roots))
	for id, root := range roots {
		skip[id] = closed[root] || id != highest[root]
	}
	return skip, nil
}
