package transaction_test

import (
	"errors"
	"testing"
	"time"

	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	tx "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

func initial() tx.Job {
	wallet := core.WalletRef{InstanceID: "instance", WalletID: "wallet"}
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	return tx.Job{
		Ref:        tx.JobRef{Environment: "test", Wallet: wallet, RequestID: "request-1"},
		Binding:    chain.PlanBinding{Selection: chain.Selection{Chain: chain.Ref{Namespace: "example", Reference: "Genesis_A"}, Profile: chain.ProfileRef{ID: "test/other/v1", RulesVersion: 1}}, Wallet: wallet, AddressID: "address", KeyRef: "key", BackendID: "test/other/v1", DerivationScheme: "none", RootIdentityHash: [32]byte{1}},
		Agent:      tx.AgentBinding{Credential: identity.AgentCredentialRef{Wallet: wallet, AgentID: "agent", CredentialVersion: 1}, BindingVersion: 1, KeyID: identity.SigningKeyID{1}},
		IntentHash: [32]byte{1}, State: tx.IntentReceived, PlanState: tx.PlanAbsent,
		RecordVersion: core.RecordVersion{Version: 1, CreatedAt: now, UpdatedAt: now},
	}
}
func candidate(j tx.Job, state tx.JobState, kind tx.TransitionKind) tx.Job {
	n := j
	n.State = state
	n.Version++
	n.UpdatedAt = n.UpdatedAt.Add(time.Second)
	switch state {
	case tx.Prepared:
		n.Plan = tx.PlanCommitment{Binding: j.Binding, SchemaVersion: 1, Hash: chain.PlanHash{1}}
		n.PlanState = tx.PlanPrepared
	case tx.AgentConfirmed:
		n.ConfirmationProofHash = [32]byte{2}
		n.PlanState = tx.PlanConfirmed
	case tx.SigningPending:
		n.Attempt = tx.SigningAttempt{ID: "attempt-1", AuthorizationReceiptID: "authorization-1", ReservationID: "reservation-1"}
	case tx.Signed:
		n.Result = tx.SigningResult{ID: "result-1", Hash: [32]byte{3}}
	case tx.Rejected, tx.Cancelled, tx.Expired:
		if n.Plan != (tx.PlanCommitment{}) {
			n.PlanState = tx.PlanInvalidated
		}
	}
	if kind == tx.Reconcile {
		n.ResolutionEvidenceHash = [32]byte{4}
	}
	return n
}
func advance(t testing.TB, j tx.Job, state tx.JobState, kind tx.TransitionKind) tx.Job {
	t.Helper()
	n := candidate(j, state, kind)
	if err := j.ValidateUpdate(j.Expected(), n, kind); err != nil {
		t.Fatalf("%s -> %s (%s): %v", j.State, state, kind, err)
	}
	return n
}
func stages(t testing.TB) []tx.Job {
	t.Helper()
	result := []tx.Job{initial()}
	for _, s := range []tx.JobState{tx.Prepared, tx.AgentConfirmed, tx.SigningPending} {
		result = append(result, advance(t, result[len(result)-1], s, tx.Progress))
	}
	return result
}

func TestJobLifecycleAndUncertainAttemptResolution(t *testing.T) {
	all := stages(t)
	pending := all[3]
	signed := advance(t, pending, tx.Signed, tx.Progress)
	if !signed.State.Terminal() || signed.Plan != all[1].Plan || signed.Attempt != pending.Attempt {
		t.Fatal("original plan/attempt lost")
	}
	for _, s := range []tx.JobState{tx.SignatureUnknown, tx.RecoveryRequired} {
		uncertain := advance(t, pending, s, tx.Progress)
		if uncertain.State.Terminal() {
			t.Fatal("unknown treated as safe terminal")
		}
		for _, target := range []tx.JobState{tx.Prepared, tx.AgentConfirmed, tx.SigningPending, tx.Cancelled, tx.Expired, tx.Rejected} {
			if tx.CheckTransition(s, target, tx.Progress) != core.ErrInvalidTransition {
				t.Fatal("uncertain attempt became retryable/releasable", s, target)
			}
		}
		n := candidate(uncertain, tx.Signed, tx.Reconcile)
		if err := uncertain.ValidateUpdate(uncertain.Expected(), n, tx.Progress); err != core.ErrInvalidTransition {
			t.Fatal("ordinary update resolved uncertainty", err)
		}
		bad := n
		bad.ResolutionEvidenceHash = [32]byte{}
		if err := uncertain.ValidateUpdate(uncertain.Expected(), bad, tx.Reconcile); err != core.ErrInvalidArgument {
			t.Fatal("missing resolution evidence", err)
		}
		resolved := advance(t, uncertain, tx.Signed, tx.Reconcile)
		if resolved.Attempt != pending.Attempt || resolved.Plan != pending.Plan {
			t.Fatal("reconcile replaced attempt/plan")
		}
	}
	unknown := advance(t, pending, tx.SignatureUnknown, tx.Progress)
	advance(t, unknown, tx.RecoveryRequired, tx.Progress)
	for _, j := range all[:3] {
		for _, state := range []tx.JobState{tx.Rejected, tx.Cancelled, tx.Expired} {
			end := advance(t, j, state, tx.Progress)
			if !end.State.Terminal() {
				t.Fatal("abort not terminal")
			}
			if j.Plan != (tx.PlanCommitment{}) && end.Plan != j.Plan {
				t.Fatal("invalidated plan deleted")
			}
		}
	}
}

func TestIndependentJobTransitionMatrix(t *testing.T) {
	states := []tx.JobState{tx.IntentReceived, tx.Prepared, tx.AgentConfirmed, tx.SigningPending, tx.Signed, tx.SignatureUnknown, tx.RecoveryRequired, tx.Rejected, tx.Cancelled, tx.Expired}
	// Independent specification, not generated from the production edge list.
	progress := map[tx.JobState][]tx.JobState{
		tx.IntentReceived:   {tx.Prepared, tx.Rejected, tx.Cancelled, tx.Expired},
		tx.Prepared:         {tx.AgentConfirmed, tx.Rejected, tx.Cancelled, tx.Expired},
		tx.AgentConfirmed:   {tx.SigningPending, tx.Rejected, tx.Cancelled, tx.Expired},
		tx.SigningPending:   {tx.Signed, tx.SignatureUnknown, tx.RecoveryRequired},
		tx.SignatureUnknown: {tx.RecoveryRequired},
	}
	allowed := 0
	for _, from := range states {
		for _, to := range states {
			for _, kind := range []tx.TransitionKind{tx.Progress, tx.Reconcile} {
				want := kind == tx.Reconcile && (from == tx.SignatureUnknown || from == tx.RecoveryRequired) && to == tx.Signed
				if kind == tx.Progress {
					for _, target := range progress[from] {
						want = want || target == to
					}
				}
				err := tx.CheckTransition(from, to, kind)
				if want {
					allowed++
					if err != nil {
						t.Fatal(from, to, kind, err)
					}
				} else if err != core.ErrInvalidTransition {
					t.Fatal("illegal edge accepted", from, to, kind, err)
				}
			}
		}
	}
	edges := tx.Transitions()
	if len(edges) != allowed {
		t.Fatal("duplicate/missing edges")
	}
	edges[0] = tx.Transition{}
	if tx.CheckTransition(tx.IntentReceived, tx.Prepared, tx.Progress) != nil {
		t.Fatal("mutable transition table")
	}
	for _, x := range []tx.Transition{{From: "", To: tx.Prepared, Kind: tx.Progress}, {From: tx.Prepared, To: "future", Kind: tx.Progress}, {From: tx.Prepared, To: tx.AgentConfirmed, Kind: "api"}} {
		if tx.CheckTransition(x.From, x.To, x.Kind) != core.ErrInvalidArgument {
			t.Fatal("unknown state/kind accepted")
		}
	}
}

func TestIndependentPlanMatrix(t *testing.T) {
	states := []tx.PlanState{tx.PlanAbsent, tx.PlanPrepared, tx.PlanConfirmed, tx.PlanInvalidated}
	expected := [][]bool{{true, true, false, false}, {false, false, true, true}, {false, false, true, true}, {false, false, false, false}}
	for i, a := range states {
		for k, b := range states {
			if (tx.CheckPlanTransition(a, b) == nil) != expected[i][k] {
				t.Fatal(a, b)
			}
		}
	}
	if tx.CheckPlanTransition("", tx.PlanPrepared) != core.ErrInvalidArgument || tx.CheckPlanTransition(tx.PlanPrepared, "unknown") != core.ErrInvalidArgument {
		t.Fatal("invalid plan enum accepted")
	}
}

func TestImmutableIdentityCommitmentAndHistory(t *testing.T) {
	all := stages(t)
	current := all[1]
	n := candidate(current, tx.AgentConfirmed, tx.Progress)
	cases := []func(*tx.Job){
		func(j *tx.Job) { j.Ref.Environment = "other" }, func(j *tx.Job) { j.Ref.RequestID = "other" },
		func(j *tx.Job) {
			j.Ref.Wallet.WalletID = "other"
			j.Binding.Wallet = j.Ref.Wallet
			j.Agent.Credential.Wallet = j.Ref.Wallet
			j.Plan.Binding.Wallet = j.Ref.Wallet
		},
		func(j *tx.Job) { j.IntentHash[0]++ }, func(j *tx.Job) { j.Agent.Credential.AgentID = "other" }, func(j *tx.Job) { j.Agent.Credential.CredentialVersion++ }, func(j *tx.Job) { j.Agent.BindingVersion++ }, func(j *tx.Job) { j.Agent.KeyID[0]++ },
		func(j *tx.Job) { j.Plan.Hash[0]++ }, func(j *tx.Job) { j.Plan.SchemaVersion++ },
		func(j *tx.Job) { j.Binding.Selection.Chain.Namespace = "another"; j.Plan.Binding = j.Binding },
		func(j *tx.Job) { j.Binding.Selection.Chain.Reference = "different"; j.Plan.Binding = j.Binding },
		func(j *tx.Job) { j.Binding.Selection.Profile.RulesVersion++; j.Plan.Binding = j.Binding },
		func(j *tx.Job) { j.Binding.AddressID = "other"; j.Plan.Binding = j.Binding },
		func(j *tx.Job) { j.Binding.KeyRef = "other"; j.Plan.Binding = j.Binding },
		func(j *tx.Job) { j.Binding.RootIdentityHash[0]++; j.Plan.Binding = j.Binding },
		func(j *tx.Job) { j.Binding.BackendID = "other/v1"; j.Plan.Binding = j.Binding },
		func(j *tx.Job) {
			j.Binding.DerivationScheme = "test/other/v1"
			j.Binding.DerivationPath = "opaque:path"
			j.Plan.Binding = j.Binding
		},
	}
	for i, mutate := range cases {
		bad := n
		mutate(&bad)
		if err := current.ValidateUpdate(current.Expected(), bad, tx.Progress); err != core.ErrImmutableField {
			t.Fatal(i, err)
		}
	}
	confirmed := all[2]
	pending := candidate(confirmed, tx.SigningPending, tx.Progress)
	pending.ConfirmationProofHash[0]++
	if err := confirmed.ValidateUpdate(confirmed.Expected(), pending, tx.Progress); err != core.ErrImmutableField {
		t.Fatal("proof replaced", err)
	}
	pending = all[3]
	result := candidate(pending, tx.Signed, tx.Progress)
	result.Attempt.ID = "attempt-2"
	if err := pending.ValidateUpdate(pending.Expected(), result, tx.Progress); err != core.ErrImmutableField {
		t.Fatal("attempt replaced", err)
	}
	result = candidate(pending, tx.Signed, tx.Progress)
	result.Attempt.AuthorizationReceiptID = "auth-2"
	if err := pending.ValidateUpdate(pending.Expected(), result, tx.Progress); err != core.ErrImmutableField {
		t.Fatal("authorization replaced", err)
	}
	result = candidate(pending, tx.Signed, tx.Progress)
	result.Attempt.ReservationID = "reserve-2"
	if err := pending.ValidateUpdate(pending.Expected(), result, tx.Progress); err != core.ErrImmutableField {
		t.Fatal("reservation replaced", err)
	}
}

func TestCASPredicateAndVersionBoundaries(t *testing.T) {
	j := stages(t)[1]
	n := candidate(j, tx.AgentConfirmed, tx.Progress)
	for _, expected := range []tx.Expected{{State: tx.AgentConfirmed, PlanState: j.PlanState, Version: j.Version}, {State: j.State, PlanState: tx.PlanConfirmed, Version: j.Version}, {State: j.State, PlanState: j.PlanState, Version: j.Version - 1}, {State: j.State, PlanState: j.PlanState, Version: j.Version + 1}} {
		if err := j.ValidateUpdate(expected, n, tx.Progress); err != core.ErrVersionConflict {
			t.Fatal(expected, err)
		}
	}
	for _, mutate := range []func(*tx.Job){func(j *tx.Job) { j.Version++ }, func(j *tx.Job) { j.Version-- }} {
		bad := n
		mutate(&bad)
		if err := j.ValidateUpdate(j.Expected(), bad, tx.Progress); err != core.ErrVersionConflict {
			t.Fatal("version increment", err)
		}
	}
	bad := n
	bad.CreatedAt = bad.CreatedAt.Add(-time.Second)
	if err := j.ValidateUpdate(j.Expected(), bad, tx.Progress); err != core.ErrImmutableField {
		t.Fatal("created changed", err)
	}
	bad = n
	bad.UpdatedAt = j.UpdatedAt.Add(-time.Second)
	if err := j.ValidateUpdate(j.Expected(), bad, tx.Progress); err != core.ErrInvalidArgument {
		t.Fatal("time moved back", err)
	}
	for _, v := range []core.StateVersion{0, core.StateVersion(core.MaxVersion), core.StateVersion(core.MaxVersion + 1), ^core.StateVersion(0)} {
		if err := j.ValidateUpdate(tx.Expected{State: j.State, PlanState: j.PlanState, Version: v}, n, tx.Progress); err != core.ErrInvalidArgument {
			t.Fatal(v, err)
		}
	}
	large := j
	large.Version = core.StateVersion(1<<53 + 1)
	largeNext := candidate(large, tx.AgentConfirmed, tx.Progress)
	if large.ValidateUpdate(large.Expected(), largeNext, tx.Progress) != nil {
		t.Fatal("large exact version lost")
	}
	last := j
	last.Version = core.StateVersion(core.MaxVersion - 1)
	if last.ValidateUpdate(last.Expected(), candidate(last, tx.AgentConfirmed, tx.Progress), tx.Progress) != nil {
		t.Fatal("last increment rejected")
	}
	if err := n.ValidateUpdate(n.Expected(), candidate(n, tx.AgentConfirmed, tx.Progress), tx.Progress); !errors.Is(err, core.ErrInvalidTransition) {
		t.Fatal("self transition", err)
	}
}

func TestInvalidJobShapesAndCreateBoundaries(t *testing.T) {
	base := initial()
	if base.ValidateCreate() != nil {
		(t.Fatal("initial invalid"))
	}
	cases := []func(*tx.Job){
		func(j *tx.Job) { j.Ref.RequestID = "" }, func(j *tx.Job) { j.Ref.Environment = "" }, func(j *tx.Job) { j.IntentHash = [32]byte{} },
		func(j *tx.Job) { j.State = "future" }, func(j *tx.Job) { j.PlanState = "future" }, func(j *tx.Job) { j.Agent.BindingVersion = 0 },
		func(j *tx.Job) { j.Agent.KeyID = identity.SigningKeyID{} }, func(j *tx.Job) { j.Agent.Credential.CredentialVersion = 0 },
		func(j *tx.Job) { j.PlanState = tx.PlanPrepared }, func(j *tx.Job) { j.Version = 0 }, func(j *tx.Job) { j.ConfirmationProofHash = [32]byte{1} },
		func(j *tx.Job) { j.Attempt = tx.SigningAttempt{ID: "fake"} }, func(j *tx.Job) { j.Result = tx.SigningResult{ID: "fake"} }, func(j *tx.Job) { j.ResolutionEvidenceHash = [32]byte{1} },
	}
	for i, mutate := range cases {
		j := base
		mutate(&j)
		if j.Validate() == nil {
			t.Fatal("bad shape", i)
		}
	}
	for _, j := range stages(t)[1:] {
		if j.ValidateCreate() != core.ErrInvalidTransition {
			t.Fatal("late state created")
		}
	}
	for _, state := range []tx.JobState{tx.Prepared, tx.AgentConfirmed, tx.SigningPending, tx.Signed, tx.SignatureUnknown, tx.RecoveryRequired} {
		j := base
		j.State = state
		if j.Validate() == nil {
			t.Fatal("missing plan/proof/attempt/result", state)
		}
	}
	for _, mutate := range []func(*tx.Job){func(j *tx.Job) { j.Version = 2 }, func(j *tx.Job) { j.UpdatedAt = j.UpdatedAt.Add(time.Second) }} {
		j := base
		mutate(&j)
		if j.ValidateCreate() == nil {
			t.Fatal("bad create metadata")
		}
	}
	j := stages(t)[1]
	j.Plan.Binding.KeyRef = "other"
	if j.Validate() != core.ErrScopeMismatch {
		t.Fatal("mismatched plan scope")
	}
	j = base
	j.Agent.Credential.Wallet.WalletID = "other"
	if j.Validate() != core.ErrScopeMismatch {
		t.Fatal("mismatched agent scope")
	}
}

// A transaction sequence is checked against the full aggregate, not just enums.
func FuzzTransactionJobTransitions(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3})
	f.Add([]byte{0, 1, 2, 4, 0, 1, 2, 3})
	f.Add([]byte{0, 1, 2, 5, 6})
	f.Add([]byte{7, 0, 1, 2})
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 512 {
			input = input[:512]
		}
		j := initial()
		choices := []tx.JobState{tx.Prepared, tx.AgentConfirmed, tx.SigningPending, tx.Signed, tx.SignatureUnknown, tx.RecoveryRequired, tx.Signed, tx.Cancelled, tx.Rejected, tx.Expired}
		for _, b := range input {
			state := choices[int(b)%len(choices)]
			kind := tx.Progress
			if b%10 == 6 {
				kind = tx.Reconcile
			}
			next := candidate(j, state, kind)
			if err := j.ValidateUpdate(j.Expected(), next, kind); err == nil {
				if j.State.Terminal() {
					t.Fatal("terminal reopened")
				}
				if j.Plan != (tx.PlanCommitment{}) && next.Plan != j.Plan {
					t.Fatal("plan changed")
				}
				if (j.State == tx.SignatureUnknown || j.State == tx.RecoveryRequired) && next.State == tx.SigningPending {
					t.Fatal("unknown resigned")
				}
				if next.Validate() != nil || next.Version != j.Version+1 {
					t.Fatal("invalid result")
				}
				j = next
			}
		}
	})
}
