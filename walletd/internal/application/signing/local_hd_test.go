package signing

import (
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type signingFixture struct {
	mu                                                                         sync.Mutex
	state                                                                      signingmodel.ApprovedSigningState
	request                                                                    signingmodel.LocalHDSigningRequest
	trace                                                                      []string
	sourceErr, currentErr, leaseErr, gateErr, gateCurrentErr, rootErr, signErr error
	mutateCommit                                                               func(*signingmodel.SignatureGateCommit)
	mutateResult                                                               func(*signingmodel.SignatureResult)
	panicAt                                                                    string
	skipPersist                                                                bool
	committed                                                                  map[string]signingmodel.SignatureGateCommit
	claimedReservation                                                         bool
	roots, signatures                                                          int
	execution                                                                  signingmodel.Execution
	afterSign                                                                  func()
}

func newSigningFixture(t *testing.T) *signingFixture {
	t.Helper()
	at := time.Now().UTC().Add(-time.Minute)
	path, e := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/5")
	if e != nil {
		t.Fatal(e)
	}
	ref := domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-A"}
	input := signingmodel.ApprovedSigningInput{Root: walletmodel.RootKeyBinding{Ref: ref, KeyRef: "root-A"}, BackendID: walletmodel.LocalHDBackendID, RequestID: "request-A", PlanHash: [32]byte{1}, SigningDigest: [32]byte{2}, DerivationPath: path, ChainID: "1", AuthorizationKind: signingmodel.AuthorizationAgent, RequestProofHash: [32]byte{3}, AuthorizationReceiptHash: [32]byte{4}, ReservationID: "reservation-A"}
	root := walletmodel.LocalHDRootRecord{Creation: walletmodel.LocalHDCreation{Binding: input.Root, CreationID: "creation-A", Kind: walletmodel.LocalHDImport, CreatedAt: at}, BackendID: walletmodel.LocalHDBackendID, Root: walletmodel.LocalHDRootIdentity{Curve: walletmodel.LocalHDCurve, PublicKey: [33]byte{2, 9}, ChainCode: [32]byte{8}}, Encoding: walletmodel.MnemonicFormat{Wordlist: walletmodel.BIP39EnglishWordlist, Version: walletmodel.BIP39EncodingV1}, DataKeyVersion: 1}
	state := signingmodel.ApprovedSigningState{Input: input, Instance: storagemodel.InstanceMetadata{ID: ref.InstanceID, NodeRole: domaincore.RoleLocal, Environment: "test", State: domaincore.InstanceInitialized, OwnerPublicKeyVersion: 1, RecordVersion: domaincore.RecordVersion{Version: 2, CreatedAt: at, UpdatedAt: at}}, Wallet: storagemodel.WalletMetadata{Ref: ref, Mode: domaincore.WalletLocalHD, State: domaincore.WalletActive, RecordVersion: domaincore.RecordVersion{Version: 5, CreatedAt: at, UpdatedAt: at}}, Root: root, PolicyVersion: 1, AuthorizationVersion: 2, ReservationVersion: 3, ExpiresAt: time.Now().UTC().Add(time.Minute)}
	if e := state.Validate(); e != nil {
		t.Fatal(e)
	}
	return &signingFixture{state: state, request: signingmodel.LocalHDSigningRequest{Input: input, Lease: secretmodel.WalletUnlockLease{Ref: ref, Token: [32]byte{7}}, SigningAttemptID: "attempt-A"}, committed: make(map[string]signingmodel.SignatureGateCommit)}
}
func (f *signingFixture) event(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, name)
	if f.panicAt == name {
		panic("PRIVATE-CANARY")
	}
}
func (f *signingFixture) Resolve(c context.Context, ref signingmodel.SigningReference) (signingmodel.ApprovedSigningState, error) {
	f.event("resolve")
	if ref != (signingmodel.SigningReference{Wallet: f.state.Input.Root.Ref, RequestID: f.state.Input.RequestID}) {
		return signingmodel.ApprovedSigningState{}, domaincore.ErrNotFound
	}
	return f.state, f.sourceErr
}
func (f *signingFixture) Current(c context.Context, s signingmodel.ApprovedSigningState) error {
	f.event("approval.current")
	return f.currentErr
}

// Separate wrapper types keep the two Current contracts distinct.
type fixtureGate struct{ f *signingFixture }

// Simulates a trusted gate read that spans the authorization deadline. The
// injected clock avoids depending on timer scheduling or sleeping in the test.
type expiryDuringCurrentGate struct {
	fixtureGate
	after func()
}

func (g expiryDuringCurrentGate) Current(ctx context.Context, state signingmodel.ApprovedSigningState, commit signingmodel.SignatureGateCommit) error {
	if err := g.fixtureGate.Current(ctx, state, commit); err != nil {
		return err
	}
	g.after()
	return nil
}

func TestExecutionRejectsExpiryWhileReadingCurrentGate(t *testing.T) {
	f := newSigningFixture(t)
	gate := fixtureGate{f}
	commit, err := gate.Commit(context.Background(), f.state, f.request.SigningAttemptID)
	if err != nil {
		t.Fatal(err)
	}
	now := commit.CommittedAt
	e := newExecution(context.Background(), expiryDuringCurrentGate{gate, func() { now = f.state.ExpiresAt }}, f.state, commit, func() time.Time { return now })
	defer e.close()
	if err := e.Check(context.Background()); err == nil {
		t.Fatal("gate read crossed expiry and still authorized private work")
	}
	if len(f.committed) != 1 || !f.claimedReservation {
		t.Fatal("expiry erased an already committed risk")
	}
}

func FuzzExecutionDeadlineAcrossGateRead(f *testing.F) {
	for _, offset := range []int64{-1000, -1, 0, 1, 1000} {
		f.Add(offset)
	}
	f.Fuzz(func(t *testing.T, offset int64) {
		// Bound public clock movement; cover both sides and the exact deadline.
		offset %= 60000
		fixture := newSigningFixture(t)
		gate := fixtureGate{fixture}
		commit, err := gate.Commit(context.Background(), fixture.state, fixture.request.SigningAttemptID)
		if err != nil {
			t.Fatal(err)
		}
		now := fixture.state.ExpiresAt.Add(-time.Second)
		exec := newExecution(context.Background(), expiryDuringCurrentGate{gate, func() { now = fixture.state.ExpiresAt.Add(time.Duration(offset) * time.Millisecond) }}, fixture.state, commit, func() time.Time { return now })
		defer exec.close()
		err = exec.Check(context.Background())
		wantValid := now.Before(fixture.state.ExpiresAt) && !now.Before(commit.CommittedAt)
		if (err == nil) != wantValid {
			t.Fatal("deadline crossing accepted incorrectly", offset, err)
		}
		if len(fixture.committed) != 1 {
			t.Fatal("clock movement erased risk")
		}
	})
}

func (g fixtureGate) Commit(c context.Context, s signingmodel.ApprovedSigningState, id string) (signingmodel.SignatureGateCommit, error) {
	f := g.f
	f.event("gate.commit")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gateErr != nil {
		return signingmodel.SignatureGateCommit{}, f.gateErr
	}
	if _, ok := f.committed[id]; ok || f.claimedReservation {
		return signingmodel.SignatureGateCommit{}, domaincore.ErrSigningUncertain
	}
	commit := signingmodel.SignatureGateCommit{Approved: s, SigningAttemptID: id, ExposureReceiptHash: [32]byte{21}, JournalHeadHash: [32]byte{22}, Version: 1, CommittedAt: time.Now().UTC()}
	if !f.skipPersist {
		f.committed[id] = commit
		f.claimedReservation = true
	}
	if f.mutateCommit != nil {
		f.mutateCommit(&commit)
	}
	return commit, nil
}
func (g fixtureGate) Current(c context.Context, s signingmodel.ApprovedSigningState, commit signingmodel.SignatureGateCommit) error {
	f := g.f
	f.event("gate.current")
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := c.Err(); e != nil {
		return e
	}
	if f.gateCurrentErr != nil {
		return f.gateCurrentErr
	}
	saved, ok := f.committed[commit.SigningAttemptID]
	if !ok || saved != commit || saved.Approved != s {
		return domaincore.ErrCommitUnknown
	}
	return nil
}

type fixtureRuntime struct{ f *signingFixture }

func (r fixtureRuntime) Check(c context.Context, q signingmodel.LocalHDSigningRequest, s signingmodel.ApprovedSigningState) error {
	r.f.event("lease")
	if q.Lease != r.f.request.Lease {
		return domaincore.ErrInvalidLease
	}
	return r.f.leaseErr
}
func (r fixtureRuntime) WithRoot(c context.Context, q signingmodel.LocalHDSigningRequest, s signingmodel.ApprovedSigningState, use func(walletmodel.RootKeyHandle) error) error {
	f := r.f
	f.event("root.open")
	f.mu.Lock()
	f.roots++
	f.mu.Unlock()
	if f.rootErr != nil {
		return f.rootErr
	}
	return use(&fixtureRoot{binding: q.Input.Root})
}

type fixtureRoot struct {
	walletmodel.RootKeyHandle
	binding walletmodel.RootKeyBinding
}

func (r *fixtureRoot) RootBinding() walletmodel.RootKeyBinding { return r.binding }

type fixtureSigner struct{ f *signingFixture }

func (s fixtureSigner) SignApprovedPlan(c context.Context, root walletmodel.RootKeyHandle, e signingmodel.Execution) (signingmodel.SignatureResult, error) {
	f := s.f
	f.event("signer")
	f.mu.Lock()
	f.signatures++
	f.execution = e
	f.mu.Unlock()
	if err := e.Check(c); err != nil {
		return signingmodel.SignatureResult{}, err
	}
	result := signingmodel.SignatureResult{Input: e.Input(), Algorithm: signingmodel.AlgorithmECDSASecp256k1, PublicKey: [33]byte{2, 9}, Signature: [65]byte{1, 2, 3}}
	if f.mutateResult != nil {
		f.mutateResult(&result)
	}
	if f.afterSign != nil {
		f.afterSign()
	}
	return result, f.signErr // This marker is NOT a cryptographic ECDSA signature.
}
func (f *signingFixture) service(t *testing.T) *LocalHD {
	t.Helper()
	s, e := NewLocalHD(f, fixtureGate{f}, fixtureRuntime{f}, fixtureSigner{f})
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func requireRejected(t *testing.T, result signingmodel.SignatureResult, err error) {
	t.Helper()
	if err == nil || result != (signingmodel.SignatureResult{}) || strings.Contains(err.Error(), "PRIVATE-CANARY") {
		t.Fatal("failure released a result or raw error", err)
	}
}

func TestApprovedSigningOrderAndScopedExecution(t *testing.T) {
	f := newSigningFixture(t)
	result, e := f.service(t).SignApprovedPlan(context.Background(), f.request)
	if e != nil || result.ValidateFor(f.request.Input) != nil {
		t.Fatal(e)
	}
	positions := map[string]int{}
	for i, name := range f.trace {
		if _, ok := positions[name]; !ok {
			positions[name] = i
		}
	}
	if !(positions["resolve"] < positions["lease"] && positions["lease"] < positions["approval.current"] && positions["approval.current"] < positions["gate.commit"] && positions["gate.commit"] < positions["gate.current"] && positions["gate.current"] < positions["root.open"] && positions["root.open"] < positions["signer"]) {
		t.Fatal("unsafe signing order", f.trace)
	}
	if f.roots != 1 || f.signatures != 1 {
		t.Fatal("extra private operation")
	}
	saved := f.execution
	copy := saved
	if saved.Check(context.Background()) == nil || copy.Check(context.Background()) == nil {
		t.Fatal("execution outlived its call")
	}
	if _, e := json.Marshal(struct{ Execution any }{saved}); !errors.Is(e, domaincore.ErrSecretEncoding) {
		t.Fatal("execution serialized", e)
	}
	var out strings.Builder
	if e := gob.NewEncoder(&out).Encode(saved); e == nil {
		t.Fatal("execution gob encoded")
	}
	if text := fmt.Sprintf("%#v", saved); text != "[REDACTED SIGNING EXECUTION]" {
		t.Fatal("execution formatting exposed state")
	}
}

func TestApprovedSigningRejectsEveryClaimedBindingBeforeGate(t *testing.T) {
	changes := map[string]func(*signingmodel.LocalHDSigningRequest){
		"instance": func(q *signingmodel.LocalHDSigningRequest) {
			q.Input.Root.Ref.InstanceID = "other"
			q.Lease.Ref = q.Input.Root.Ref
		},
		"wallet": func(q *signingmodel.LocalHDSigningRequest) {
			q.Input.Root.Ref.WalletID = "other"
			q.Lease.Ref = q.Input.Root.Ref
		},
		"key":     func(q *signingmodel.LocalHDSigningRequest) { q.Input.Root.KeyRef = "other" },
		"backend": func(q *signingmodel.LocalHDSigningRequest) { q.Input.BackendID = "mpc/taurus-cmp/v1" },
		"request": func(q *signingmodel.LocalHDSigningRequest) { q.Input.RequestID = "other" },
		"plan":    func(q *signingmodel.LocalHDSigningRequest) { q.Input.PlanHash[0] ^= 1 },
		"digest":  func(q *signingmodel.LocalHDSigningRequest) { q.Input.SigningDigest[0] ^= 1 },
		"chain":   func(q *signingmodel.LocalHDSigningRequest) { q.Input.ChainID = "137" },
		"path": func(q *signingmodel.LocalHDSigningRequest) {
			q.Input.DerivationPath, _ = walletmodel.ParseDerivationPath("m/44'/60'/0'/0/6")
		},
		"kind": func(q *signingmodel.LocalHDSigningRequest) {
			q.Input.AuthorizationKind = signingmodel.AuthorizationOwnerRecovery
		},
		"proof":       func(q *signingmodel.LocalHDSigningRequest) { q.Input.RequestProofHash[0] ^= 1 },
		"receipt":     func(q *signingmodel.LocalHDSigningRequest) { q.Input.AuthorizationReceiptHash[0] ^= 1 },
		"reservation": func(q *signingmodel.LocalHDSigningRequest) { q.Input.ReservationID = "other" },
		"config":      func(q *signingmodel.LocalHDSigningRequest) { q.Input.ActiveConfigID = "fake-config" },
		"lease":       func(q *signingmodel.LocalHDSigningRequest) { q.Lease.Token[0] ^= 1 },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newSigningFixture(t)
			q := f.request
			change(&q)
			r, e := f.service(t).SignApprovedPlan(context.Background(), q)
			requireRejected(t, r, e)
			if f.roots != 0 || f.signatures != 0 || len(f.committed) != 0 {
				t.Fatal("mismatch reached gate/private state")
			}
		})
	}
}

func TestApprovedSigningRequiresLiveCompleteApproval(t *testing.T) {
	for _, mode := range []string{"source", "current", "lease", "expired", "staged", "policy-version", "authorization-version", "reservation-version", "wrong-root", "role"} {
		t.Run(mode, func(t *testing.T) {
			f := newSigningFixture(t)
			switch mode {
			case "source":
				f.sourceErr = errors.New("PRIVATE-CANARY")
			case "current":
				f.currentErr = domaincore.ErrAuthorizationDenied
			case "lease":
				f.leaseErr = domaincore.ErrInvalidLease
			case "expired":
				f.state.ExpiresAt = time.Now().Add(-time.Second)
			case "staged":
				f.state.Wallet.State = domaincore.WalletMaterialStaged
			case "policy-version":
				f.state.PolicyVersion = 0
			case "authorization-version":
				f.state.AuthorizationVersion = 0
			case "reservation-version":
				f.state.ReservationVersion = 0
			case "wrong-root":
				f.state.Root.Creation.Binding.KeyRef = "other"
			case "role":
				f.state.Instance.NodeRole = domaincore.RolePolicy
			}
			r, e := f.service(t).SignApprovedPlan(context.Background(), f.request)
			requireRejected(t, r, e)
			if f.roots != 0 || f.signatures != 0 || len(f.committed) != 0 {
				t.Fatal("invalid authority reached private work")
			}
		})
	}
}

func TestApprovedSigningGateMustBeCommittedAndExact(t *testing.T) {
	for _, mode := range []string{"known-failure", "unknown", "existing", "unpersisted", "current", "attempt", "plan", "proof", "receipt", "reservation", "policy", "root", "exposure", "journal", "future"} {
		t.Run(mode, func(t *testing.T) {
			f := newSigningFixture(t)
			switch mode {
			case "known-failure":
				f.gateErr = domaincore.ErrAuthorizationDenied
			case "unknown":
				f.gateErr = domaincore.ErrCommitUnknown
			case "existing":
				f.gateErr = domaincore.ErrAlreadyExists
			case "unpersisted":
				f.skipPersist = true
			case "current":
				f.gateCurrentErr = domaincore.ErrAuthorizationDenied
			default:
				f.mutateCommit = func(g *signingmodel.SignatureGateCommit) {
					switch mode {
					case "attempt":
						g.SigningAttemptID = "other"
					case "plan":
						g.Approved.Input.PlanHash[0] ^= 1
					case "proof":
						g.Approved.Input.RequestProofHash[0] ^= 1
					case "receipt":
						g.Approved.Input.AuthorizationReceiptHash[0] ^= 1
					case "reservation":
						g.Approved.Input.ReservationID = "other"
					case "policy":
						g.Approved.PolicyVersion++
					case "root":
						g.Approved.Root.Root.ChainCode[0] ^= 1
					case "exposure":
						g.ExposureReceiptHash = [32]byte{}
					case "journal":
						g.JournalHeadHash = [32]byte{}
					case "future":
						g.CommittedAt = time.Now().Add(time.Hour)
					}
				}
			}
			r, e := f.service(t).SignApprovedPlan(context.Background(), f.request)
			requireRejected(t, r, e)
			if mode == "known-failure" {
				if e != domaincore.ErrAuthorizationDenied {
					t.Fatal(e)
				}
			} else if e != domaincore.ErrSigningUncertain {
				t.Fatal("gate uncertainty lost", e)
			}
			if f.roots != 0 || f.signatures != 0 {
				t.Fatal("unverified gate reached private key")
			}
		})
	}
}

func TestApprovedSigningPostGateFailuresStayUncertainAndDoNotRetry(t *testing.T) {
	for _, mode := range []string{"root", "signer", "result", "late-revoke", "late-cancel", "panic-gate", "panic-root", "panic-signer"} {
		t.Run(mode, func(t *testing.T) {
			f := newSigningFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "root":
				f.rootErr = domaincore.ErrInvalidLease
			case "signer":
				f.signErr = errors.New("PRIVATE-CANARY")
			case "result":
				f.mutateResult = func(r *signingmodel.SignatureResult) { r.Input.SigningDigest[0] ^= 1 }
			case "late-revoke":
				f.afterSign = func() { f.gateCurrentErr = domaincore.ErrAuthorizationDenied }
			case "late-cancel":
				f.afterSign = cancel
			case "panic-gate":
				f.panicAt = "gate.commit"
			case "panic-root":
				f.panicAt = "root.open"
			case "panic-signer":
				f.panicAt = "signer"
			}
			r, e := f.service(t).SignApprovedPlan(ctx, f.request)
			requireRejected(t, r, e)
			if e != domaincore.ErrSigningUncertain {
				t.Fatal("post-gate error allows optimistic retry", e)
			}
			commits := 0
			for _, name := range f.trace {
				if name == "gate.commit" {
					commits++
				}
			}
			if commits != 1 || f.signatures > 1 {
				t.Fatal("automatic signing retry")
			}
			if mode != "panic-gate" && len(f.committed) != 1 {
				t.Fatal("exposure evidence was released on failure")
			}
			if f.execution != nil && f.execution.Check(context.Background()) == nil {
				t.Fatal("failed execution remains usable")
			}
		})
	}
}

func TestApprovedSigningDuplicateAttemptAndReservationCannotResign(t *testing.T) {
	f := newSigningFixture(t)
	s := f.service(t)
	if _, e := s.SignApprovedPlan(context.Background(), f.request); e != nil {
		t.Fatal(e)
	}
	for _, attempt := range []string{f.request.SigningAttemptID, "attempt-B"} {
		q := f.request
		q.SigningAttemptID = attempt
		r, e := s.SignApprovedPlan(context.Background(), q)
		requireRejected(t, r, e)
		if e != domaincore.ErrSigningUncertain {
			t.Fatal(e)
		}
	}
	if f.signatures != 1 {
		t.Fatal("duplicate gate caused another private operation")
	}
}

func TestProductionSigningRemainsUnavailable(t *testing.T) {
	f := newSigningFixture(t)
	s, e := NewUnavailableLocalHD(fixtureRuntime{f})
	if e != nil {
		t.Fatal(e)
	}
	r, e := s.SignApprovedPlan(context.Background(), f.request)
	requireRejected(t, r, e)
	if e != domaincore.ErrSigningUnavailable || len(f.trace) != 0 {
		t.Fatal("production touched private state")
	}
	var zero LocalHD
	r, e = zero.SignApprovedPlan(context.Background(), f.request)
	requireRejected(t, r, e)
	if _, e = NewLocalHD(nil, fixtureGate{f}, fixtureRuntime{f}, fixtureSigner{f}); e != domaincore.ErrInvalidArgument {
		t.Fatal("missing source accepted")
	}
}

func TestApprovedExecutionRejectsMutationExpiryAndUnavailableContext(t *testing.T) {
	f := newSigningFixture(t)
	f.afterSign = func() {
		e := f.execution
		input := e.Input()
		input.PlanHash[0] ^= 1
		commit := e.GateCommit()
		commit.ExposureReceiptHash[0] ^= 1
		if e.Input() != f.request.Input || e.GateCommit().ExposureReceiptHash == commit.ExposureReceiptHash {
			t.Fatal("fact getter aliases execution state")
		}
	}
	if _, e := f.service(t).SignApprovedPlan(context.Background(), f.request); e != nil {
		t.Fatal(e)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	f = newSigningFixture(t)
	r, e := f.service(t).SignApprovedPlan(canceled, f.request)
	requireRejected(t, r, e)
	if len(f.trace) != 0 {
		t.Fatal("canceled request touched dependencies")
	}
	f = newSigningFixture(t)
	f.panicAt = "resolve"
	r, e = f.service(t).SignApprovedPlan(context.Background(), f.request)
	requireRejected(t, r, e)
	if e != domaincore.ErrSigningUnavailable {
		t.Fatal(e)
	}
	f = newSigningFixture(t)
	f.state.ExpiresAt = time.Now().UTC().Add(30 * time.Millisecond)
	f.afterSign = func() { <-f.execution.Context().Done() }
	r, e = f.service(t).SignApprovedPlan(context.Background(), f.request)
	requireRejected(t, r, e)
	if e != domaincore.ErrSigningUncertain {
		t.Fatal("expired approval released a signature")
	}
}

func TestApprovedSigningOnlyOneConcurrentGateCanIssueExecution(t *testing.T) {
	f := newSigningFixture(t)
	s := f.service(t)
	results := make(chan error, 2)
	for range 2 {
		go func() { _, e := s.SignApprovedPlan(context.Background(), f.request); results <- e }()
	}
	first, second := <-results, <-results
	successes := 0
	for _, e := range []error{first, second} {
		if e == nil {
			successes++
		} else if e != domaincore.ErrSigningUncertain {
			t.Fatal(e)
		}
	}
	if successes != 1 || f.signatures != 1 || len(f.committed) != 1 {
		t.Fatal("concurrent request signed twice")
	}
}

func FuzzApprovedSigningBindingMismatch(f *testing.F) {
	f.Add([]byte{0, 0, 1})
	f.Add([]byte{3, 31, 255})
	f.Add([]byte{4, 1, 8})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) < 3 || len(raw) > 64 {
			return
		}
		fixture := newSigningFixture(t)
		q := fixture.request
		index := int(raw[1] % 32)
		delta := raw[2]
		if delta == 0 {
			delta = 1
		}
		switch raw[0] % 7 {
		case 0:
			q.Input.PlanHash[index] ^= delta
		case 1:
			q.Input.SigningDigest[index] ^= delta
		case 2:
			q.Input.RequestProofHash[index] ^= delta
		case 3:
			q.Input.AuthorizationReceiptHash[index] ^= delta
		case 4:
			q.Input.ChainID = "137"
		case 5:
			q.Input.Root.KeyRef = "other-key"
		case 6:
			q.Input.ReservationID = "other-reservation"
		}
		result, e := fixture.service(t).SignApprovedPlan(context.Background(), q)
		requireRejected(t, result, e)
		if fixture.roots != 0 || fixture.signatures != 0 || len(fixture.committed) != 0 {
			t.Fatal("mutated commitment reached gate/private work")
		}
	})
}

type blockedGateRead struct {
	fixtureGate
	entered chan struct{}
}

func (g blockedGateRead) Current(ctx context.Context, _ signingmodel.ApprovedSigningState, _ signingmodel.SignatureGateCommit) error {
	close(g.entered)
	<-ctx.Done()
	return ctx.Err()
}
func TestExecutionCloseCancelsAnAlreadyRunningGateRead(t *testing.T) {
	f := newSigningFixture(t)
	base := fixtureGate{f}
	commit, e := base.Commit(context.Background(), f.state, "attempt-A")
	if e != nil {
		t.Fatal(e)
	}
	gate := blockedGateRead{fixtureGate: base, entered: make(chan struct{})}
	execution := newExecution(context.Background(), gate, f.state, commit, time.Now)
	defer execution.close()
	done := make(chan error, 1)
	go func() { done <- execution.Check(context.Background()) }()
	<-gate.entered
	execution.close()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("closed execution returned a valid gate")
		}
	case <-time.After(time.Second):
		t.Fatal("closed execution left its gate read running")
	}
}

type incorrectRootProvider struct {
	fixtureRuntime
	repeat bool
}

func (r incorrectRootProvider) WithRoot(c context.Context, q signingmodel.LocalHDSigningRequest, s signingmodel.ApprovedSigningState, use func(walletmodel.RootKeyHandle) error) error {
	if r.repeat {
		_ = use(&fixtureRoot{binding: q.Input.Root})
		_ = use(&fixtureRoot{binding: q.Input.Root})
	}
	return nil // Simulates a broken provider omitting/duplicating a callback.
}
func TestOneGateCannotSucceedWithoutRootOrExecuteAlgorithmTwice(t *testing.T) {
	for _, repeat := range []bool{false, true} {
		f := newSigningFixture(t)
		s, e := NewLocalHD(f, fixtureGate{f}, incorrectRootProvider{fixtureRuntime: fixtureRuntime{f}, repeat: repeat}, fixtureSigner{f})
		if e != nil {
			t.Fatal(e)
		}
		result, e := s.SignApprovedPlan(context.Background(), f.request)
		requireRejected(t, result, e)
		if e != domaincore.ErrSigningUncertain || f.signatures > 1 || !repeat && f.signatures != 0 {
			t.Fatal("broken runtime caused false success or a second signature")
		}
	}
}
