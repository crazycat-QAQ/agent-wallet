//go:build linux || darwin

package keyruntime

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

type approvedFixtureSource struct {
	state signingmodel.ApprovedSigningState
}

func (s *approvedFixtureSource) Resolve(c context.Context, ref signingmodel.SigningReference) (signingmodel.ApprovedSigningState, error) {
	if ref.Wallet != s.state.Input.Root.Ref || ref.RequestID != s.state.Input.RequestID {
		return signingmodel.ApprovedSigningState{}, domaincore.ErrNotFound
	}
	return s.state, c.Err()
}
func (s *approvedFixtureSource) Current(c context.Context, state signingmodel.ApprovedSigningState) error {
	if state != s.state {
		return domaincore.ErrAuthorizationDenied
	}
	return c.Err()
}

type approvedFixtureGate struct {
	mu      sync.Mutex
	commit  signingmodel.SignatureGateCommit
	invalid bool
	calls   int
}

func (g *approvedFixtureGate) Commit(c context.Context, state signingmodel.ApprovedSigningState, attempt string) (signingmodel.SignatureGateCommit, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	if g.commit.SigningAttemptID != "" {
		return signingmodel.SignatureGateCommit{}, domaincore.ErrSigningUncertain
	}
	g.commit = signingmodel.SignatureGateCommit{Approved: state, SigningAttemptID: attempt, ExposureReceiptHash: [32]byte{41}, JournalHeadHash: [32]byte{42}, Version: 1, CommittedAt: time.Now().UTC()}
	return g.commit, c.Err()
}
func (g *approvedFixtureGate) Current(c context.Context, state signingmodel.ApprovedSigningState, commit signingmodel.SignatureGateCommit) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.invalid || g.commit != commit || g.commit.Approved != state {
		return domaincore.ErrAuthorizationDenied
	}
	return c.Err()
}

type approvedOpenObserver struct {
	inner walletports.LocalHDRootOpener
	calls int
	root  walletmodel.RootKeyHandle
	seed  secretmodel.SecretBytes
}

func (o *approvedOpenObserver) OpenRoot(c context.Context, b walletmodel.RootKeyBinding, i walletmodel.LocalHDRootIdentity, seed secretmodel.SecretBytes, g walletports.HDKeyGuard) (walletmodel.RootKeyHandle, error) {
	o.calls++
	o.seed = seed
	h, e := o.inner.OpenRoot(c, b, i, seed, g)
	o.root = h
	return h, e
}

type approvedFixtureSigner struct {
	calls           int
	entered, resume chan struct{}
	retained        signingmodel.Execution
	child           walletmodel.ChildKeyHandle
}

func (s *approvedFixtureSigner) SignApprovedPlan(c context.Context, root walletmodel.RootKeyHandle, e signingmodel.Execution) (signingmodel.SignatureResult, error) {
	s.calls++
	s.retained = e
	if err := e.Check(c); err != nil {
		return signingmodel.SignatureResult{}, err
	}
	input := e.Input()
	d := localhd.BIP32Deriver{}
	public, err := d.DerivePublic(c, root, input.DerivationPath)
	if err != nil {
		return signingmodel.SignatureResult{}, err
	}
	err = d.DerivePrivateHandle(c, root, input.DerivationPath, func(child walletmodel.ChildKeyHandle) error {
		s.child = child
		if s.entered != nil {
			close(s.entered)
			<-s.resume
		}
		return e.Check(c)
	})
	if err != nil {
		return signingmodel.SignatureResult{}, err
	}
	// Deliberate fixture marker: this test checks boundaries, not ECDSA algorithms.
	return signingmodel.SignatureResult{Input: input, Algorithm: signingmodel.AlgorithmECDSASecp256k1, PublicKey: public.PublicKey, Signature: [65]byte{7, 8, 9}}, nil
}

type signingCryptoFixture struct {
	runtime     *KeyRuntime
	source      *approvedFixtureSource
	request     signingmodel.LocalHDSigningRequest
	runtimePort signing.Runtime
	observer    *approvedOpenObserver
	gate        *approvedFixtureGate
	signer      *approvedFixtureSigner
	service     *signing.LocalHD
}

func newSigningCryptoFixture(t *testing.T, active bool, leaseDuration ...time.Duration) signingCryptoFixture {
	t.Helper()
	r, store, req, _ := deviceRuntimeFixture(t, true, domaincore.RoleLocal)
	ctx := context.Background()
	ilease, e := r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
	expect(t, e, nil)
	access, e := NewWalletCreationRuntime(r, r.identity.cipher)
	expect(t, e, nil)
	candidates, e := wallet.NewLocalHDCandidates(access, bip39mnemonic.Generator{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	candidate, e := candidates.ImportMnemonic(ctx, walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "signing-creation", Lease: ilease, Password: req.Password}, testSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
	expect(t, e, nil)
	if active {
		// Test-only simulation of later verified backup/activation. There is no
		// production activation helper, flag or capability installed by this fixture.
		for _, state := range []domaincore.WalletState{domaincore.WalletBackupReady, domaincore.WalletCommitting, domaincore.WalletActive} {
			expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
				w, e := tx.Wallets().Get(tx.Context(), candidate.Wallet.Ref)
				if e != nil {
					return e
				}
				previous := w.Version
				w.State = state
				w.Version++
				w.UpdatedAt = w.UpdatedAt.Add(time.Nanosecond)
				return tx.Wallets().CompareAndSet(tx.Context(), previous, w)
			}), nil)
		}
	}
	leasePolicy := secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed}}
	if len(leaseDuration) > 0 {
		leasePolicy.Duration = leaseDuration[0]
	}
	lease, e := r.WalletLocker().Unlock(ctx, candidate.Wallet.Ref, secretmodel.UnlockRequest{Password: req.Password, Policy: leasePolicy})
	expect(t, e, nil)
	path, e := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/0")
	expect(t, e, nil)
	input := signingmodel.ApprovedSigningInput{Root: candidate.Root.Creation.Binding, BackendID: walletmodel.LocalHDBackendID, RequestID: "signing-request", PlanHash: [32]byte{5}, SigningDigest: [32]byte{6}, DerivationPath: path, ChainID: "1", AuthorizationKind: signingmodel.AuthorizationAgent, RequestProofHash: [32]byte{7}, AuthorizationReceiptHash: [32]byte{8}, ReservationID: "signing-reservation"}
	state := signingmodel.ApprovedSigningState{Input: input, Root: candidate.Root, PolicyVersion: 1, AuthorizationVersion: 1, ReservationVersion: 1, ExpiresAt: time.Now().UTC().Add(time.Minute)}
	expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		state.Instance, e = tx.Instances().Get(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		state.Wallet, e = tx.Wallets().Get(tx.Context(), candidate.Wallet.Ref)
		return e
	}), nil)
	if !active {
		state.Wallet.State = domaincore.WalletActive
	} // A forged public claim must not activate the actual candidate.
	expect(t, state.Validate(), nil)
	observer := &approvedOpenObserver{inner: localhd.BIP32Deriver{}}
	runtime, e := NewSigningRuntime(r, r.identity.cipher, observer)
	expect(t, e, nil)
	source := &approvedFixtureSource{state: state.CanonicalTime()}
	gate := &approvedFixtureGate{}
	signer := &approvedFixtureSigner{}
	service, e := signing.NewLocalHD(source, gate, runtime, signer)
	expect(t, e, nil)
	return signingCryptoFixture{runtime: r, source: source, request: signingmodel.LocalHDSigningRequest{Input: input, Lease: lease, SigningAttemptID: "signing-attempt"}, runtimePort: runtime, observer: observer, gate: gate, signer: signer, service: service}
}

func TestApprovedSigningLeaseExpiryBeforeAndAfterGate(t *testing.T) {
	for _, afterGate := range []bool{false, true} {
		name := "before"
		if afterGate {
			name = "after"
		}
		t.Run(name, func(t *testing.T) {
			f := newSigningCryptoFixture(t, true, time.Second)
			entry, err := f.runtime.cache.current(walletScope(f.request.Lease.Ref))
			expect(t, err, nil)
			waitExpiry := func() {
				t.Helper()
				select {
				case <-entry.ctx.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("wallet lease did not expire")
				}
			}
			if !afterGate {
				waitExpiry()
				out, err := f.service.SignApprovedPlan(context.Background(), f.request)
				if err == nil || out != (signingmodel.SignatureResult{}) || f.gate.calls != 0 || f.observer.calls != 0 {
					t.Fatal("expired lease reached Gate or private key", err)
				}
				return
			}
			f.signer.entered = make(chan struct{})
			f.signer.resume = make(chan struct{})
			var resume sync.Once
			defer resume.Do(func() { close(f.signer.resume) })
			done := make(chan error, 1)
			go func() {
				out, err := f.service.SignApprovedPlan(context.Background(), f.request)
				if out != (signingmodel.SignatureResult{}) {
					done <- errors.New("expired lease released late signature")
					return
				}
				done <- err
			}()
			select {
			case <-f.signer.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("signer did not reach post-Gate boundary")
			}
			waitExpiry()
			resume.Do(func() { close(f.signer.resume) })
			expect(t, <-done, domaincore.ErrSigningUncertain)
			if f.gate.calls != 1 || f.gate.commit.SigningAttemptID == "" {
				t.Fatal("lease expiry erased committed risk")
			}
			awaitApprovedClear(t, f.observer.root.Cleared())
			awaitApprovedClear(t, f.signer.child.Cleared())
			awaitApprovedClear(t, f.observer.seed.Cleared())
		})
	}
}
func awaitApprovedClear(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("signing private state did not drain")
	}
}

func TestApprovedSigningUsesRealRuntimeOnlyAfterVerifiedGate(t *testing.T) {
	f := newSigningCryptoFixture(t, true)
	result, e := f.service.SignApprovedPlan(context.Background(), f.request)
	expect(t, e, nil)
	if result.ValidateFor(f.request.Input) != nil || f.gate.calls != 1 || f.observer.calls != 1 || f.signer.calls != 1 {
		t.Fatal("incorrect signing handoff")
	}
	awaitApprovedClear(t, f.observer.root.Cleared())
	awaitApprovedClear(t, f.observer.seed.Cleared())
	awaitApprovedClear(t, f.signer.child.Cleared())
	if f.signer.retained.Check(context.Background()) == nil {
		t.Fatal("execution outlived root")
	}
	f.runtime.cache.mu.Lock()
	borrows, work := f.runtime.cache.borrows, f.runtime.cache.inflight
	f.runtime.cache.mu.Unlock()
	if borrows != 0 || work != 0 {
		t.Fatal("signing retained runtime ownership")
	}
	again, e := f.service.SignApprovedPlan(context.Background(), f.request)
	if e != domaincore.ErrSigningUncertain || again != (signingmodel.SignatureResult{}) || f.signer.calls != 1 {
		t.Fatal("duplicate gate reentered private key")
	}
}

func TestApprovedSigningPreflightDoesNotDecryptOrCommitForBadRuntimeClaims(t *testing.T) {
	f := newSigningCryptoFixture(t, true)
	for _, mode := range []string{"token", "wallet-version", "instance-version", "root", "wdk-version"} {
		t.Run(mode, func(t *testing.T) {
			q := f.request
			state := f.source.state
			switch mode {
			case "token":
				q.Lease.Token[0] ^= 1
			case "wallet-version":
				state.Wallet.Version++
			case "instance-version":
				state.Instance.Version++
			case "root":
				state.Root.Root.ChainCode[0] ^= 1
			case "wdk-version":
				state.Root.DataKeyVersion++
			}
			if e := f.runtimePort.Check(context.Background(), q, state); e == nil {
				t.Fatal("mismatched runtime claim accepted")
			}
			if f.observer.calls != 0 || f.gate.calls != 0 {
				t.Fatal("preflight opened Seed or gate")
			}
		})
	}
	staged := newSigningCryptoFixture(t, false)
	r, e := staged.service.SignApprovedPlan(context.Background(), staged.request)
	if e == nil || r != (signingmodel.SignatureResult{}) || staged.gate.calls != 0 || staged.observer.calls != 0 {
		t.Fatal("public ACTIVE claim activated staged candidate")
	}
}

func TestApprovedSigningInFlightLockRevocationAndCloseDiscardLateResults(t *testing.T) {
	for _, mode := range []string{"lock", "close", "policy"} {
		t.Run(mode, func(t *testing.T) {
			f := newSigningCryptoFixture(t, true)
			f.signer.entered = make(chan struct{})
			f.signer.resume = make(chan struct{})
			done := make(chan error, 1)
			go func() {
				r, e := f.service.SignApprovedPlan(context.Background(), f.request)
				if r != (signingmodel.SignatureResult{}) {
					done <- errors.New("late result published")
					return
				}
				done <- e
			}()
			<-f.signer.entered
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			switch mode {
			case "lock":
				expect(t, f.runtime.WalletLocker().Lock(ctx, f.request.Input.Root.Ref), context.DeadlineExceeded)
			case "close":
				expect(t, f.runtime.Close(ctx), context.DeadlineExceeded)
			case "policy":
				f.gate.mu.Lock()
				f.gate.invalid = true
				f.gate.mu.Unlock()
			}
			select {
			case <-f.observer.root.Cleared():
				t.Fatal("root released before current call drained")
			default:
			}
			close(f.signer.resume)
			expect(t, <-done, domaincore.ErrSigningUncertain)
			awaitApprovedClear(t, f.observer.root.Cleared())
			awaitApprovedClear(t, f.signer.child.Cleared())
			awaitApprovedClear(t, f.observer.seed.Cleared())
			if f.gate.commit.SigningAttemptID == "" || f.gate.calls != 1 || f.signer.calls != 1 {
				t.Fatal("committed risk disappeared or private work retried")
			}
		})
	}
}
