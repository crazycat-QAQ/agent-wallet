//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	jobmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

type prepareFixture struct {
	s        *Store
	opts     Options
	source   address.Record
	agent    identity.AgentCredential
	private  ed25519.PrivateKey
	codec    *canonical.Codec
	intents  *canonical.EVMIntentCodec
	plans    *canonical.EVMPlanCodec
	rpc      *nonceRPC
	service  *app.EVMPreparer
	deps     app.EVMPrepareDependencies
	sequence uint64
}

func prepareAddress(t *testing.T, s *Store) address.Record {
	root := addressParents(t, s, "prepare-wallet")
	v := addressFixture(root, "prepare-address", 0)
	pub, e := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	checkError(t, e, nil)
	copy(v.PublicKey[:], pub)
	v.NormalizedAddress = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
	checkError(t, s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		c, e := tx.Addresses().Cursor(tx.Context(), v.Scope)
		if e != nil {
			return e
		}
		if e = tx.Addresses().Create(tx.Context(), c, v); e != nil {
			return e
		}
		w, e := tx.Wallets().Get(tx.Context(), v.Ref.Wallet)
		if e != nil {
			return e
		}
		for _, state := range []core.WalletState{core.WalletBackupReady, core.WalletCommitting, core.WalletActive} {
			version := w.Version
			w.State = state
			w.RecordVersion = bump(w.RecordVersion)
			if e = tx.Wallets().CompareAndSet(tx.Context(), version, w); e != nil {
				return e
			}
		}
		return nil
	}), nil)
	return v
}
func newPrepareFixture(t *testing.T) *prepareFixture {
	return newPrepareFixtureWithScopes(t, []string{"transaction.prepare"})
}
func newPrepareFixtureWithScopes(t *testing.T, scopes []string) *prepareFixture {
	t.Helper()
	opts := storeOptions(t)
	s := openStore(t, opts)
	initializeRepo(t, s, core.RoleLocal)
	a := prepareAddress(t, s)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, 32))
	t.Cleanup(func() { clear(key) })
	public := identity.IdentityPublicKey(key[32:])
	agent := identity.AgentCredential{Ref: identity.AgentCredentialRef{Wallet: a.Ref.Wallet, AgentID: "prepare-agent", CredentialVersion: 1}, BindingVersion: 1, Key: identity.CredentialKey{PublicKey: public, KeyID: identity.IdentityKeyID(public)}, Status: identity.CredentialActive, Scopes: scopes, RecordVersion: repoVersion()}
	checkError(t, s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { return tx.Identity().CreateAgent(tx.Context(), agent) }), nil)
	codec, e := canonical.New()
	checkError(t, e, nil)
	ic, e := canonical.NewEVMIntentCodec()
	checkError(t, e, nil)
	pc, e := canonical.NewEVMPlanCodec()
	checkError(t, e, nil)
	signatures, e := identityadapter.New(codec)
	checkError(t, e, nil)
	optsAuth := auth.AuthenticationOptions{InstanceID: a.Ref.Wallet.InstanceID, NodeRole: core.RoleLocal}
	authenticate, e := auth.NewAuthenticators(s, codec, signatures, optsAuth)
	checkError(t, e, nil)
	authorize, e := auth.NewAPIAuthorizer(s, optsAuth)
	checkError(t, e, nil)
	replay, e := auth.NewReplayGuard(s, optsAuth)
	checkError(t, e, nil)
	gas, _ := evm.NewGasLimit(2000000)
	fee, _ := evm.ParseUint256("10")
	tip, _ := evm.ParseUint256("1")
	fees := evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	rpc := &nonceRPC{selection: a.Scope.Selection, confirmed: 7, pending: 7}
	deps := app.EVMPrepareDependencies{Store: s, Authenticate: authenticate, Authorize: authorize, Replay: replay, RPC: rpc, Intents: ic, Plans: pc, Native: chainadapter.NativeTransferCodec{}, ERC20: chainadapter.ERC20TransferCodec{}, Contract: chainadapter.TrustedContractCallCodec{}, Signatures: signatures, Capabilities: localhd.KeyCapabilities(), Fees: evm.PrepareFeeSchedule{Native: fees, ERC20: fees, Contract: fees}, MaxOutstanding: 100, Now: func() time.Time { return time.Now().UTC() }}
	service, e := app.NewEVMPreparer(deps)
	checkError(t, e, nil)
	return &prepareFixture{s: s, opts: opts, source: a, agent: agent, private: key, codec: codec, intents: ic, plans: pc, rpc: rpc, service: service, deps: deps}
}
func (f *prepareFixture) intent(t *testing.T, kind evm.OperationKind, size int) evm.TransactionIntent {
	t.Helper()
	scope := evm.IntentScope{Selection: f.source.Scope.Selection, From: f.source.Ref}
	fees := f.deps.Fees.Native
	amount, _ := evm.ParseUint256("100")
	to := evm.NewAddress([20]byte{2})
	switch kind {
	case evm.NativeTransfer:
		v, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: scope, To: to, Amount: amount, Fees: fees})
		checkError(t, e, nil)
		out, e := evm.NativeIntent(v)
		checkError(t, e, nil)
		return out
	case evm.ERC20Transfer:
		v, e := evm.NewERC20TransferIntent(evm.ERC20TransferFields{Scope: scope, TokenContract: evm.NewAddress([20]byte{3}), To: to, Amount: amount, Fees: fees})
		checkError(t, e, nil)
		out, e := evm.TokenIntent(v)
		checkError(t, e, nil)
		return out
	default:
		data, e := evm.NewCalldata(bytes.Repeat([]byte{0xab}, size))
		checkError(t, e, nil)
		v, e := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: scope, ContractAddress: to, NativeValue: amount, Calldata: data, Fees: fees})
		checkError(t, e, nil)
		out, e := evm.ContractIntent(v)
		checkError(t, e, nil)
		return out
	}
}
func (f *prepareFixture) request(t *testing.T, intent evm.TransactionIntent, idem string) app.PrepareRequest {
	t.Helper()
	f.sequence++
	hash, e := f.intents.HashIntent(intent)
	checkError(t, e, nil)
	now := time.Now().UTC()
	proof := identity.SignedAgentRequest{Message: identity.AgentRequest{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainAgentRequest, Environment: "test", Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: f.source.Ref.Wallet.InstanceID, WalletID: f.source.Ref.Wallet.WalletID}, Algorithm: identity.AlgorithmEd25519, KeyID: f.agent.Key.KeyID, CredentialVersion: 1, BodyType: evm.PrepareBodyType, BodyHash: hash}, AgentID: f.agent.Ref.AgentID, Request: identity.RequestBinding{RequestID: "client-" + idem, IdempotencyKey: idem}, Replay: identity.SessionReplay{MessageID: fmt.Sprintf("message-%d", f.sequence), SessionID: "prepare-session", Sequence: f.sequence, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(10 * time.Minute).UnixMilli())}}}
	h, e := f.codec.HashAgentRequest(proof.Message)
	checkError(t, e, nil)
	proof.Signature = identity.MessageSignature(ed25519.Sign(f.private, h[:]))
	return app.PrepareRequest{Intent: intent, Proof: proof}
}
func countPrepared(t *testing.T, s *Store, want int) {
	t.Helper()
	for _, table := range []string{"transaction_jobs_v2", "transaction_plans_v2", "transaction_events_v2", "nonce_allocations", "authenticated_operation_records", "authenticated_idempotency_records", "replay_records"} {
		var n int
		e := s.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n)
		checkError(t, e, nil)
		if n != want {
			t.Fatalf("%s count %d want %d", table, n, want)
		}
	}
}

func TestPrepareThreeOperationsAtomicPlanAndReplay(t *testing.T) {
	f := newPrepareFixture(t)
	for i, kind := range []evm.OperationKind{evm.NativeTransfer, evm.ERC20Transfer, evm.TrustedContractCall} {
		q := f.request(t, f.intent(t, kind, 4), fmt.Sprintf("operation-%d", i))
		r, e := f.service.Prepare(context.Background(), q)
		checkError(t, e, nil)
		n, _ := r.Plan.Parameters().Nonce.Uint64()
		if n != 7+uint64(i) || r.Job.State != jobmodel.Prepared || r.Job.PlanState != jobmodel.PlanPrepared || r.Job.Version != 2 || r.Job.Ref.RequestID == q.Proof.Message.Request.RequestID {
			t.Fatal("wrong job/nonce/server identity")
		}
		original, e := f.plans.EncodePlan(r.Plan)
		checkError(t, e, nil)
		hash, e := f.plans.HashPlan(r.Plan)
		checkError(t, e, nil)
		if hash != r.Job.Plan.Hash || hash != r.Event.PlanHash {
			t.Fatal("plan/event commitment")
		}
		calls := f.rpc.calls
		f.rpc.failure = evm.ErrRPCUnavailable
		again, e := f.service.Prepare(context.Background(), q)
		checkError(t, e, nil)
		saved, e := f.plans.EncodePlan(again.Plan)
		checkError(t, e, nil)
		if !bytes.Equal(saved, original) || again.Job != r.Job || again.Event != r.Event || f.rpc.calls != calls {
			t.Fatal("retry regenerated plan/nonce or did RPC")
		}
		f.rpc.failure = nil
	}
	countPrepared(t, f.s, 3)
}
func TestPrepareMaximumCalldataAndFreshProofRetry(t *testing.T) {
	f := newPrepareFixture(t)
	intent := f.intent(t, evm.TrustedContractCall, evm.MaxCalldataBytes)
	q := f.request(t, intent, "max-call")
	r, e := f.service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	if r.Plan.Data().Len() != evm.MaxCalldataBytes {
		t.Fatal("data truncated")
	}
	var result []byte
	checkError(t, f.s.db.QueryRow("SELECT result FROM authenticated_operation_records").Scan(&result), nil)
	if len(result) > 4096 {
		t.Fatal("operation result copied full calldata")
	}
	calls := f.rpc.calls
	q2 := f.request(t, intent, "max-call")
	r2, e := f.service.Prepare(context.Background(), q2)
	checkError(t, e, nil)
	if r2.Job != r.Job || f.rpc.calls != calls {
		t.Fatal("fresh proof consumed a new nonce")
	}
	var events, leases, replays int
	checkError(t, f.s.db.QueryRow("SELECT count(*) FROM transaction_events_v2").Scan(&events), nil)
	checkError(t, f.s.db.QueryRow("SELECT count(*) FROM nonce_allocations").Scan(&leases), nil)
	checkError(t, f.s.db.QueryRow("SELECT count(*) FROM replay_records").Scan(&replays), nil)
	if events != 1 || leases != 1 || replays != 2 {
		t.Fatal("fresh replay association", events, leases, replays)
	}
}
func TestPrepareRejectsBodyTamperingScopesAndIdempotencyConflict(t *testing.T) {
	f := newPrepareFixture(t)
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "reject")
	bad := q
	bad.Intent = f.intent(t, evm.ERC20Transfer, 0)
	out, e := f.service.Prepare(context.Background(), bad)
	checkError(t, e, core.ErrAuthenticationFailed)
	if out.Job != (jobmodel.Job{}) {
		t.Fatal("partial invalid response")
	}
	bad = q
	bad.Proof.Signature[0] ^= 1
	_, e = f.service.Prepare(context.Background(), bad)
	checkError(t, e, core.ErrAuthenticationFailed)
	countPrepared(t, f.s, 0)
	_, e = f.service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	conflict := f.request(t, f.intent(t, evm.ERC20Transfer, 0), "reject")
	_, e = f.service.Prepare(context.Background(), conflict)
	checkError(t, e, core.ErrIdempotencyConflict)
	// Same request identity, fresh proof with missing API scope cannot retrieve it.
	checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		a, e := tx.Identity().GetAgent(tx.Context(), f.agent.Ref)
		if e != nil {
			return e
		}
		old := a.Version
		a.Status = identity.CredentialSuspended
		a.RecordVersion = bump(a.RecordVersion)
		return tx.Identity().CompareAndSetAgent(tx.Context(), old, a)
	}), nil)
	_, e = f.service.Prepare(context.Background(), q)
	checkError(t, e, core.ErrAuthenticationFailed)
}
func TestPrepareFaultsRollbackNoncePlanEventAndReplay(t *testing.T) {
	for _, table := range []string{"transaction_jobs_v2", "transaction_plans_v2", "transaction_events_v2"} {
		t.Run(table, func(t *testing.T) {
			f := newPrepareFixture(t)
			q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "fault")
			_, e := f.s.db.Exec("CREATE TRIGGER fail_prepare BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT,'test Prepare fault'); END")
			checkError(t, e, nil)
			r, e := f.service.Prepare(context.Background(), q)
			checkError(t, e, core.ErrStorageFailure)
			if r.Job != (jobmodel.Job{}) {
				t.Fatal("failed write published result")
			}
			countPrepared(t, f.s, 0)
			_, e = f.s.db.Exec("DROP TRIGGER fail_prepare")
			checkError(t, e, nil)
			r, e = f.service.Prepare(context.Background(), q)
			checkError(t, e, nil)
			assertNonce(t, evm.NonceLease{Nonce: r.Plan.Parameters().Nonce}, 7)
			countPrepared(t, f.s, 1)
		})
	}
}
func TestPreparedJobCASKeepsOriginalResponse(t *testing.T) {
	f := newPrepareFixture(t)
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "job-cas")
	r, e := f.service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		j, e := tx.Transactions().GetJob(tx.Context(), r.Job.Ref)
		if e != nil {
			return e
		}
		next := j
		next.State = jobmodel.AgentConfirmed
		next.PlanState = jobmodel.PlanConfirmed
		next.ConfirmationProofHash = [32]byte{9}
		next.Version++
		next.UpdatedAt = time.Now().UTC()
		if e = tx.Transactions().CompareAndSet(tx.Context(), j.Expected(), next, jobmodel.Progress); e != nil {
			return e
		}
		checkError(t, tx.Transactions().CompareAndSet(tx.Context(), j.Expected(), next, jobmodel.Progress), core.ErrVersionConflict)
		current, e := tx.Transactions().GetJob(tx.Context(), j.Ref)
		if e != nil || current.State != jobmodel.AgentConfirmed {
			t.Fatal("CAS not stored", e)
		}
		return nil
	}), nil)
	again, e := f.service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	if again.Job != r.Job || !again.Plan.Equal(r.Plan) {
		t.Fatal("Prepare retry replaced initial response")
	}
}
func TestPrepareRestartReadsOriginalWithRPCUnavailable(t *testing.T) {
	f := newPrepareFixture(t)
	q := f.request(t, f.intent(t, evm.ERC20Transfer, 0), "restart")
	r, e := f.service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	checkError(t, f.s.Close(context.Background()), nil)
	s := openStore(t, f.opts)
	f.rpc.failure = evm.ErrRPCUnavailable
	codec, e := canonical.New()
	checkError(t, e, nil)
	sig, e := identityadapter.New(codec)
	checkError(t, e, nil)
	opts := auth.AuthenticationOptions{InstanceID: f.source.Ref.Wallet.InstanceID, NodeRole: core.RoleLocal}
	f.deps.Store = s
	f.deps.Authenticate, e = auth.NewAuthenticators(s, codec, sig, opts)
	checkError(t, e, nil)
	f.deps.Authorize, e = auth.NewAPIAuthorizer(s, opts)
	checkError(t, e, nil)
	f.deps.Replay, e = auth.NewReplayGuard(s, opts)
	checkError(t, e, nil)
	service, e := app.NewEVMPreparer(f.deps)
	checkError(t, e, nil)
	out, e := service.Prepare(context.Background(), q)
	checkError(t, e, nil)
	if out.Job != r.Job || !out.Plan.Equal(r.Plan) {
		t.Fatal("restart regenerated outcome")
	}
}
func TestPrepareReopenPreservesNonceHistoryWithoutCreatingJobs(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	initializeRepo(t, initialStore, core.RoleLocal)
	a := nonceAddress(t, initialStore, "prepare-reopen")
	now := repoVersion().CreatedAt
	c := nonceCoordinator(t, initialStore, &nonceRPC{selection: a.Scope.Selection, pending: 8}, &now)
	p, e := c.Prepare(context.Background(), nonceRequest(a, "retained-nonce"))
	checkError(t, e, nil)
	original := reserveNonce(t, initialStore, c, p, 10)
	s := reopenBaselineStore(t, initialStore, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		got, e := tx.Nonces().Get(tx.Context(), original.Ref)
		if got != original {
			t.Fatal("reopen rewrote nonce commitment")
		}
		return e
	}), nil)
	var count int
	checkError(t, s.db.QueryRow("SELECT count(*) FROM transaction_jobs_v2").Scan(&count), nil)
	if count != 0 {
		t.Fatal("reopen synthesized jobs")
	}
}

func TestTransactionListPaginationBindingAndCorruptLastRow(t *testing.T) {
	f := newPrepareFixture(t)
	ctx := context.Background()
	var expected []jobmodel.Job
	for _, id := range []string{"list-a", "list-b"} {
		p, err := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), id))
		checkError(t, err, nil)
		expected = append(expected, p.Job)
	}
	if expected[0].Ref.RequestID > expected[1].Ref.RequestID {
		expected[0], expected[1] = expected[1], expected[0]
	}
	first, second := expected[0], expected[1]
	q := jobmodel.Query{Environment: first.Ref.Environment, Wallet: first.Ref.Wallet, Agent: first.Agent, Limit: 1}
	list := func(q jobmodel.Query, want error) []jobmodel.Job {
		t.Helper()
		var out []jobmodel.Job
		checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var err error
			out, err = tx.Transactions().List(tx.Context(), q)
			return err
		}), want)
		return out
	}
	if rows := list(q, nil); len(rows) != 1 || rows[0] != first {
		t.Fatal("incorrect first page")
	}
	q.AfterID = first.Ref.RequestID
	if rows := list(q, nil); len(rows) != 1 || rows[0] != second {
		t.Fatal("incorrect second page")
	}
	q.AfterID, q.Limit = "", 100
	other := q
	other.Agent.BindingVersion++
	if len(list(other, nil)) != 0 {
		t.Fatal("another binding saw jobs")
	}
	if rows := list(q, nil); len(rows) != 2 || rows[0] != first || rows[1] != second {
		t.Fatal("incorrect full page")
	}
	for _, update := range []string{"version=version+1", "version=version-1,job=CAST(job || ' ' AS BLOB)"} {
		_, err := f.s.db.Exec("UPDATE transaction_jobs_v2 SET "+update+" WHERE request_id=?", second.Ref.RequestID)
		checkError(t, err, nil)
		if rows := list(q, core.ErrStorageFailure); rows != nil {
			t.Fatal("partial page returned despite bad row")
		}
	}
}
