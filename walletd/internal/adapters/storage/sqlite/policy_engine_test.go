//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	appauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	txmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
	"reflect"
	"slices"
	"testing"
	"time"
)

type engineFixture struct {
	f          *prepareFixture
	owner      ed25519.PrivateKey
	fields     policy.ManifestFields
	deps       app.EVMPolicyDependencies
	activation *app.ActivationEngine
	engine     *app.EVMPolicyEngine
}

func newEngineFixture(t *testing.T, extra ...string) *engineFixture {
	t.Helper()
	var f *prepareFixture
	if len(extra) == 0 {
		f = confirmFixture(t)
	} else {
		scopes := append([]string{"transaction.cancel", "transaction.confirm", "transaction.prepare"}, extra...)
		slices.Sort(scopes)
		f = newPrepareFixtureWithScopes(t, scopes)
	}
	owner := seedAbortOwner(t, f)
	m, e := canonical.NewPolicyManifestCodec()
	checkError(t, e, nil)
	ms, e := identityadapter.NewPolicySignatures(m)
	checkError(t, e, nil)
	b, e := canonical.NewPolicyActivationCodec()
	checkError(t, e, nil)
	evidence, e := appauth.NewCommittedPolicyActivationVerifier(f.codec, f.deps.Signatures)
	checkError(t, e, nil)
	cc, e := canonical.NewEVMConfirmationCodec()
	checkError(t, e, nil)
	rc, e := canonical.NewReplacementCodec()
	checkError(t, e, nil)
	deps := app.EVMPolicyDependencies{Replacements: rc, Store: f.s, Manifests: m, ManifestSignatures: ms, ActivationBodies: b, IdentityCodec: f.codec, IdentitySignatures: f.deps.Signatures, ActivationEvidence: evidence, Intents: f.intents, Plans: f.plans, Confirmations: cc, Native: f.deps.Native, ERC20: f.deps.ERC20, Contract: f.deps.Contract, Capabilities: f.deps.Capabilities, Now: f.deps.Now}
	engine, e := app.NewEVMPolicyEngine(deps)
	checkError(t, e, nil)
	activation, e := app.NewActivationEngine(m, ms, b, f.codec, f.deps.Signatures, app.LocalHDPolicyKeys{}, f.deps.Now)
	checkError(t, e, nil)
	fields := policyvectors.Load(t)[0].Fields(t)
	fields.Scope = policy.Scope{Environment: "test", Wallet: f.source.Ref.Wallet, KeyRef: f.source.PlanBinding().KeyRef}
	fields.OwnerKeyID = identity.IdentityKeyID(identity.IdentityPublicKey(owner[32:]))
	fields.Agent = policy.AgentBinding{AgentID: f.agent.Ref.AgentID, Key: f.agent.Key, CredentialVersion: f.agent.Ref.CredentialVersion, BindingVersion: f.agent.BindingVersion, Status: f.agent.Status, Scopes: f.agent.Scopes}
	fields.NotBefore = identity.MessageTime(time.Now().Add(-time.Minute).UnixMilli())
	fields.ExpiresAt = identity.MessageTime(time.Now().Add(time.Hour).UnixMilli())
	fields.Rules.TransactionCount = 100
	fields.Rules.Rate = policy.RateLimit{WindowSeconds: 60, MaxRequests: 100}
	n, _ := evm.ParseUint256("1000")
	window, _ := evm.ParseUint256("10000")
	gas, _ := evm.ParseUint256("20000000")
	gasWindow, _ := evm.ParseUint256("100000000")
	fields.Rules.EVM = []evm.PolicyRules{{Selection: f.source.Scope.Selection, AllowNativeTransfer: true, Recipients: []evm.Address{evm.NewAddress([20]byte{2})}, Tokens: []evm.TokenPolicy{{Contract: evm.NewAddress([20]byte{3}), Metadata: evm.PolicyAssetMetadata{Decimals: 6, Version: 1}, Amount: evm.AmountLimit{PerTransaction: n, PerWindow: window}}}, TrustedCalls: []evm.TrustedContractPolicy{{Contract: evm.NewAddress([20]byte{2}), Methods: evm.AllContractMethods, Accounting: evm.OuterTransactionOnly}}, NativeMetadata: evm.PolicyAssetMetadata{Decimals: 18, Version: 1}, NativeValue: evm.AmountLimit{PerTransaction: n, PerWindow: window}, Fees: f.deps.Fees.Native, GasBudget: evm.AmountLimit{PerTransaction: gas, PerWindow: gasWindow}, MaxOutstanding: 10, MaxVariantsPerNonce: 2}}
	return &engineFixture{f, owner, fields, deps, activation, engine}
}

// Real Owner Manifest/command/Auth/API/Replay and activation participant. The
// harness excludes the private-runtime revoke barrier. It has
// public source records and no signing runtime, key export or production bypass.
func (h *engineFixture) activate(t *testing.T, fields policy.ManifestFields) {
	t.Helper()
	f := h.f
	ctx := context.Background()
	id := core.OperationID(fmt.Sprintf("engine-policy-%d", fields.PolicyVersion))
	manifest, e := policy.NewManifest(fields)
	checkError(t, e, nil)
	hash, e := h.deps.Manifests.HashManifest(manifest)
	checkError(t, e, nil)
	q := policy.ActivationRequest{OperationID: id, Signed: policy.SignedManifest{Manifest: manifest, Signature: identity.MessageSignature(ed25519.Sign(h.owner, hash[:]))}}
	_, body, e := h.activation.RequestBody(id, q.Signed, q.Possession)
	checkError(t, e, nil)
	var head identity.CommandChainHead
	checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		head, e = tx.Replay().GetOwnerHead(tx.Context(), fields.Scope.Wallet.InstanceID)
		return e
	}), nil)
	now := time.Now().UTC()
	q.Authorization = identity.SignedOwnerCommand{Message: identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: fields.Scope.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: fields.Scope.Wallet.InstanceID, WalletID: fields.Scope.Wallet.WalletID}, Algorithm: identity.AlgorithmEd25519, KeyID: fields.OwnerKeyID, CredentialVersion: 1, BodyType: "policy.write.v1", BodyHash: body}, MessageID: "owner-" + string(id), Request: identity.RequestBinding{RequestID: string(id), IdempotencyKey: string(id)}, CommandSequence: head.Sequence + 1, PreviousCommandHash: head.CommandHash, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(5 * time.Minute).UnixMilli())}}
	signing, e := f.codec.HashOwnerCommand(q.Authorization.Message)
	checkError(t, e, nil)
	q.Authorization.Signature = identity.MessageSignature(ed25519.Sign(h.owner, signing[:]))
	p, e := f.deps.Authenticate.(interface {
		VerifyOwnerCommand(context.Context, identity.SignedOwnerCommand) (identity.PrincipalContext, error)
	}).VerifyOwnerCommand(ctx, q.Authorization)
	checkError(t, e, nil)
	checkError(t, f.deps.Authorize.Authorize(ctx, p, identity.ActionPolicyWrite, q.Authorization.Message.Header.Resource), nil)
	_, e = f.deps.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: id, BodyType: "policy.write.v1", BodyHash: body}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		plan, e := h.activation.Prepare(c, tx, q)
		if e != nil {
			return nil, e
		}
		record, e := h.activation.Apply(c, tx, plan, p.SigningHash(), p.ProofHash())
		if e != nil {
			return nil, e
		}
		return json.Marshal(record.Result)
	})
	checkError(t, e, nil)
	h.fields = fields
}
func (h *engineFixture) next(t *testing.T) policy.ManifestFields {
	t.Helper()
	var current policy.Record
	checkError(t, h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		current, e = tx.Policies().GetCurrent(tx.Context(), h.fields.Scope.Wallet)
		return e
	}), nil)
	fields := current.Signed.Manifest.Fields()
	fields.PolicyVersion++
	fields.PreviousPolicyHash = current.Hash
	return fields
}
func (h *engineFixture) confirmed(t *testing.T, kind evm.OperationKind, id string) evm.PreparedRecord {
	t.Helper()
	f := h.f
	r, e := f.service.Prepare(context.Background(), f.request(t, f.intent(t, kind, 4), id))
	checkError(t, e, nil)
	_, e = confirmService(t, f, nil).Confirm(context.Background(), confirmationRequest(t, f, r, "confirm-"+id))
	checkError(t, e, nil)
	return r
}
func engineCounts(t *testing.T, f *prepareFixture) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, table := range []string{"policy_manifests", "policy_activation_records", "nonce_allocations", "transaction_jobs_v2", "transaction_confirmations", "transaction_confirmation_events", "authenticated_operation_records", "authenticated_idempotency_records", "replay_records"} {
		var n int
		checkError(t, f.s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&n), nil)
		out[table] = n
	}
	return out
}
func TestPolicyEngineRealActivatedPolicyThreeConfirmedPlansReadOnly(t *testing.T) {
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	ctx := context.Background()
	for i, kind := range []evm.OperationKind{evm.NativeTransfer, evm.ERC20Transfer, evm.TrustedContractCall} {
		r := h.confirmed(t, kind, fmt.Sprintf("plan-%d", i))
		before := engineCounts(t, h.f)
		calls := h.f.rpc.calls
		h.f.rpc.failure = evm.ErrRPCUnavailable
		decision, e := h.engine.Evaluate(ctx, r.Job.Ref)
		checkError(t, e, nil)
		if !decision.PassedStaticRules() || decision.Target != r.Job.Ref || decision.Plan != r.Job.Plan || decision.JobVersion != 3 || decision.Policy.Head.Version != 1 || decision.EVM.Generation != 1 {
			t.Fatalf("not allowed: %+v", decision)
		}
		if !reflect.DeepEqual(before, engineCounts(t, h.f)) || h.f.rpc.calls != calls {
			t.Fatal("evaluation wrote state or used RPC")
		}
		if kind == evm.NativeTransfer && decision.EVM.Rules.Usage.NativeValue != r.Plan.Value() {
			t.Fatal("native double counted")
		}
		if kind == evm.ERC20Transfer && (decision.EVM.Rules.Usage.Token == nil || !decision.EVM.Rules.Usage.NativeValue.IsZero()) {
			t.Fatal("token/native units confused")
		}
		if kind == evm.TrustedContractCall && (decision.EVM.Rules.Usage.Token != nil || decision.EVM.Rules.Usage.Trusted == nil || decision.EVM.Rules.Usage.Accounting != evm.OuterTransactionOnly) {
			t.Fatal("opaque internal effects treated as transfer")
		}
		h.f.rpc.failure = nil
	}
}
func TestPolicyEngineCurrentPolicyUpdateAndCapabilities(t *testing.T) {
	for _, mode := range []string{"native-amount", "recipient", "token", "trusted", "chain", "count", "rate"} {
		t.Run(mode, func(t *testing.T) {
			h := newEngineFixture(t)
			h.activate(t, h.fields)
			kind := evm.NativeTransfer
			if mode == "token" {
				kind = evm.ERC20Transfer
			}
			if mode == "trusted" {
				kind = evm.TrustedContractCall
			}
			r := h.confirmed(t, kind, "a")
			first, e := h.engine.Evaluate(context.Background(), r.Job.Ref)
			checkError(t, e, nil)
			if !first.PassedStaticRules() {
				t.Fatal(first.Reason)
			}
			fields := h.next(t)
			switch mode {
			case "native-amount":
				fields.Rules.EVM[0].NativeValue.PerTransaction, _ = evm.ParseUint256("99")
			case "recipient":
				fields.Rules.EVM[0].Recipients = nil
			case "token":
				fields.Rules.EVM[0].Tokens = nil
			case "trusted":
				fields.Rules.EVM[0].TrustedCalls = nil
			case "chain":
				fields.Rules.EVM = nil
			case "count":
				fields.Rules.TransactionCount = 0
			case "rate":
				fields.Rules.Rate.MaxRequests = 0
			}
			h.activate(t, fields)
			later, e := h.engine.Evaluate(context.Background(), r.Job.Ref)
			checkError(t, e, nil)
			if later.PassedStaticRules() || later.Outcome != policy.PolicyDenied || later.Policy.Head.Version != 2 || later.Policy.Head.Hash == first.Policy.Head.Hash {
				t.Fatal("used cached old allowance", later.Reason)
			}
		})
	}
}
func TestPolicyEngineMissingPolicyStateExpiryAndRevocation(t *testing.T) {
	for _, mode := range []string{"missing", "not-confirmed", "cancelled", "revoked", "policy-expired", "plan-expired"} {
		t.Run(mode, func(t *testing.T) {
			h := newEngineFixture(t)
			ctx := context.Background()
			if mode == "policy-expired" {
				h.fields.ExpiresAt = identity.MessageTime(time.Now().Add(2 * time.Minute).UnixMilli())
			}
			if mode != "missing" {
				h.activate(t, h.fields)
			}
			r, e := h.f.service.Prepare(ctx, h.f.request(t, h.f.intent(t, evm.NativeTransfer, 0), "a"))
			checkError(t, e, nil)
			if mode != "not-confirmed" {
				_, e = confirmService(t, h.f, nil).Confirm(ctx, confirmationRequest(t, h.f, r, "confirmed-a"))
				checkError(t, e, nil)
			}
			want := policy.MissingPolicy
			switch mode {
			case "not-confirmed":
				want = policy.JobNotReady
			case "cancelled":
				r.Job.Version = 3
				q := abortRequest(t, h.f, r, evm.AbortCancel, "cancel-a")
				_, e = abortService(t, h.f, nil).Abort(ctx, q)
				checkError(t, e, nil)
				want = policy.JobNotReady
			case "revoked":
				checkError(t, h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
					a, e := tx.Identity().GetAgent(tx.Context(), h.f.agent.Ref)
					if e != nil {
						return e
					}
					v := a.Version
					a.Status = identity.CredentialRevoked
					a.RecordVersion = bump(a.RecordVersion)
					return tx.Identity().CompareAndSetAgent(tx.Context(), v, a)
				}), nil)
				want = policy.AgentInactive
			case "policy-expired":
				h.deps.Now = func() time.Time { return time.UnixMilli(int64(h.fields.ExpiresAt)).UTC() }
				want = policy.PolicyExpired
			case "plan-expired":
				h.deps.Now = func() time.Time { return r.ValidUntil }
				want = policy.PlanExpired
			}
			h.engine, e = app.NewEVMPolicyEngine(h.deps)
			checkError(t, e, nil)
			out, e := h.engine.Evaluate(ctx, r.Job.Ref)
			checkError(t, e, nil)
			if out.Outcome != policy.PolicyDenied || out.Reason != want || out.PassedStaticRules() {
				t.Fatalf("got %s want %s", out.Reason, want)
			}
		})
	}
}
func TestPolicyEngineCorruptOrUncommittedAuthorityNeverPasses(t *testing.T) {
	for _, mode := range []string{"manifest-signature", "operation", "uncommitted", "root", "confirmation", "head"} {
		t.Run(mode, func(t *testing.T) {
			h := newEngineFixture(t)
			h.activate(t, h.fields)
			r := h.confirmed(t, evm.NativeTransfer, "a")
			var e error
			switch mode {
			case "manifest-signature":
				var raw []byte
				checkError(t, h.f.s.db.QueryRow("SELECT signed_manifest FROM policy_manifests").Scan(&raw), nil)
				signed, x := h.deps.Manifests.DecodeSignedManifest(raw)
				checkError(t, x, nil)
				signed.Signature[0] ^= 1
				raw, x = h.deps.Manifests.EncodeSignedManifest(signed)
				checkError(t, x, nil)
				_, e = h.f.s.db.Exec("UPDATE policy_manifests SET signed_manifest=?", raw)
			case "operation":
				_, e = h.f.s.db.Exec("UPDATE authenticated_operation_records SET result=? WHERE operation_id=?", []byte("{}"), "engine-policy-1")
			case "uncommitted":
				_, e = h.f.s.db.Exec("UPDATE authenticated_operation_records SET state='RUNNING',result=x'' WHERE operation_id=?", "engine-policy-1")
			case "root":
				_, e = h.f.s.db.Exec("UPDATE policy_manifests SET root_identity_hash=?", bytes.Repeat([]byte{1}, 32))
			case "confirmation":
				_, e = h.f.s.db.Exec("UPDATE transaction_confirmations SET proof=x'00'")
			case "head":
				_, e = h.f.s.db.Exec("ALTER TABLE policy_heads RENAME TO hidden_policy_heads")
			}
			checkError(t, e, nil)
			out, e := h.engine.Evaluate(context.Background(), r.Job.Ref)
			if e == nil || out.Outcome != "" || out.PassedStaticRules() {
				t.Fatal("invalid authority passed", e)
			}
		})
	}
}
func TestPolicyEngineCallerTransactionAndClockFailure(t *testing.T) {
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	r := h.confirmed(t, evm.NativeTransfer, "a")
	ctx := context.Background()
	var escaped storage.TxPorts
	checkError(t, h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		escaped = tx
		out, e := h.engine.EvaluateInTransaction(tx.Context(), tx, r.Job.Ref)
		if e != nil {
			return e
		}
		if !out.PassedStaticRules() {
			t.Fatal(out.Reason)
		}
		return core.ErrInvalidTransition
	}), core.ErrInvalidTransition)
	out, e := h.engine.EvaluateInTransaction(ctx, escaped, r.Job.Ref)
	if e == nil || out.PassedStaticRules() {
		t.Fatal("escaped transaction accepted")
	}
	calls := 0
	now := time.Now().UTC()
	h.deps.Now = func() time.Time {
		calls++
		if calls == 1 {
			return now
		}
		return now.Add(-time.Second)
	}
	h.engine, e = app.NewEVMPolicyEngine(h.deps)
	checkError(t, e, nil)
	out, e = h.engine.Evaluate(ctx, r.Job.Ref)
	checkError(t, e, core.ErrAuthorizationUnavailable)
	if out.PassedStaticRules() {
		t.Fatal("clock rollback passed")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, e = h.engine.Evaluate(cancelled, r.Job.Ref)
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

func TestPolicyEngineExpiryDuringEvaluationAndPolicyDenialHasNoUsage(t *testing.T) {
	h := newEngineFixture(t)
	h.fields.ExpiresAt = identity.MessageTime(time.Now().Add(2 * time.Minute).UnixMilli())
	h.activate(t, h.fields)
	r := h.confirmed(t, evm.ERC20Transfer, "a")
	started := time.Now().UTC()
	calls := 0
	h.deps.Now = func() time.Time {
		calls++
		if calls == 1 {
			return started
		}
		return time.UnixMilli(int64(h.fields.ExpiresAt)).UTC()
	}
	var e error
	h.engine, e = app.NewEVMPolicyEngine(h.deps)
	checkError(t, e, nil)
	out, e := h.engine.Evaluate(context.Background(), r.Job.Ref)
	checkError(t, e, nil)
	if out.Reason != policy.PolicyExpired || out.PassedStaticRules() || out.EVM.Rules.Usage != (evm.PolicyUsage{}) {
		t.Fatal("mid-evaluation expiry left allowed usage")
	}
}
func TestPolicyEngineBadScopeAndExpiredTransactionPort(t *testing.T) {
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	r := h.confirmed(t, evm.NativeTransfer, "a")
	for _, ref := range []txmodel.JobRef{{Environment: "other", Wallet: r.Job.Ref.Wallet, RequestID: r.Job.Ref.RequestID}, {Environment: r.Job.Ref.Environment, Wallet: core.WalletRef{InstanceID: r.Job.Ref.Wallet.InstanceID, WalletID: "another-wallet"}, RequestID: r.Job.Ref.RequestID}} {
		out, e := h.engine.Evaluate(context.Background(), ref)
		if e == nil || out.PassedStaticRules() {
			t.Fatal("cross-scope policy allowed")
		}
	}
}

type engineEvidenceFault struct {
	base   authports.PolicyActivationEvidenceVerifier
	mode   string
	cancel context.CancelFunc
}

func (f engineEvidenceFault) VerifyPolicyActivation(ctx context.Context, tx storage.TxPorts, r policy.ActivationRecord) error {
	switch f.mode {
	case "panic":
		panic("injected policy evidence fault")
	case "unavailable":
		return core.ErrAuthorizationUnavailable
	case "cancel":
		f.cancel()
	}
	return f.base.VerifyPolicyActivation(ctx, tx, r)
}
func TestPolicyEngineEvidenceFailureNeverReturnsPartialPass(t *testing.T) {
	for _, mode := range []string{"panic", "unavailable", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			h := newEngineFixture(t)
			h.activate(t, h.fields)
			r := h.confirmed(t, evm.NativeTransfer, "a")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.deps.ActivationEvidence = engineEvidenceFault{h.deps.ActivationEvidence, mode, cancel}
			var e error
			h.engine, e = app.NewEVMPolicyEngine(h.deps)
			checkError(t, e, nil)
			before := engineCounts(t, h.f)
			out, e := h.engine.Evaluate(ctx, r.Job.Ref)
			if e == nil || out.Outcome != "" || out.PassedStaticRules() {
				t.Fatal("fault leaked partial decision")
			}
			if !reflect.DeepEqual(before, engineCounts(t, h.f)) {
				t.Fatal("fault changed business state")
			}
		})
	}
}
func TestPolicyEngineHistoricalProofExpiryIsSeparateFromBusinessDeadline(t *testing.T) {
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	r := h.confirmed(t, evm.NativeTransfer, "a")
	future := time.Now().UTC().Add(11 * time.Minute)
	if !future.Before(r.ValidUntil) {
		t.Fatal("bad fixture")
	}
	h.deps.Now = func() time.Time { return future }
	var e error
	h.engine, e = app.NewEVMPolicyEngine(h.deps)
	checkError(t, e, nil)
	out, e := h.engine.Evaluate(context.Background(), r.Job.Ref)
	checkError(t, e, nil)
	if !out.PassedStaticRules() {
		t.Fatal("old authentication expiry invalidated committed consent", out.Reason)
	}
}
func TestPolicyEngineHistoricalOwnerPolicySurvivesCompletedCredentialRotation(t *testing.T) {
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	r := h.confirmed(t, evm.NativeTransfer, "a")
	ctx := context.Background()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{88}, 32))
	defer clear(key)
	// Public registry history fixture. Both retained credential generations and metadata are atomic.
	checkError(t, h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		old, e := tx.Identity().GetOwner(tx.Context(), identity.OwnerCredentialRef{InstanceID: r.Job.Ref.Wallet.InstanceID, CredentialVersion: 1})
		if e != nil {
			return e
		}
		v := old.Version
		old.Status = identity.CredentialRevoked
		old.RecordVersion = bump(old.RecordVersion)
		if e = tx.Identity().CompareAndSetOwner(tx.Context(), v, old); e != nil {
			return e
		}
		public := identity.IdentityPublicKey(key[32:])
		next := identity.OwnerCredential{Ref: identity.OwnerCredentialRef{InstanceID: r.Job.Ref.Wallet.InstanceID, CredentialVersion: 2}, Key: identity.CredentialKey{PublicKey: public, KeyID: identity.IdentityKeyID(public)}, Status: identity.CredentialActive, RecordVersion: repoVersion()}
		if e = tx.Identity().CreateOwner(tx.Context(), next); e != nil {
			return e
		}
		instance, e := tx.Instances().Get(tx.Context(), r.Job.Ref.Wallet.InstanceID)
		if e != nil {
			return e
		}
		v = instance.Version
		instance.OwnerPublicKeyVersion = 2
		instance.RecordVersion = bump(instance.RecordVersion)
		return tx.Instances().CompareAndSet(tx.Context(), v, instance)
	}), nil)
	out, e := h.engine.Evaluate(ctx, r.Job.Ref)
	checkError(t, e, nil)
	if !out.PassedStaticRules() {
		t.Fatal("historical Owner signature was replaced by current key")
	}
}
