//go:build linux || darwin

package sqlite

import (
	"context"
	"crypto/ed25519"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/replacement"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
	"time"
)

type fundedReplacementRPC struct{ base *nonceRPC }

func (r fundedReplacementRPC) Selection() chain.Selection { return r.base.Selection() }
func (r fundedReplacementRPC) Header(c context.Context, q evm.BlockRequest) (evm.BlockHeader, error) {
	return r.base.Header(c, q)
}
func (r fundedReplacementRPC) Account(c context.Context, a evm.Address, n uint64) (evm.AccountState, error) {
	v, e := r.base.Account(c, a, n)
	v.Balance = quotaNumber("1000000000000000")
	return v, e
}

type replacementFixture struct {
	q *quotaFixture
	d app.Dependencies
	s *app.Service
}

func newReplacementFixture(t *testing.T) *replacementFixture {
	t.Helper()
	q := newQuotaFixture(t, "transaction.speedup", "transaction.nonce-repair.prepare")
	q.h.fields.Rules.EVM[0].Fees.MaxFeePerGas = quotaNumber("40")
	q.h.fields.Rules.EVM[0].Fees.MaxPriorityFeePerGas = quotaNumber("10")
	q.h.fields.Rules.EVM[0].GasBudget.PerTransaction = quotaNumber("100000000")
	q.h.fields.Rules.EVM[0].GasBudget.PerWindow = quotaNumber("1000000000")
	q.h.fields.Rules.EVM[0].MaxVariantsPerNonce = 4
	q.h.activate(t, q.h.fields)
	codec, e := canonical.NewReplacementCodec()
	checkError(t, e, nil)
	cc, e := canonical.NewEVMConfirmationCodec()
	checkError(t, e, nil)
	ac, e := canonical.NewEVMAbortCodec()
	checkError(t, e, nil)
	d := app.Dependencies{Identity: q.h.f.codec, Store: q.h.f.s, Agents: q.h.f.deps.Authenticate, Owners: q.h.f.deps.Authenticate.(authports.OwnerAuthenticator), Authorize: q.h.f.deps.Authorize, Replay: q.h.f.deps.Replay, Codec: codec, Plans: q.h.f.plans, Confirmations: cc, Aborts: ac, Native: q.h.f.deps.Native, ERC20: q.h.f.deps.ERC20, Contract: q.h.f.deps.Contract, Capabilities: q.h.f.deps.Capabilities, Unsigned: chainadapter.EIP1559UnsignedCodec{}, Policy: q.h.engine, RPC: fundedReplacementRPC{q.h.f.rpc}, Audit: q.d.Audit, AuditRuntime: q.keys, Journal: q.d.Journal, JournalRuntime: q.keys, Destinations: q.d.Destinations, Now: q.h.f.deps.Now, Lifetime: 15 * time.Minute}
	s, e := app.New(d)
	checkError(t, e, nil)
	return &replacementFixture{q, d, s}
}
func (f *replacementFixture) ownerProof(t *testing.T, hash [32]byte, action identity.APIAction, id string) identity.SignedOwnerCommand {
	t.Helper()
	q := f.q
	var head identity.CommandChainHead
	checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		head, e = tx.Replay().GetOwnerHead(tx.Context(), q.lease.InstanceID)
		return e
	}), nil)
	rule, _ := action.Permission()
	now := time.Now().UTC()
	p := identity.SignedOwnerCommand{Message: identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: "test", Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: q.lease.InstanceID, WalletID: q.h.f.source.Ref.Wallet.WalletID}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(q.h.owner[32:])), CredentialVersion: 1, BodyType: rule.BodyType, BodyHash: identity.MessageDigest(hash)}, MessageID: "owner-" + id, Request: identity.RequestBinding{RequestID: id, IdempotencyKey: id}, CommandSequence: head.Sequence + 1, PreviousCommandHash: head.CommandHash, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(10 * time.Minute).UnixMilli())}}
	h, e := q.h.f.codec.HashOwnerCommand(p.Message)
	checkError(t, e, nil)
	p.Signature = identity.MessageSignature(ed25519.Sign(q.h.owner, h[:]))
	return p
}
func (f *replacementFixture) agentProof(t *testing.T, intent evm.TransactionIntent, hash [32]byte, action identity.APIAction, id string) identity.SignedAgentRequest {
	t.Helper()
	p := f.q.h.f.request(t, intent, id).Proof
	f.q.h.f.sequence--
	rule, _ := action.Permission()
	p.Message.Header.BodyType = rule.BodyType
	p.Message.Header.BodyHash = identity.MessageDigest(hash)
	p.Message.Replay.MessageID = "variant-message-" + id
	p.Message.Replay.SessionID = "variant-session-" + id
	p.Message.Replay.Sequence = 1
	h, e := f.q.h.f.codec.HashAgentRequest(p.Message)
	checkError(t, e, nil)
	p.Signature = identity.MessageSignature(ed25519.Sign(f.q.h.f.private, h[:]))
	return p
}
func replacementIntent(t *testing.T, p evm.PreparedRecord, fee, tip string, self bool) evm.TransactionIntent {
	t.Helper()
	fees := p.Intent.Fees()
	fees.MaxFeePerGas = quotaNumber(fee)
	fees.MaxPriorityFeePerGas = quotaNumber(tip)
	if self {
		fees.MaxGasLimit, _ = evm.NewGasLimit(21000)
		i, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: p.Intent.Scope(), To: p.Plan.Parameters().From, Amount: quota.Zero(), Fees: fees})
		checkError(t, e, nil)
		v, e := evm.NativeIntent(i)
		checkError(t, e, nil)
		return v
	}
	switch p.Intent.OperationKind() {
	case evm.NativeTransfer:
		i, _ := p.Intent.Native()
		fields := i.Fields()
		fields.Fees = fees
		n, e := evm.NewEVMNativeTransferIntent(fields)
		checkError(t, e, nil)
		v, e := evm.NativeIntent(n)
		checkError(t, e, nil)
		return v
	case evm.ERC20Transfer:
		i, _ := p.Intent.Token()
		fields := i.Fields()
		fields.Fees = fees
		n, e := evm.NewERC20TransferIntent(fields)
		checkError(t, e, nil)
		v, e := evm.TokenIntent(n)
		checkError(t, e, nil)
		return v
	default:
		i, _ := p.Intent.Contract()
		fields := i.Fields()
		fields.Fees = fees
		n, e := evm.NewEVMTrustedContractCallIntent(fields)
		checkError(t, e, nil)
		v, e := evm.ContractIntent(n)
		checkError(t, e, nil)
		return v
	}
}
func (f *replacementFixture) prepare(t *testing.T, p evm.PreparedRecord, kind model.Kind, grant *model.GrantRecord, owner bool, id, fee, tip string) model.Record {
	t.Helper()
	body := model.PrepareBody{Source: p.Job.Ref, SourcePlanHash: p.Job.Plan.Hash, Generation: p.NonceGeneration, Kind: kind, Intent: replacementIntent(t, p, fee, tip, kind != model.Speedup)}
	if grant != nil {
		body.GrantID = grant.Body.GrantID
		body.GrantHash = grant.Hash
	}
	hash, e := f.d.Codec.HashReplacement(body)
	checkError(t, e, nil)
	action, e := model.PrepareAction(kind, func() identity.PrincipalType {
		if owner {
			return identity.PrincipalOwner
		}
		return identity.PrincipalAgent
	}())
	checkError(t, e, nil)
	proof := model.Proof{}
	if owner {
		p := f.ownerProof(t, hash, action, id)
		proof.Owner = &p
	} else {
		p := f.agentProof(t, body.Intent, hash, action, id)
		proof.Agent = &p
	}
	r, e := f.s.Prepare(context.Background(), model.PrepareRequest{Body: body, Proof: proof})
	checkError(t, e, nil)
	return r
}
func (f *replacementFixture) confirm(t *testing.T, r model.Record, id string) model.Record {
	t.Helper()
	body := evm.ConfirmBody{Ref: r.Ref, Plan: r.Plan, NonceGeneration: r.Slot.Generation, JobVersion: 2, ValidUntil: r.ValidUntil}
	hash, e := f.d.Confirmations.HashConfirmation(body)
	checkError(t, e, nil)
	proof := model.Proof{}
	if r.Request.Proof.Owner != nil {
		p := f.ownerProof(t, [32]byte(hash), identity.ActionOwnerNonceRepairConfirm, id)
		proof.Owner = &p
	} else {
		p := f.agentProof(t, r.Request.Body.Intent, [32]byte(hash), identity.ActionTransactionConfirm, id)
		proof.Agent = &p
	}
	r, e = f.s.Confirm(context.Background(), model.ConfirmRequest{Body: body, Proof: proof})
	checkError(t, e, nil)
	return r
}
func (f *replacementFixture) grant(t *testing.T, p evm.PreparedRecord, kind model.Kind, agent bool, id string) model.GrantRecord {
	t.Helper()
	gas, _ := evm.NewGasLimit(30000)
	g := model.Grant{Source: p.Job.Ref, GrantID: id, SourcePlanHash: p.Job.Plan.Hash, Generation: p.NonceGeneration, Kind: kind, Fees: evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: quotaNumber("40"), MaxPriorityFeePerGas: quotaNumber("10")}, TotalGas: quotaNumber("5000000"), MaxVariants: 3, NativeMetadata: evm.PolicyAssetMetadata{Decimals: 18, Version: 1}, ExpiresAt: identity.MessageTime(time.Now().Add(20 * time.Minute).UnixMilli())}
	if agent {
		b := job.AgentBinding{Credential: f.q.h.f.agent.Ref, BindingVersion: f.q.h.f.agent.BindingVersion, KeyID: f.q.h.f.agent.Key.KeyID}
		g.Agent = &b
	}
	hash, e := f.d.Codec.HashGrant(g)
	checkError(t, e, nil)
	p1 := f.ownerProof(t, hash, identity.ActionNonceRepairGrant, id)
	r, e := f.s.Grant(context.Background(), f.q.lease, g, p1)
	checkError(t, e, nil)
	return r
}
func TestReplacementSpeedupSameNonceThreeKindsAndGate(t *testing.T) {
	for _, kind := range []evm.OperationKind{evm.NativeTransfer, evm.ERC20Transfer, evm.TrustedContractCall} {
		t.Run(string(kind), func(t *testing.T) {
			f := newReplacementFixture(t)
			q := f.q
			p := q.h.confirmed(t, kind, "original")
			_, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
			checkError(t, e, nil)
			state, e := q.service.Resolve(context.Background(), signing.SigningReference{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID})
			checkError(t, e, nil)
			g, e := q.service.LocalHDGate(q.lease)
			checkError(t, e, nil)
			_, e = g.Commit(context.Background(), state, "original-attempt")
			checkError(t, e, nil)
			r := f.prepare(t, p, model.Speedup, nil, false, "speedup", "12", "2")
			if r.Plan.Parameters().Nonce != p.Plan.Parameters().Nonce || !r.Plan.Data().Equal(p.Plan.Data()) || r.Plan.To() != p.Plan.To() || r.Plan.Value() != p.Plan.Value() {
				t.Fatal("changed original payload")
			}
			r = f.confirm(t, r, "speedup-confirm")
			cert, e := f.s.Reserve(context.Background(), q.lease, r.Ref)
			checkError(t, e, nil)
			if cert.Body.Reservation.Source != quota.SourceVariant {
				t.Fatal("wrong source")
			}
			approved, e := f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
			checkError(t, e, nil)
			gate, e := f.s.LocalHDGate(q.lease, q.keys.j)
			checkError(t, e, nil)
			commit, e := gate.Commit(context.Background(), approved, "speedup-attempt")
			checkError(t, e, nil)
			checkError(t, gate.Current(context.Background(), approved, commit), nil)
			again, e := gate.Commit(context.Background(), approved, "speedup-attempt")
			checkError(t, e, core.ErrSigningUncertain)
			if !reflect.DeepEqual(again, signing.SignatureGateCommit{}) {
				t.Fatal("repeat execution")
			}
			checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				cursor, e := tx.Nonces().Cursor(tx.Context(), r.Slot.Account)
				if e != nil {
					return e
				}
				if cursor.Outstanding != 1 || cursor.Next != 8 {
					t.Fatal("replacement allocated another nonce")
				}
				snap, e := tx.Quota().Snapshot(tx.Context(), quota.ScopeOf(r.Ref))
				if e != nil {
					return e
				}
				if len(snap.Entries) != 2 {
					t.Fatal("lost old variant risk")
				}
				return tx.Quota().Verify(tx.Context(), r.Ref)
			}), nil)
		})
	}
}
func TestOwnerFillerWorksWithRevokedAgentAndFullQueue(t *testing.T) {
	f := newReplacementFixture(t)
	q := f.q
	a := q.h.confirmed(t, evm.NativeTransfer, "hole")
	b := q.h.confirmed(t, evm.NativeTransfer, "higher")
	a.Job.Version = 3
	_, e := q.service.Abort(context.Background(), q.lease, abortService(t, q.h.f, nil), abortRequest(t, q.h.f, a, evm.AbortCancel, "abort-hole"))
	checkError(t, e, nil)
	fields := q.h.next(t)
	fields.Rules.EVM[0].MaxOutstanding = 1
	q.h.activate(t, fields)
	_, e = q.service.Reserve(context.Background(), q.lease, b.Job.Ref)
	checkError(t, e, nil)
	grant := f.grant(t, a, model.Fill, false, "owner-fill-grant")
	checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		agent, e := tx.Identity().GetAgent(tx.Context(), q.h.f.agent.Ref)
		if e != nil {
			return e
		}
		old := agent.Version
		agent.Status = identity.CredentialRevoked
		agent.RecordVersion = bump(agent.RecordVersion)
		if e = tx.Identity().CompareAndSetAgent(tx.Context(), old, agent); e != nil {
			return e
		}
		w, e := tx.Wallets().Get(tx.Context(), a.Job.Ref.Wallet)
		if e != nil {
			return e
		}
		old = w.Version
		w.State = core.WalletLocked
		w.RecordVersion = bump(w.RecordVersion)
		return tx.Wallets().CompareAndSet(tx.Context(), old, w)
	}), nil)
	r := f.prepare(t, a, model.Fill, &grant, true, "owner-fill", "12", "2")
	if !r.OwnsSlot || r.Slot.Generation != a.NonceGeneration+1 || r.Plan.To() != r.Plan.Parameters().From || !r.Plan.Value().IsZero() || r.Plan.Data().Len() != 0 {
		t.Fatal("not fixed filler")
	}
	r = f.confirm(t, r, "owner-fill-confirm")
	_, e = f.s.Reserve(context.Background(), q.lease, r.Ref)
	checkError(t, e, nil)
	state, e := f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
	checkError(t, e, nil)
	if state.Input.AuthorizationKind != signing.AuthorizationRepairOwner || state.Wallet.State != core.WalletLocked {
		t.Fatal("Owner was impersonated as Agent")
	}
	gate, e := f.s.LocalHDGate(q.lease, q.keys.j)
	checkError(t, e, nil)
	commit, e := gate.Commit(context.Background(), state, "owner-fill-attempt")
	checkError(t, e, nil)
	checkError(t, gate.Current(context.Background(), state, commit), nil)
}

func (f *replacementFixture) abort(t *testing.T, r model.Record, owner bool, id string) (model.Record, error) {
	t.Helper()
	body := evm.AbortBody{Ref: r.Ref, PlanHash: r.PlanHash, Generation: r.Slot.Generation, JobVersion: r.Version, Reason: evm.AbortCancel}
	hash, e := f.d.Aborts.HashAbort(body)
	checkError(t, e, nil)
	proof := model.Proof{}
	if owner {
		p := f.ownerProof(t, [32]byte(hash), identity.ActionTransactionAbort, id)
		proof.Owner = &p
	} else {
		p := f.agentProof(t, r.Request.Body.Intent, [32]byte(hash), identity.ActionTransactionCancel, id)
		proof.Agent = &p
	}
	return f.s.Abort(context.Background(), f.q.lease, model.AbortRequest{Body: body, Proof: proof})
}
func TestReplacementOwnerRepairCancelCompetesAndRetainsOldRisk(t *testing.T) {
	f := newReplacementFixture(t)
	p, state := reservedQuota(t, f.q, "cancel-original")
	g, e := f.q.service.LocalHDGate(f.q.lease)
	checkError(t, e, nil)
	_, e = g.Commit(context.Background(), state, "original-attempt")
	checkError(t, e, nil)
	grant := f.grant(t, p, model.Cancel, false, "cancel-grant")
	r := f.prepare(t, p, model.Cancel, &grant, true, "cancel-prepare", "12", "2")
	r = f.confirm(t, r, "cancel-confirm")
	_, e = f.s.Reserve(context.Background(), f.q.lease, r.Ref)
	checkError(t, e, nil)
	state, e = f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
	checkError(t, e, nil)
	gate, e := f.s.LocalHDGate(f.q.lease, f.q.keys.j)
	checkError(t, e, nil)
	_, e = gate.Commit(context.Background(), state, "cancel-attempt")
	checkError(t, e, nil)
	checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		snapshot, e := tx.Quota().Snapshot(tx.Context(), quota.ScopeOf(r.Ref))
		if e != nil {
			return e
		}
		if len(snapshot.Entries) != 2 || snapshot.Entries[0].State != quota.Exposed || snapshot.Entries[1].State != quota.Exposed {
			t.Fatal("cancellation preemptively released original")
		}
		return nil
	}), nil)
	r.State = model.Exposed
	r.Version = 5
	_, e = f.abort(t, r, true, "abort-cancel-after-gate")
	checkError(t, e, core.ErrInvalidTransition)
}
func TestReplacementAbortFillerReclaimsOnlyItsGeneration(t *testing.T) {
	f := newReplacementFixture(t)
	p, _ := reservedQuota(t, f.q, "fillable")
	p.Job.Version = 3
	_, e := f.q.service.Abort(context.Background(), f.q.lease, abortService(t, f.q.h.f, nil), abortRequest(t, f.q.h.f, p, evm.AbortCancel, "free-original"))
	checkError(t, e, nil)
	grant := f.grant(t, p, model.Fill, true, "agent-fill-grant")
	r := f.prepare(t, p, model.Fill, &grant, false, "agent-fill", "12", "2")
	r = f.confirm(t, r, "agent-fill-confirm")
	_, e = f.s.Reserve(context.Background(), f.q.lease, r.Ref)
	checkError(t, e, nil)
	r.Version = 4
	r.State = model.Authorized
	aborted, e := f.abort(t, r, false, "abort-filler")
	checkError(t, e, nil)
	if aborted.State != model.Aborted {
		t.Fatal("not aborted")
	}
	checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		n, _ := evm.NewNonce(r.Slot.Nonce)
		slot, e := tx.Nonces().Slot(tx.Context(), r.Slot.Account, n)
		if e != nil {
			return e
		}
		if slot.State != evm.NonceReusable || slot.Generation != r.Slot.Generation {
			t.Fatal("filler did not release")
		}
		return tx.Quota().Verify(tx.Context(), r.Ref)
	}), nil)
	next := f.q.h.confirmed(t, evm.NativeTransfer, "reuse-after-filler")
	nonce, _ := next.Plan.Parameters().Nonce.Uint64()
	if nonce != r.Slot.Nonce || next.NonceGeneration != r.Slot.Generation+1 {
		t.Fatal("lost repair hole")
	}
}
func TestReplacementFillerCanBumpWithinTheSameFiniteGrant(t *testing.T) {
	f := newReplacementFixture(t)
	p := f.q.h.confirmed(t, evm.NativeTransfer, "hole-for-bump")
	p.Job.Version = 3
	_, e := f.q.service.Abort(context.Background(), f.q.lease, abortService(t, f.q.h.f, nil), abortRequest(t, f.q.h.f, p, evm.AbortCancel, "free-bump-hole"))
	checkError(t, e, nil)
	grant := f.grant(t, p, model.Fill, false, "fill-bump-grant")
	r := f.prepare(t, p, model.Fill, &grant, true, "first-fill", "12", "2")
	r = f.confirm(t, r, "first-fill-confirm")
	_, e = f.s.Reserve(context.Background(), f.q.lease, r.Ref)
	checkError(t, e, nil)
	state, e := f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
	checkError(t, e, nil)
	gate, e := f.s.LocalHDGate(f.q.lease, f.q.keys.j)
	checkError(t, e, nil)
	_, e = gate.Commit(context.Background(), state, "first-fill-attempt")
	checkError(t, e, nil)
	next := f.prepare(t, p, model.Fill, &grant, true, "second-fill", "14", "3")
	if next.OwnsSlot || next.Anchor != r.Anchor || next.Slot != r.Slot {
		t.Fatal("filler bump allocated twice")
	}
	next = f.confirm(t, next, "second-fill-confirm")
	_, e = f.s.Reserve(context.Background(), f.q.lease, next.Ref)
	checkError(t, e, nil)
}
