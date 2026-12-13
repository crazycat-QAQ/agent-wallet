//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	evmport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
)

func TestW1RecoveredAsyncConfirmation(t *testing.T) { runMPCSign(t, true, "recovery-async-r10") }

// Exercise R10 independently of the recovery cancellation protocol. The
// original signed R9 wins on chain after replacement and before re-enabling.
func exerciseRecoveredOriginal(t *testing.T, f *peerPairFixture, x recovery.Transfer, original job.JobRef, sim *apiChain, rpc string, raw []byte) {
	t.Helper()
	ctx := storage.PeerAdmission(context.Background())
	f.b.unsealOperation(t, "unseal-B-original-wins")
	unlockReplacement(t, f, x, f.b, "unlock-B-original-wins")
	var signed types.Transaction
	if err := signed.UnmarshalBinary(raw); err != nil || signed.Nonce() != 9 {
		t.Fatal("original R9", err)
	}
	clientBroadcastRaw(t, rpc, "0x"+hex.EncodeToString(raw))
	sim.set(&signed, 3)
	profile := f.b.f.cfg.EVMRPCProfiles[0]
	verify, closeReader, err := newEVMChainEvidence(ctx, profile)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()
	if err = f.b.provider.(taskHost).TaskParticipant().ReconcilePolicyQuota(ctx, original, map[chain.Selection]evmport.ChainEvidenceVerifier{profile.Selection: verify}); err != nil {
		t.Fatal("settle original R9", err)
	}
	old := f.a
	db := reopenDrainedWallet(t, old, old.s.(*sqlite.Store))
	cfg := *old.f
	cfg.cfg.PeerEndpoints = map[string]string{"policy": "https://" + f.server.Address()}
	cfg.keys, err = NewKeyRuntime(db, cfg.cfg.InstanceID, cfg.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cfg.keys.Close(context.Background()) })
	f.a = startPairingHTTP(t, db, &cfg)
	f.a.pin = old.pin
	f.a.unsealOperation(t, "unseal-A-original-wins")
	unlockReplacement(t, f, x, f.a, "unlock-A-original-wins")
	var generation identity.MessageDigest
	if err = f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		mat, err := tx.MPCConfigs().Active(tx.Context(), core.WalletRef{InstanceID: cfg.cfg.InstanceID, WalletID: x.Freeze.Wallet})
		generation = mat.Config
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, _, reply := prepareRecoveryComplete(t, f, x, generation, "")(true); code != 200 {
		t.Fatal("enable after original won", code, string(reply))
	}
}

// Run on the restored C4 with the replacement Agent. Stop the scheduler so
// process loss lands deterministically between acceptance and the first claim.
func exerciseAsyncR10(t *testing.T, f *peerPairFixture, body evm.ConfirmBody, wire []byte, proof func(identity.APIAction, string, identity.MessageDigest) []byte, ch identity.MessageDigest, unlock func(*pairingHTTP)) {
	t.Helper()
	old := f.a
	old.localNode.taskWorker.Close()
	ref := body.Ref
	base := "/v1/transactions/" + ref.RequestID
	sigWire := proof(identity.ActionTransactionConfirm, "new-spend-confirm", ch)
	c := storage.PeerAdmission(context.Background())
	id, _ := cc.New()
	confirmProof, err := id.DecodeSignedAgentRequest(sigWire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.localNode.confirm.ConfirmAsyncMPC(c, evm.ConfirmRequest{Body: body, Proof: confirmProof}, rejectTransactionAudit{}); err == nil {
		t.Fatal("injected audit failure accepted R10")
	}
	if err := old.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		queued, err := tx.Transactions().AsyncMPCConfirmation(tx.Context(), ref)
		if err != nil {
			return err
		}
		j, err := tx.Transactions().GetJob(tx.Context(), ref)
		if err != nil {
			return err
		}
		if queued || j.State != job.Prepared {
			return core.ErrInvalidTransition
		}
		return nil
	}); err != nil {
		t.Fatal("partial R10 confirmation survived rollback", err)
	}
	packet, _ := json.Marshal(map[string][]byte{"body": wire, "proof": sigWire})
	start := time.Now()
	status, reply := old.send(t, old.agent, "POST", base+":confirm-async", packet, nil, nil)
	var accepted struct {
		RequestID string `json:"request_id"`
		State     string
		Committed bool `json:"confirmation_committed"`
	}
	if status != http.StatusAccepted || json.Unmarshal(reply, &accepted) != nil || accepted.RequestID != ref.RequestID || accepted.State != "ACCEPTED" || !accepted.Committed {
		t.Fatalf("async acceptance: %d %s", status, reply)
	}
	t.Logf("R10 durable HTTP 202 in %s", time.Since(start).Round(time.Millisecond))
	if status, _ := old.send(t, old.agent, "POST", base+":confirm", packet, nil, nil); status != http.StatusConflict {
		t.Fatal("mixed-mode replay", status)
	}
	old.agent.CloseIdleConnections()
	bRef := ref
	bRef.Wallet.InstanceID = f.b.f.cfg.InstanceID
	if err := f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		_, err := tx.Quota().Get(tx.Context(), bRef)
		if errors.Is(err, core.ErrNotFound) {
			return nil
		}
		return core.ErrInvalidTransition
	}); err != nil {
		t.Fatal("acceptance reached B", err)
	}
	var db *sqlite.Store
	switch s := old.s.(type) {
	case *sqlite.Store:
		db = s
	case *dropLocalCheckpoint:
		db = s.UnitOfWork.(*sqlite.Store)
	default:
		t.Fatal("unexpected fixture store")
	}
	reopened := reopenDrainedWallet(t, old, db)
	// B will finish, but A cannot store the first signature. Only B's sealed
	// delivery on the original session can supply the missing checkpoint.
	fault := &dropLocalCheckpoint{UnitOfWork: reopened}
	cfg := *old.f
	cfg.keys, err = NewKeyRuntime(fault, cfg.cfg.InstanceID, cfg.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cfg.keys.Close(context.Background()) })
	f.a = startPairingHTTP(t, fault, &cfg)
	f.a.pin = old.pin
	f.a.unsealOperation(t, "unseal-reopened-R10")
	if err := f.a.provider.(taskHost).TaskParticipant().ResumeAsyncMPC(c, ref); !errors.Is(err, core.ErrWalletLocked) {
		t.Fatal("worker admitted locked W1 after restart", err)
	}
	unlock(f.a)

	// The Agent is disconnected while A and B sign. Wait on the injected
	// lost-result checkpoint, without driving the task via Agent requests.
	deadline := time.Now().Add(time.Minute + 15*time.Second)
	for !fault.dropped.Load() {
		if time.Now().After(deadline) {
			t.Fatal("worker did not reach R10 signature checkpoint")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// An ACK on A proves the worker recovered, verified and published the
	// result while the Agent was still offline.
	for {
		err := f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			_, err := tx.Peering().Get(tx.Context(), ref.Wallet.InstanceID, peering.ResultReceived, ref.RequestID)
			return err
		})
		if err == nil {
			break
		}
		if !errors.Is(err, core.ErrNotFound) || !time.Now().Before(body.ValidUntil) {
			t.Fatal("R10 result ACK", err)
		}
		time.Sleep(time.Second)
	}
	queries, _ := cc.NewQueryCodec()
	q := evm.QueryBody{Environment: ref.Environment, Wallet: ref.Wallet, RequestID: ref.RequestID, OperationID: "poll-R10", Action: identity.ActionTransactionWait, TimeoutSeconds: 1}
	queryWire, _ := queries.EncodeQuery(q)
	queryHash, _ := queries.HashQuery(q)
	code, ans := f.a.send(t, f.a.agent, "GET", base+"/wait", nil, queryWire, proof(q.Action, string(q.OperationID), queryHash))
	var result evm.QueryResult
	if code != 200 || json.Unmarshal(ans, &result) != nil {
		t.Fatal("R10 wait", code)
	}
	view := result.Transaction
	if view == nil || view.State != "SIGNED" || view.Nonce != 10 || view.RequestID != ref.RequestID {
		t.Fatal("R10 recovered status", view)
	}
	cp := storedCommitment(t, f.a.s, ref.Wallet, ref.RequestID)
	plans, _ := cc.NewEVMPlanCodec()
	planHash, err := plans.HashPlan(body.Plan)
	if err != nil || cp.PlanHash != planHash || view.PlanHash != "0x"+hex.EncodeToString(planHash[:]) {
		t.Fatal("published R10 differs from Agent's confirmed plan", err)
	}
	read := evm.PayloadReadBody{Ref: ref, OperationID: "fetch-R10", PlanHash: planHash}
	rc, _ := cc.NewPayloadReadCodec()
	raw, _ := rc.EncodePayloadRead(read)
	rh, _ := rc.HashPayloadRead(read)
	sig := proof(identity.ActionTransactionSignedPayload, string(read.OperationID), rh)
	ledger := func() quota.Snapshot {
		var snap quota.Snapshot
		err := f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			var err error
			snap, err = tx.Quota().Snapshot(tx.Context(), quota.ScopeOf(bRef))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	before := ledger()
	count := 0
	for _, entry := range before.Entries {
		if entry.Slot.Nonce == 10 {
			count++
			if entry.Ref != bRef || entry.State != quota.Exposed || entry.EVM.NativeValue != apiAmount(t, "1") {
				t.Fatal("wrong R10 exposure")
			}
		}
	}
	if count != 1 {
		t.Fatal("R10 reservations", count)
	}
	for range 2 {
		code, ans := f.a.send(t, f.a.agent, "POST", base+":confirm-async", packet, nil, nil)
		if code != 202 || !bytes.Equal(ans, reply) {
			t.Fatalf("acceptance replay: %d %s", code, ans)
		}
		code, ans = f.a.send(t, f.a.agent, "GET", base+"/signed-payload", nil, raw, sig)
		var result struct {
			Raw  string `json:"raw_signed_transaction"`
			Hash string `json:"transaction_hash"`
		}
		if code != 200 || json.Unmarshal(ans, &result) != nil || result.Hash != view.TransactionHash {
			t.Fatal("R10 payload", code)
		}
		signed, err := hex.DecodeString(strings.TrimPrefix(result.Raw, "0x"))
		var tx types.Transaction
		if err != nil || tx.UnmarshalBinary(signed) != nil || tx.Nonce() != 10 || tx.Value().String() != "1" || tx.Hash().Hex() != result.Hash {
			t.Fatal("R10 payload mismatch")
		}
	}
	if !reflect.DeepEqual(ledger(), before) || storedCommitment(t, f.a.s, ref.Wallet, ref.RequestID) != cp {
		t.Fatal("replay changed quota or signature")
	}
	t.Logf("R10 original result fetched twice, nonce=10 value=1 wei ledger_version=%d", before.Head.Version)
}

// The protocol fixture rejects a reconciliation while B is running, then
// expires its pre-Gate step. Drive B reconciliation only after its session
// has durably stopped, independently of A's HTTP or worker outcome.
func exerciseAsyncTimeout(t *testing.T, f *peerPairFixture, wire, sig []byte, policy *boundSign) {
	t.Helper()
	ccodec, _ := cc.NewEVMConfirmationCodec()
	body, err := ccodec.DecodeConfirmation(wire)
	if err != nil {
		t.Fatal(err)
	}
	ref := body.Ref
	bRef := ref
	bRef.Wallet.InstanceID = f.b.f.cfg.InstanceID
	packet, _ := json.Marshal(map[string][]byte{"body": wire, "proof": sig})
	path := "/v1/transactions/" + ref.RequestID + ":confirm-async"
	if code, ans := f.a.send(t, f.a.agent, "POST", path, packet, nil, nil); code != 202 {
		t.Fatalf("async timeout acceptance: %d %s", code, ans)
	}
	ctx := storage.PeerAdmission(context.Background())
	b := f.b.provider.(taskHost).TaskParticipant()
	for {
		done := false
		err := f.b.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			c := tx.Context()
			receipt, err := tx.Peering().Get(c, bRef.Wallet.InstanceID, peering.SpendAuthorization, ref.RequestID)
			if errors.Is(err, core.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			session, err := tx.MPCSessions().Get(c, signing.MPCSessionForReceipt(receipt.Proof.Message.Header.BodyHash))
			if errors.Is(err, core.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			done = session.Record.State == mpcsession.Unknown || session.Record.State == mpcsession.Aborted
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
		if time.Now().After(body.ValidUntil) {
			t.Fatal("missing stopped B session")
		}
		time.Sleep(100 * time.Millisecond)
	}
	before := readPolicySignLedger(t, f.b.s, bRef)
	if before.Nonce != 10 || before.State != quota.Reserved || before.Gate || policy.n.Load() != 1 {
		t.Fatal("before release", before)
	}
	for range 2 {
		if err := b.ReconcilePolicyQuota(ctx, bRef, nil); err != nil {
			t.Fatal(err)
		}
	}
	after := readPolicySignLedger(t, f.b.s, bRef)
	if after.State != quota.Released || after.Gate || after.JournalSeq != before.JournalSeq+1 {
		t.Fatal("B release", after)
	}
	a := f.a.provider.(taskHost).TaskParticipant()
	if err := a.SyncQuotaDecision(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := a.ResumeAsyncMPC(ctx, ref); !errors.Is(err, core.ErrInvalidTransition) {
		t.Fatal("released request resumed", err)
	}
	if after != readPolicySignLedger(t, f.b.s, bRef) || policy.n.Load() != 1 {
		t.Fatal("replay reopened stopped session")
	}
	t.Log("R10 pre-Gate timeout: live release rejected, stopped session released exactly once")
}

func TestW1AsyncWalletLeaseRecovery(t *testing.T) { runMPCSign(t, true, "lease-recovery") }
