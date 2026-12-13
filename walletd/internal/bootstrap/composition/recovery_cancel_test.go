//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRecoveryCancelNonceNine(t *testing.T) { runMPCSign(t, true, "recovery-cancel") }
func TestRecoveryManifestExpiredAfterPolicyCommit(t *testing.T) {
	runMPCSign(t, true, "recovery-cancel-expired-manifest")
}
func TestRecoveryPossessionExpiredAfterPolicyCommit(t *testing.T) {
	runMPCSign(t, true, "recovery-cancel-expired-proof")
}
func TestRecoveryOriginalWinsNonceNine(t *testing.T) { runMPCSign(t, true, "recovery-cancel-original") }
func unlockReplacement(t *testing.T, f *peerPairFixture, x r.Transfer, h *pairingHTTP, op string) {
	t.Helper()
	c := storage.PeerAdmission(context.Background())
	pc, _ := cc.NewPeeringCodec()
	var e error
	ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: x.Freeze.Wallet}
	var cfg [32]byte
	if e = h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		v, e := tx.MPCConfigs().Active(tx.Context(), ref)
		cfg = v.Config
		return e
	}); e != nil {
		t.Fatal(e)
	}
	cmd := p.Command{Action: p.RecoveryUnlock, Environment: x.Freeze.Environment, Instance: ref.InstanceID, PairingID: f.pair, WalletID: ref.WalletID, Version: x.Binding.Version, OperationID: core.OperationID(op), Payload: binary.BigEndian.AppendUint32(cfg[:], 300)}
	hash, e := pc.HashPeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	pin := h.ensurePin(t)
	info, e := p.MPCUnlockInputInfo(hash, h.f.cfg.NodeRole, pin)
	if e != nil {
		t.Fatal(e)
	}
	pwd := testWalletPassword(h)
	if h == f.a {
		pwd = "new-A-wallet-password"
	}
	cmd.Possession = h.sealInput(t, pin, info, pwd, nil)
	if code, _, raw := cancelOwnerCall(t, h, cmd); code != 200 {
		t.Fatal("unlock", h.f.cfg.NodeRole, code, string(raw))
	}
}
func exerciseRecoveryCancel(t *testing.T, f *peerPairFixture, x r.Transfer, sim *apiChain, rpc string, original []byte, originalWins bool, evidence *releaseCapture, fault string) {
	c := storage.PeerAdmission(context.Background())
	ic, _ := cc.New()
	var e error
	// CREATE1 and replacement used the original instance lease. As part of
	// opening C4, Owner unseals B and unlocks the wallet with fresh proofs.
	// Otherwise an old five-minute instance lease can expire during delivery.
	previous, err := f.b.f.keys.InstanceLocker().Status(c, x.Freeze.Policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("B instance lease before recovery unlock: unlocked=%t remaining=%s", previous.Unlocked, time.Until(previous.ExpiresAt).Round(time.Second))
	f.b.unsealOperation(t, "unseal-policy-for-recovery")
	unlockReplacement(t, f, x, f.a, "unlock-replacement")
	unlockReplacement(t, f, x, f.b, "unlock-replacement")
	gas, _ := evm.NewGasLimit(21000)
	recipient, e := base64.StdEncoding.DecodeString(f.a.pin.RecipientPublicKey)
	if e != nil {
		t.Fatal(e)
	}
	q := app.CancellationQuote{RecipientPublic: [32]byte(recipient), RecipientVersion: f.a.ensurePin(t).Version, ID: "W1-cancel-batch", Recovery: x.Freeze.ID, Expiry: identity.MessageTime(time.Now().Add(3 * time.Minute).UnixMilli()), TotalGas: apiAmount(t, "83999"), Fees: evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: apiAmount(t, "4"), MaxPriorityFeePerGas: apiAmount(t, "2")}}
	prep := func() (int, p.Result, []byte) {
		raw, _ := json.Marshal(q)
		cmd := p.Command{Action: p.PrepareCancellations, Environment: x.Freeze.Environment, Instance: x.Freeze.Policy, PairingID: f.pair, WalletID: x.Freeze.Wallet, Version: x.Binding.Version, OperationID: "prepare-W1-cancel", Payload: raw}
		return cancelOwnerCall(t, f.b, cmd)
	}
	if code, _, _ := prep(); code == 200 {
		t.Fatal("insufficient gas accepted")
	}
	awaitMaintenance(t, f.b, "owner-recovery", func(tx storage.TxPorts) (bool, error) {
		ref := core.WalletRef{InstanceID: x.Freeze.Policy, WalletID: x.Freeze.Wallet}
		v, e := tx.Recovery().Check(tx.Context(), ref, "recovery", string(x.Freeze.ID))
		if e != nil {
			return false, e
		}
		snap, e := tx.Quota().Snapshot(tx.Context(), quota.Scope{Environment: x.Freeze.Environment, Wallet: ref})
		if e != nil {
			return false, e
		}
		for _, entry := range snap.Entries {
			if entry.Source == quota.SourceRecoveryCancel {
				return false, core.ErrInvalidTransition
			}
		}
		return v.State == "WAITING_OWNER_BUDGET", nil
	})
	q.TotalGas = apiAmount(t, "84000")
	code, prepared, raw := prep()
	if code != 200 {
		t.Fatal("prepare", code, string(raw))
	}
	var batch r.CancellationBatch
	if json.Unmarshal(prepared.Payload, &batch) != nil || len(batch.Plans) != 1 || batch.Plans[0].Nonce != 9 {
		t.Fatal("nonce group", prepared)
	}
	hash, e := batch.Digest()
	if e != nil {
		t.Fatal(e)
	}
	var head identity.CommandChainHead
	if e = f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		var e error
		head, e = tx.Replay().GetOwnerHead(tx.Context(), x.Freeze.Policy)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	msg := identity.RecoveryCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainRecoveryCommand, Environment: batch.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: batch.Policy, WalletID: batch.Wallet}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: "recovery.cancel.confirm.v1", BodyHash: hash}, MessageID: string(batch.ID), Request: identity.RequestBinding{RequestID: string(batch.ID), IdempotencyKey: string(batch.ID)}, CommandSequence: head.Sequence + 1, PreviousCommandHash: head.CommandHash, IssuedAt: identity.MessageTime(time.Now().Add(-time.Second).UnixMilli()), Expiry: batch.Expiry}
	dig, e := ic.HashRecoveryCommand(msg)
	if e != nil {
		t.Fatal(e)
	}
	proof := identity.SignedRecoveryCommand{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(key, dig[:]))}
	sig, _ := ic.EncodeSignedRecoveryCommand(proof)
	var receipts [][]byte
	var lostAcceptance []byte
	for _, h := range []*pairingHTTP{f.b, f.b, f.a, f.a} {
		attach := [][]byte{}
		if h == f.a {
			attach = receipts
		}
		body, _ := json.Marshal(map[string]any{"batch": batch, "proof": sig, "receipts": attach})
		if h == f.a && lostAcceptance == nil {
			drop := &dropPrepareResponse{transport: h.client.Transport}
			client := *h.client
			client.Transport = drop
			start := time.Now()
			_, err := client.Post("http://unix/v1/admin/recovery/cancellations:confirm", "application/json", bytes.NewReader(body))
			if !errors.Is(err, io.ErrUnexpectedEOF) || len(drop.captured) == 0 {
				t.Fatal("did not lose committed acceptance", err)
			}
			lostAcceptance = bytes.TrimSpace(drop.captured)
			t.Logf("A committed acceptance in %s; client lost response", time.Since(start).Round(time.Millisecond))
			continue
		}
		code, raw := h.send(t, h.managementClient(), "POST", "/v1/admin/recovery/cancellations:confirm", body, nil, nil)
		if code != 200 {
			t.Fatal("confirm", h.f.cfg.NodeRole, code, string(raw))
		}
		if h == f.b {
			var result p.Result
			if json.Unmarshal(raw, &result) != nil || json.Unmarshal(result.Payload, &receipts) != nil || len(receipts) != 1 {
				t.Fatal("missing receipt")
			}
		} else {
			if !bytes.Equal(lostAcceptance, raw) {
				t.Fatal("retry changed accepted task")
			}
			var accepted p.Result
			var ids []string
			if json.Unmarshal(raw, &accepted) != nil || accepted.State != "CANCELLATIONS_CONFIRMED" || accepted.Hash != string(batch.ID) || json.Unmarshal(accepted.Payload, &ids) != nil || len(ids) != 1 || ids[0] != r.CancellationID(hash, 0) {
				t.Fatal("unstable task receipt", code, accepted.State)
			}
		}
	}

	id := r.CancellationID(hash, 0)
	if originalWins {
		// A will lose its first checkpoint. B must retain the existing
		// result even when chain state changes immediately after exposure.
		policyRef := job.JobRef{Environment: batch.Environment, Wallet: core.WalletRef{InstanceID: batch.Policy, WalletID: batch.Wallet}, RequestID: id}
		sim.mu.Lock()
		sim.cancelGateCommitted = func() bool {
			err := f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
				_, err := tx.Quota().Exposure(tx.Context(), policyRef)
				return err
			})
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				t.Errorf("cancel Gate lookup: %v", err)
			}
			return err == nil
		}
		sim.mu.Unlock()
	}

	query := app.CancellationQuery{Request: id, Recovery: batch.Recovery}
	call := func(h *pairingHTTP, action p.Action, op string) (int, p.Result, []byte) {
		raw, _ := json.Marshal(query)
		return cancelOwnerCall(t, h, p.Command{Action: action, Instance: h.f.cfg.InstanceID, Environment: batch.Environment, WalletID: batch.Wallet, PairingID: f.pair, Version: x.Binding.Version, OperationID: core.OperationID(op), Payload: raw})
	}
	// A initially has no scheduled peer endpoints in this fixture. Both HTTP
	// confirmations have returned. Polling alone cannot create a session.
	code, res, out := call(f.a, p.CancelPayload, "queued-cancel")
	if code != 200 || res.State != "ACCEPTED" || res.Hash != id || len(res.Payload) != 0 {
		t.Fatalf("expected accepted cancellation, got %d %s", code, out)
	}
	// Lose the caller and all A process state. Configure the peer endpoint on
	// the reopened node so the normal production worker discovers the same row.
	old := f.a
	var db *sqlite.Store
	if originalWins {
		db = old.s.(*dropLocalCheckpoint).UnitOfWork.(*sqlite.Store)
	} else {
		db = old.s.(*sqlite.Store)
	}
	freshDB := reopenDrainedWallet(t, old, db)
	cfg := *old.f
	cfg.cfg.PeerEndpoints = map[string]string{"policy": "https://" + f.server.Address()}
	cfg.cfg.WorkerSchedule.Tasks = map[string]config.TaskSchedule{"recovery-cancellations": {IntervalSeconds: 1}}
	var store storage.UnitOfWork = freshDB
	if originalWins {
		store = &dropLocalCheckpoint{UnitOfWork: freshDB}
	}
	cfg.keys, e = NewKeyRuntime(store, cfg.cfg.InstanceID, cfg.cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cfg.keys.Close(context.Background()) })
	f.a = startPairingHTTP(t, store, &cfg)
	f.a.reconnectAgent(old.agent)
	f.a.pin = old.pin
	f.a.unsealOperation(t, "reopen-cancel-worker")
	unlockReplacement(t, f, x, f.a, "unlock-pending-cancel")
	lastState := ""
	for seq := 0; ; seq++ {
		code, res, out = call(f.a, p.CancelPayload, fmt.Sprintf("fetch-cancel-%d", seq))
		if code != 200 {
			t.Fatal("payload status", code, string(out))
		}
		if res.State != lastState {
			t.Log("Owner polled original task", res.State)
			lastState = res.State
		}
		if res.State == "SIGNED" {
			break
		}
		if (res.State != "ACCEPTED" && res.State != "SIGNING" && res.State != "RESULT_UNAVAILABLE") || len(res.Payload) != 0 || res.Hash != id {
			t.Fatal("invalid pending response", res.State)
		}
		if time.Now().UnixMilli() >= int64(batch.Expiry) {
			t.Fatal("original approved job did not deliver", res.State)
		}
		time.Sleep(time.Second)
	}
	// Wait for the original ACK as well as the signed payload; fetching it may
	// race the worker finishing delivery. Each poll reads only local evidence.
	for {
		err := f.a.s.WithinTransaction(c, func(u storage.TxPorts) error {
			_, err := u.Peering().Get(u.Context(), cfg.cfg.InstanceID, p.ResultReceived, id)
			return err
		})
		if err == nil {
			break
		}
		if !errors.Is(err, core.ErrNotFound) || time.Now().UnixMilli() >= int64(batch.Expiry) {
			t.Fatal("original cancellation ACK", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	sim.mu.Lock()
	sim.cancelGateCommitted = nil
	sim.mu.Unlock()
	// A stale work claim and a duplicate confirm must reuse the same result.
	approved := job.JobRef{Environment: batch.Environment, Wallet: core.WalletRef{InstanceID: batch.Local, WalletID: batch.Wallet}, RequestID: id}
	cp := storedCommitment(t, f.a.s, approved.Wallet, id)
	if err := f.a.provider.(taskHost).TaskParticipant().ResumeCancellation(c, approved); err != nil {
		t.Fatal(err)
	}
	again, _ := json.Marshal(map[string]any{"batch": batch, "proof": sig, "receipts": receipts})
	code, reply := f.a.send(t, f.a.client, "POST", "/v1/admin/recovery/cancellations:confirm", again, nil, nil)
	if code != 200 || !bytes.Equal(reply, lostAcceptance) || storedCommitment(t, f.a.s, approved.Wallet, id) != cp {
		t.Fatal("duplicate task changed after signing")
	}
	if err := f.b.s.WithinTransaction(c, func(u storage.TxPorts) error {
		bRef := approved
		bRef.Wallet.InstanceID = batch.Policy
		snap, e := u.Quota().Snapshot(u.Context(), quota.ScopeOf(bRef))
		if e != nil {
			return e
		}
		count := 0
		for _, entry := range snap.Entries {
			if entry.Source == quota.SourceRecoveryCancel {
				count++
				if entry.Ref != bRef || entry.State != quota.Exposed || entry.Slot.Nonce != 9 || entry.EVM.MaximumGasCost != q.TotalGas {
					return core.ErrScopeMismatch
				}
			}
		}
		gate, e := u.Quota().Exposure(u.Context(), bRef)
		if e != nil {
			return e
		}
		if count != 1 || gate.Exposure.Receipt.Request.MPC == nil || gate.Exposure.Receipt.Request.MPC.SessionID != cp.SessionID || gate.Exposure.Receipt.Request.PlanHash != cp.PlanHash {
			return core.ErrScopeMismatch
		}
		return u.Quota().Verify(u.Context(), bRef)
	}); err != nil {
		t.Fatal("B cancellation exposure", err)
	}
	if originalWins && !f.a.s.(*dropLocalCheckpoint).dropped.Load() {
		t.Fatal("lost checkpoint path not exercised")
	}
	var payload app.CancellationPayload
	if json.Unmarshal(res.Payload, &payload) != nil {
		t.Fatal("cancel payload")
	}
	rawCancel, e := hex.DecodeString(strings.TrimPrefix(payload.Raw, "0x"))
	if e != nil {
		t.Fatal(e)
	}
	var tx types.Transaction
	if e = tx.UnmarshalBinary(rawCancel); e != nil || tx.Hash().Hex() != payload.Expected || tx.Nonce() != 9 || tx.Value().Sign() != 0 || len(tx.Data()) != 0 || tx.To() == nil {
		t.Fatal("bad signed cancel", e)
	}
	sender, e := types.Sender(types.LatestSignerForChainID(tx.ChainId()), &tx)
	if e != nil || *tx.To() != sender {
		t.Fatal("wrong sender", e)
	}
	query.Expected = payload.Expected
	query.Outcome = evm.BroadcastTimedOut
	if code, _, out := call(f.a, p.CancelReport, "report-cancel-timeout"); code != 200 {
		t.Fatal(code, string(out))
	}
	query.Expected = ""
	query.Outcome = ""
	clientBroadcastRaw(t, rpc, payload.Raw)
	if originalWins {
		clientBroadcastRaw(t, rpc, "0x"+hex.EncodeToString(original))
		tx = types.Transaction{}
		if e = tx.UnmarshalBinary(original); e != nil {
			t.Fatal(e)
		}
	}
	sim.set(&tx, 2)
	if code, res, out := call(f.b, p.CancelReconcile, "pending-cancel"); code != 200 || res.State != "RECOVERY_PENDING" {
		t.Fatal("premature finality", code, string(out))
	}
	var complete func(bool) (int, p.Result, []byte)
	delayed := strings.HasPrefix(fault, "recovery-cancel-expired-")
	if !delayed {
		complete = prepareRecoveryComplete(t, f, x, batch.Config, "")
	}
	if !delayed {
		if code, _, _ := complete(false); code == 200 {
			t.Fatal("unsettled exposure allowed Complete")
		}
	}
	sim.set(&tx, 3)
	var first quota.Snapshot
	for attempt := range 2 {
		code, res, out := call(f.b, p.CancelReconcile, "final-cancel")
		if code != 200 || res.State != "FINALIZED" {
			t.Fatal("finality", code, string(out))
		}
		var rec quota.MPCResolution
		if json.Unmarshal(res.Payload, &rec) != nil || rec.Final == nil || rec.Cancel == originalWins || rec.Final.OuterValueSpent.IsZero() == originalWins || rec.Final.ActualGas.IsZero() || rec.Final.TransactionHash != tx.Hash() {
			t.Fatal("wrong finalized settlement", rec)
		}
		wantGas := apiAmount(t, "63000") // 21000 gas at 3 wei for the cancellation
		if originalWins {
			wantGas = apiAmount(t, "42000") // 21000 gas at 2 wei for R9
		}
		wantValue := apiAmount(t, tx.Value().String())
		if rec.Final.ActualGas != wantGas || !rec.Final.Success || rec.Final.OuterValueSpent != wantValue || originalWins && tx.Value().String() != "50000000000000000" {
			t.Fatal("wrong W1 principal or fee")
		}
		var snap quota.Snapshot
		if err := f.b.s.WithinTransaction(c, func(u storage.TxPorts) error {
			var err error
			snap, err = u.Quota().Snapshot(u.Context(), quota.ScopeOf(rec.Ref))
			if err != nil {
				return err
			}
			var winners, superseded int
			for _, entry := range snap.Entries {
				if entry.Slot.Account.Address != batch.Plans[0].Sender || entry.Slot.Account.Chain != batch.Plans[0].Binding.Selection.Chain || entry.Slot.Nonce != 9 {
					continue
				}
				if err = u.Quota().Verify(u.Context(), entry.Ref); err != nil {
					return err
				}
				if entry.State != quota.Settled || entry.Settlement == nil {
					return core.ErrInvalidTransition
				}
				if entry.Ref == rec.Ref {
					if entry.Settlement.Superseded || entry.Settlement.ActualGas != rec.Final.ActualGas || entry.Settlement.Cancellation != rec.Cancel {
						return core.ErrScopeMismatch
					}
					winners++
				} else {
					other, err := u.Quota().MPCResolution(u.Context(), entry.Ref)
					if err != nil || other.Winner != rec.Ref.RequestID || !entry.Settlement.Superseded || !entry.Settlement.ActualGas.IsZero() {
						return core.ErrScopeMismatch
					}
					superseded++
				}
			}
			if winners != 1 || superseded != 1 {
				return core.ErrScopeMismatch
			}
			return nil
		}); err != nil {
			t.Fatal("B nonce-nine settlement", err)
		}
		if attempt == 0 {
			first = snap
		} else if !reflect.DeepEqual(snap, first) {
			t.Fatal("second reconciliation changed B ledger")
		}
		gasWei, _ := rec.Final.ActualGas.Decimal()
		t.Logf("nonce=9 cancel=%t principal_wei=%s fee_wei=%s ledger_version=%d", rec.Cancel, tx.Value(), gasWei, snap.Head.Version)
	}
	evidence.finish(t, f, approved, rpc, &tx, originalWins)
	if delayed {
		complete = prepareRecoveryComplete(t, f, x, batch.Config, fault)
	}
	if code, _, out := complete(true); code != 200 {
		t.Fatal("complete", code, string(out))
	}
	verifyNextRefresh(t, f, x, batch.Config)
}

func cancelOwnerCall(t *testing.T, h *pairingHTTP, cmd p.Command) (int, p.Result, []byte) {
	t.Helper()
	pc, _ := cc.NewPeeringCodec()
	raw, e := pc.EncodePeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := pc.HashPeerCommand(cmd)
	sig := pairingProofIssued(t, h.s, h.f, identity.APIAction(cmd.Action), string(cmd.OperationID), hash, time.Now().Add(-time.Second), identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: cmd.Instance, WalletID: cmd.WalletID})
	code, body := h.call(t, h.client, "POST", "/v1/admin/peer-control", raw, sig, "")
	var result p.Result
	if code == 200 && json.Unmarshal(body, &result) != nil {
		t.Fatal("invalid response")
	}
	return code, result, body
}

func prepareRecoveryComplete(t *testing.T, f *peerPairFixture, x r.Transfer, generation identity.MessageDigest, fault string) func(bool) (int, p.Result, []byte) {
	t.Helper()
	c := storage.PeerAdmission(context.Background())
	codec, _ := cc.NewPolicyManifestCodec()
	var fields policy.ManifestFields
	if e := f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		rec, e := tx.Peering().Get(tx.Context(), x.Freeze.Policy, p.PolicyRecord, string(x.Freeze.Wallet))
		if e != nil {
			return e
		}
		var ps struct{ Manifest []byte }
		if json.Unmarshal(rec.Body.Payload, &ps) != nil {
			return core.ErrStorageFailure
		}
		prev, e := codec.DecodeSignedManifest(ps.Manifest)
		if e != nil {
			return e
		}
		fields = prev.Manifest.Fields()
		fields.PolicyVersion++
		fields.PreviousPolicyHash, e = codec.HashManifest(prev.Manifest)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	old := fields.Agent
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{47}, 32))
	pub := identity.IdentityPublicKey(key[32:])
	fields.Agent.Key = identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}
	fields.Agent.AgentID = "W1-new-agent"
	fields.Agent.CredentialVersion = 1
	fields.Agent.BindingVersion++
	proofExpiry := time.Now().Add(2 * time.Minute).Truncate(time.Millisecond)
	if fault != "" {
		proofExpiry = time.Now().Add(4 * time.Second).Truncate(time.Millisecond)
		if strings.HasSuffix(fault, "manifest") {
			fields.ExpiresAt = identity.MessageTime(proofExpiry.UnixMilli())
		}
	}
	manifest, pop, _ := signMPCManifest(t, fields, 47, time.Now().Add(-time.Second), proofExpiry)
	v := app.Completion{Recovery: x.Freeze.ID, Config: generation, Manifest: manifest, Possession: pop, Recipient: f.a.ensurePin(t)}
	call := func(h *pairingHTTP, action p.Action, op string, peer []byte) (int, p.Result, []byte) {
		v.Peer = peer
		raw, _ := json.Marshal(v)
		return cancelOwnerCall(t, h, p.Command{Action: action, Environment: x.Freeze.Environment, Instance: h.f.cfg.InstanceID, PairingID: f.pair, OperationID: core.OperationID(op), WalletID: x.Freeze.Wallet, Version: x.Binding.Version, Payload: raw})
	}
	code, ready, out := call(f.a, p.CompletionReady, "W1-ready-complete", nil)
	if code != 200 {
		t.Fatal("completion ready", code, string(out))
	}
	return func(finish bool) (int, p.Result, []byte) {
		code, receipt, out := call(f.b, p.CompleteRecovery, "W1-complete-B", ready.Payload)
		if !finish || code != 200 {
			return code, receipt, out
		}
		if fault != "" {
			time.Sleep(time.Until(proofExpiry) + time.Millisecond)
			if code, _, _ := call(f.a, p.CompleteRecovery, "expired-first-attempt", receipt.Payload); code == 200 {
				t.Fatal("expired enrollment was accepted without fresh proof or Policy evidence")
			}
			if strings.HasSuffix(fault, "manifest") {
				pc, _ := cc.NewPeeringCodec()
				id, _ := cc.New()
				if err := f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
					row, err := tx.Peering().GetVersion(tx.Context(), x.Freeze.Policy, p.PolicyRecord, string(x.Freeze.Wallet), fields.PolicyVersion)
					if err != nil {
						return err
					}
					body, err := pc.EncodePeerRecord(row.Body)
					if err != nil {
						return err
					}
					sig, err := id.EncodeSignedPeerEnvelope(row.Proof)
					if err != nil {
						return err
					}
					v.PolicyEvidence, err = json.Marshal(map[string][]byte{"body": body, "proof": sig})
					return err
				}); err != nil {
					t.Fatal(err)
				}
				v.Possession = append(bytes.Clone(pop), 0)
				if code, _, _ := call(f.a, p.CompleteRecovery, "wrong-historical-proof", receipt.Payload); code == 200 {
					t.Fatal("mismatched enrollment proof accepted")
				}
				v.Possession = pop
			} else {
				proofExpiry = time.Now().Add(time.Minute)
				_, v.Possession, _ = signMPCManifest(t, fields, 47, time.Now().Add(-time.Millisecond), proofExpiry)
			}
		}
		for range 2 {
			code, _, out = call(f.a, p.CompleteRecovery, "W1-complete-A", receipt.Payload)
			if code != 200 {
				t.Fatal("complete A", code, string(out))
			}
		}
		ref := core.WalletRef{InstanceID: f.a.f.cfg.InstanceID, WalletID: x.Freeze.Wallet}
		if strings.HasSuffix(fault, "manifest") {
			return code, receipt, out
		}
		waitForReplacementPolicy(t, f.a, ref, f.pair, fields.PolicyVersion, manifest, proofExpiry)
		pc, _ := cc.NewPeeringCodec()
		unlockActive := func(h *pairingHTTP, op core.OperationID) {
			cmd := p.Command{Action: p.MPCWalletUnlock, Environment: x.Freeze.Environment, Instance: h.f.cfg.InstanceID, PairingID: f.pair, WalletID: x.Freeze.Wallet, Version: x.Binding.Version, OperationID: op, Payload: binary.BigEndian.AppendUint32(generation[:], 300)}
			hash, e := pc.HashPeerCommand(cmd)
			if e != nil {
				t.Fatal(e)
			}
			pin := h.ensurePin(t)
			info, _ := p.MPCUnlockInputInfo(hash, h.f.cfg.NodeRole, pin)
			pwd := testWalletPassword(h)
			if h == f.a {
				pwd = "new-A-wallet-password"
			}
			cmd.Possession = h.sealInput(t, pin, info, pwd, nil)
			if code, _, out := cancelOwnerCall(t, h, cmd); code != 200 {
				t.Fatal("ordinary unlock", code, string(out))
			}
		}
		for _, h := range []*pairingHTTP{f.a, f.b} {
			unlockActive(h, "unlock-active-C4")
		}
		id, _ := cc.New()
		mf := &managementFixture{cfg: f.a.f, id: id}
		dc, _ := cc.NewAddressDerivationCodec()
		agentProof := func(ag policy.AgentBinding, k ed25519.PrivateKey, action identity.APIAction, op string, hash identity.MessageDigest) []byte {
			proof := mf.agentProof(t, action, op, ref, hash)
			proof.Message.AgentID = ag.AgentID
			proof.Message.Header.KeyID = ag.Key.KeyID
			proof.Message.Header.CredentialVersion = core.StateVersion(ag.CredentialVersion)
			h, e := id.HashAgentRequest(proof.Message)
			if e != nil {
				t.Fatal(e)
			}
			proof.Signature = identity.MessageSignature(ed25519.Sign(k, h[:]))
			sig, _ := id.EncodeSignedAgentRequest(proof)
			return sig
		}
		agentCall := func(ag policy.AgentBinding, k ed25519.PrivateKey, action identity.APIAction, path, op string, raw []byte, hash identity.MessageDigest) (int, []byte) {
			sig := agentProof(ag, k, action, op, hash)
			wire, _ := json.Marshal(map[string][]byte{"body": raw, "proof": sig})
			return f.a.send(t, f.a.agent, "POST", path, wire, nil, nil)
		}
		derive := func(ag policy.AgentBinding, k ed25519.PrivateKey, op string) (int, []byte) {
			body := address.DeriveBody{Environment: x.Freeze.Environment, Wallet: ref, Selection: fields.Rules.EVM[0].Selection, OperationID: core.OperationID(op)}
			raw, _ := dc.EncodeDerivation(body)
			hash, _ := dc.HashDerivation(body)
			return agentCall(ag, k, identity.ActionAddressDerive, "/v1/wallets/W1/addresses:derive", op, raw, hash)
		}
		oldKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32))
		if status, raw := derive(old, oldKey, "old-after-complete"); status != http.StatusUnauthorized || !bytes.Contains(raw, []byte(`"code":"AUTHENTICATION_FAILED"`)) {
			t.Fatal("retired agent derive", status, string(raw))
		}
		status, raw := derive(fields.Agent, key, "new-after-complete")
		var derived address.DeriveResult
		if status != 200 || json.Unmarshal(raw, &derived) != nil {
			t.Fatal("new agent derive", status, string(raw))
		}
		rule := fields.Rules.EVM[0]
		native, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: evm.IntentScope{Selection: rule.Selection, From: address.Ref{Wallet: ref, AddressID: derived.AddressID}}, To: rule.Recipients[0], Amount: apiAmount(t, "1"), Fees: rule.Fees})
		if e != nil {
			t.Fatal(e)
		}
		intent, _ := evm.NativeIntent(native)
		ic, _ := cc.NewEVMIntentCodec()
		wire, _ := ic.EncodeIntent(intent)
		ih, _ := ic.HashIntent(intent)
		status, raw = agentCall(old, oldKey, identity.ActionTransactionPrepare, "/v1/transactions:prepare", "old-spend", wire, ih)
		if status != http.StatusUnauthorized || !bytes.Contains(raw, []byte(`"code":"AUTHENTICATION_FAILED"`)) {
			t.Fatal("retired agent prepare", status, string(raw))
		}
		status, raw = agentCall(fields.Agent, key, identity.ActionTransactionPrepare, "/v1/transactions:prepare", "new-spend", wire, ih)
		var prep evm.PrepareResult
		if status != 200 || json.Unmarshal(raw, &prep) != nil {
			t.Fatal("new prepare", status, string(raw))
		}
		confirm, _ := cc.NewEVMConfirmationCodec()
		body, e := confirm.DecodeConfirmation(prep.ConfirmationBody)
		if e != nil {
			t.Fatal(e)
		}
		ch, _ := confirm.HashConfirmation(body)
		nonce, _ := body.Plan.Parameters().Nonce.Uint64()
		if nonce != 10 {
			t.Fatal("new nonce", nonce)
		}
		func() {
			defer inspectRecoveredSpend(t, f, body.Ref)
			proof := func(action identity.APIAction, op string, hash identity.MessageDigest) []byte {
				return agentProof(fields.Agent, key, action, op, hash)
			}
			exerciseAsyncR10(t, f, body, prep.ConfirmationBody, proof, ch, func(h *pairingHTTP) { unlockActive(h, "unlock-reopened-C4") })
		}()
		return code, receipt, out
	}
}

// Complete installs the Owner manifest on B. The reopened A already has
// a policy-sync worker. Observe that worker's exact verified mirror before
// using the new Agent; an observer never drives a second concurrent pull.
func waitForReplacementPolicy(t *testing.T, a *pairingHTTP, ref core.WalletRef, pair string, version core.StateVersion, manifest []byte, expiry time.Time) {
	t.Helper()
	ctx, cancel := context.WithDeadline(storage.PeerAdmission(t.Context()), expiry)
	defer cancel()
	for {
		ready := false
		again, err := recoveryReadProbe(ctx, a.s, func(tx storage.TxPorts) error {
			row, err := tx.Peering().Get(tx.Context(), ref.InstanceID, p.PolicyRecord, string(ref.WalletID))
			if errors.Is(err, core.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			if row.Body.Version < version {
				return nil
			}
			var saved struct{ Manifest []byte }
			if row.Body.Version != version || row.Body.PairingID != pair || row.Body.State != "ACTIVE" || json.Unmarshal(row.Body.Payload, &saved) != nil || !bytes.Equal(saved.Manifest, manifest) {
				return core.ErrScopeMismatch
			}
			ready = true
			return nil
		})
		if err != nil && !again {
			t.Fatal("replacement policy mirror", err)
		}
		if err == nil && ready {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("replacement policy not mirrored by proof deadline", ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

func verifyNextRefresh(t *testing.T, f *peerPairFixture, x r.Transfer, generation identity.MessageDigest) {
	t.Helper()
	next := base.OwnerTask{Wallet: x.Binding, Pair: base.Authorization{PairingID: f.pair}, Destinations: x.Destinations}
	id, expires := approveRefreshGrant(t, f, next, generation, generation, "W1-after-replacement")
	ctx, cancel := context.WithDeadline(storage.PeerAdmission(t.Context()), expires)
	defer cancel()

	// The production worker owns F1. Both observers keep the original
	// signed deadline and can only read the two independent SQLite stores.
	var successor identity.MessageDigest
	for _, h := range []*pairingHTTP{f.a, f.b} {
		ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: x.Freeze.Wallet}
		lastState, lastStep := m.State(""), 0
		var active identity.MessageDigest
		for {
			prevState, prevStep := lastState, lastStep
			again, err := recoveryReadProbe(ctx, h.s, func(tx storage.TxPorts) error {
				c := tx.Context()
				row, e := tx.MPCSessions().Get(c, id)
				if e != nil {
					return e
				}
				op, e := tx.Refresh().Get(c, id)
				if e != nil {
					return e
				}
				if op.Descriptor != row.Record.Descriptor || op.Descriptor.Scope.WalletID != ref.WalletID || op.Descriptor.ExpiresAt != identity.MessageTime(expires.UnixMilli()) {
					return core.ErrScopeMismatch
				}
				lastState = row.Record.State
				for _, statement := range op.Statements {
					if statement.Step > lastStep {
						lastStep = statement.Step
					}
				}
				locked, e := tx.Refresh().Locked(c, ref)
				if e != nil || locked {
					return e
				}
				if op.Statements[m.RefreshDone-1].Step != m.RefreshDone {
					return core.ErrStorageFailure
				}
				rec, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
				if e != nil {
					return e
				}
				if rec.Descriptor != op.Descriptor || mat.Config == generation || mat.Config != op.Statements[m.RefreshDone-1].Config {
					return core.ErrScopeMismatch
				}
				_, old, e := tx.Refresh().Archived(c, ref, storage.ArchivedConfig{Config: generation})
				if e != nil {
					return e
				}
				if old.Config != generation || old.Public != mat.Public {
					return core.ErrScopeMismatch
				}
				active = mat.Config
				return nil
			})
			if err != nil && !again {
				t.Fatalf("%s original refresh state=%s last_step=%d: %v", ref.InstanceID, lastState, lastStep, err)
			}
			if err == nil && (prevState != lastState || prevStep != lastStep) {
				t.Logf("%s original refresh state=%s last_step=%d", ref.InstanceID, lastState, lastStep)
			}
			if !again && active != (identity.MessageDigest{}) {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("%s original refresh state=%s last_step=%d: %v", ref.InstanceID, lastState, lastStep, ctx.Err())
			case <-time.After(time.Second):
			}
		}
		if successor != (identity.MessageDigest{}) && successor != active {
			t.Fatal("different active successors")
		}
		successor = active
		t.Logf("%s original refresh state=%s last_step=%d, successor active, C4 archived", ref.InstanceID, lastState, lastStep)
	}
}

// SQLite can exhaust its admission wait before executing a read callback.
// A failed proof check or unknown COMMIT inside an admitted probe is final.
func recoveryReadProbe(ctx context.Context, db storage.UnitOfWork, read func(storage.TxPorts) error) (retry bool, err error) {
	entered := false
	err = db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		entered = true
		return read(tx)
	})
	return !entered && ctx.Err() == nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, core.ErrTransactionInUse)), err
}

// Hold the real SQLite transaction slot past its admission wait. The refresh
// grant remains live. Only the missed observation may be retried.
func TestRecoveredRefreshProbeAdmission(t *testing.T) {
	db, _ := namedNodeFixture(t, core.RoleLocal, "restore-probe")
	ctx := storage.PeerAdmission(t.Context())
	measure := func(storage.TxPorts) error { return nil }
	if err := db.WithinTransaction(ctx, func(storage.TxPorts) error {
		again, err := recoveryReadProbe(ctx, db, func(storage.TxPorts) error { t.Error("entered occupied slot"); return nil })
		if !again || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("busy probe: retry=%v err=%v", again, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if again, err := recoveryReadProbe(ctx, db, measure); again || err != nil {
		t.Fatal("following probe", again, err)
	}
	if again, err := recoveryReadProbe(ctx, db, func(storage.TxPorts) error { return context.DeadlineExceeded }); again || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("retried admitted failure", again, err)
	}
	expired, cancel := context.WithDeadline(ctx, time.Now())
	defer cancel()
	if again, err := recoveryReadProbe(expired, db, measure); again || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("retried expired grant", again, err)
	}
}

// Read each participant independently, even if the HTTP client observed EOF.
// A missing receipt and an unreadable ledger have different meanings.
func inspectRecoveredSpend(t *testing.T, f *peerPairFixture, ref job.JobRef) {
	t.Helper()
	ctx := storage.PeerAdmission(context.Background())
	var cp signing.SignatureCommitment
	err := f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		cp, e = tx.MPCSessions().Commitment(tx.Context(), ref.Wallet, ref.RequestID)
		return e
	})
	checkpoint := "present"
	if errors.Is(err, core.ErrNotFound) {
		checkpoint = "missing"
	} else if err != nil {
		checkpoint = "unreadable"
		t.Errorf("A Nonce 10 checkpoint lookup: %v", err)
	}
	ref.Wallet.InstanceID = f.b.f.cfg.InstanceID
	err = f.b.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		row, e := tx.Quota().Get(c, ref)
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		state := string(row.State)
		if errors.Is(e, core.ErrNotFound) {
			state = "missing"
		}
		gate, gateErr := tx.Quota().Exposure(c, ref)
		if gateErr != nil && !errors.Is(gateErr, core.ErrNotFound) {
			return gateErr
		}
		_, deliveryErr := tx.Peering().Get(c, ref.Wallet.InstanceID, p.ResultDelivery, ref.RequestID)
		if deliveryErr != nil && !errors.Is(deliveryErr, core.ErrNotFound) {
			return deliveryErr
		}
		t.Logf("Nonce 10 SQLite: A checkpoint=%s B quota=%s gate=%t delivery=%t trace=%s",
			checkpoint, state, gateErr == nil, deliveryErr == nil, op.RequestTraceID(ref.RequestID))
		if t.Failed() {
			return nil
		}
		if row.Slot.Nonce != 10 || row.State != quota.Exposed || gateErr != nil || cp.RequestID != ref.RequestID ||
			gate.Exposure.Receipt.Request.MPC == nil || gate.Exposure.Receipt.Request.MPC.SessionID != cp.SessionID ||
			gate.Exposure.Receipt.Request.PlanHash != cp.PlanHash {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if err != nil {
		t.Errorf("B Nonce 10 ledger: %v", err)
	}
}
