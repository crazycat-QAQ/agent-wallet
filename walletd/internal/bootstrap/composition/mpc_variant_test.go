//go:build linux || darwin

package composition

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
	"testing"
	"time"
)

func exerciseMPCVariant(t *testing.T, f *peerPairFixture, kind string, original evm.ConfirmBody, hash [32]byte, originalWire []byte, proof func(identity.APIAction, string, identity.MessageDigest) []byte, post func(string, []byte, []byte) (int, []byte), node *pairing.TaskParticipant, sim *apiChain, rpc evm.RPCSettings) {
	c := storage.PeerAdmission(context.Background())
	vc, _ := canonical.NewReplacementCodec()
	cc, _ := canonical.NewEVMConfirmationCodec()
	read, _ := canonical.NewPayloadReadCodec()
	ref := original.Ref
	checkBalance := func(op, native, gas string) evm.ChainQuota {
		t.Helper()
		qc, _ := canonical.NewQueryCodec()
		query := evm.QueryBody{Action: identity.ActionTransactionQuota, Wallet: ref.Wallet, Environment: ref.Environment, OperationID: core.OperationID(op)}
		raw, _ := qc.EncodeQuery(query)
		digest, _ := qc.HashQuery(query)
		code, data := f.a.send(t, f.a.agent, "GET", "/v1/quota", nil, raw, proof(query.Action, op, digest))
		var result evm.QueryResult
		if code != 200 || json.Unmarshal(data, &result) != nil || result.Quota == nil || len(result.Quota.Chains) != 1 {
			t.Fatalf("quota query %s: %d %s", op, code, data)
		}
		balance := result.Quota.Chains[0]
		if balance.Native != apiAmount(t, native) || balance.Gas != apiAmount(t, gas) {
			t.Fatalf("balance %s: want native=%s gas=%s, got %s", op, native, gas, data)
		}
		return balance
	}
	const remaining = "30000000000000000"
	lostReceipt := kind == "settle-cancel-lost"
	speedup := kind != "settle-cancel" && !lostReceipt
	base := original.Plan.Parameters().FeeContract == evm.AdditiveEstimateV1
	var before evm.ChainQuota
	if speedup {
		beforeGas := "42000"
		if base {
			beforeGas = "4200000000000"
		}
		before = checkBalance("quota-original", remaining, beforeGas)
	}
	p := original.Plan.Parameters()
	fees := evm.EIP1559FeeBounds{MaxGasLimit: p.GasLimit, MaxFeePerGas: apiAmount(t, "4"), MaxPriorityFeePerGas: apiAmount(t, "2")}
	if base {
		fees.MaxFeePerGas = apiAmount(t, "4000000000")
		fees.MaxPriorityFeePerGas = apiAmount(t, "400000000")
	}
	body := variant.PrepareBody{Source: ref, SourcePlanHash: hash, Generation: original.NonceGeneration, Kind: variant.Speedup}
	action := identity.ActionTransactionSpeedup
	path := ":speedup"
	to := original.Plan.To()
	amount := original.Plan.Value()
	if !speedup {
		body.Kind = variant.Cancel
		action = identity.ActionNonceRepairPrepare
		path = ":nonce-repair"
		to = p.From
		amount = quota.Zero()
		var a job.AgentBinding
		if e := f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			j, e := tx.Transactions().GetJob(tx.Context(), ref)
			a = j.Agent
			return e
		}); e != nil {
			t.Fatal(e)
		}
		grant := variant.Grant{Source: ref, GrantID: "w1-cancel", SourcePlanHash: hash, Generation: body.Generation, Kind: variant.Cancel, Fees: fees, TotalGas: apiAmount(t, "84000"), MaxVariants: 1, NativeMetadata: evm.PolicyAssetMetadata{Version: 1, Decimals: 18}, Agent: &a, ExpiresAt: identity.MessageTime(time.Now().Add(5 * time.Minute).UnixMilli())}
		if lostReceipt {
			grant.ExpiresAt = identity.MessageTime(time.Now().Add(10 * time.Second).UnixMilli())
		}
		if base {
			grant.FeeContract = p.FeeContract
			grant.TotalGas = apiAmount(t, "34200000000000")
		}
		h, e := vc.HashGrant(grant)
		if e != nil {
			t.Fatal(e)
		}
		pr := pairingProofIssued(t, f.a.s, f.a.f, identity.ActionNonceRepairGrant, "grant-cancel", h, time.Now().Add(-time.Second), identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID})
		if _, e = f.a.localNode.management.GrantRepair(c, grant, pr); e != nil {
			t.Fatal("grant", e)
		}
		body.GrantID = grant.GrantID
		body.GrantHash = h
	}
	binding := original.Plan.Header().Binding
	i, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: evm.IntentScope{FeeContract: p.FeeContract, Units: p.Units, Selection: binding.Selection, From: address.Ref{Wallet: ref.Wallet, AddressID: binding.AddressID}}, To: to, Amount: amount, Fees: fees})
	if e != nil {
		t.Fatal(e)
	}
	body.Intent, _ = evm.NativeIntent(i)
	h, e := vc.HashReplacement(body)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := vc.EncodeReplacement(body)
	code, out := post("/v1/transactions/"+ref.RequestID+path, raw, proof(action, "replace-first", h))
	var prepared evm.PrepareResult
	if code != 200 || json.Unmarshal(out, &prepared) != nil {
		t.Fatalf("prepare %d %s", code, out)
	}
	conf, e := cc.DecodeConfirmation(prepared.ConfirmationBody)
	if e != nil || conf.Plan.Parameters().Nonce != p.Nonce {
		t.Fatal("variant did not reuse nonce", e)
	}
	session, e := cc.HashConfirmation(conf)
	if e != nil {
		t.Fatal(e)
	}
	code, out = post("/v1/transactions/"+prepared.RequestID+":confirm", prepared.ConfirmationBody, proof(identity.ActionTransactionConfirm, "replace-confirm", session))
	if code != 200 {
		t.Fatalf("confirm %d %s", code, out)
	}
	policyVariant := conf.Ref
	policyVariant.Wallet.InstanceID = f.b.f.cfg.InstanceID
	pc, _ := canonical.NewEVMPlanCodec()
	ph, _ := pc.HashPlan(conf.Plan)
	reconcileVariant := func() evm.TransactionView {
		t.Helper()
		rc, _ := canonical.NewReconcileRequestCodec()
		path := "/v1/transactions/" + conf.Ref.RequestID + ":reconcile"
		wrong := evm.ReconcileBody{Ref: conf.Ref, OperationID: "wrong-variant-plan", PlanHash: hash}
		badBody, _ := rc.EncodeReconcile(wrong)
		badHash, _ := rc.HashReconcile(wrong)
		if status, data := post(path, badBody, proof(identity.ActionTransactionReconcile, string(wrong.OperationID), badHash)); status != 403 {
			t.Fatalf("accepted original plan for replacement %d %s", status, data)
		}
		b := evm.ReconcileBody{Ref: conf.Ref, OperationID: "reconcile-variant", PlanHash: ph}
		raw, _ := rc.EncodeReconcile(b)
		h, _ := rc.HashReconcile(b)
		auth := proof(identity.ActionTransactionReconcile, string(b.OperationID), h)
		var first evm.TransactionView
		for i := range 2 {
			var result evm.ReconcileResult
			status, data := post(path, raw, auth)
			if status != 200 || json.Unmarshal(data, &result) != nil || result.Transaction.RequestID != conf.Ref.RequestID {
				t.Fatalf("reconcile variant %d %s", status, data)
			}
			if i == 0 {
				first = result.Transaction
			} else if result.Transaction.QuotaState != first.QuotaState || result.Transaction.WinnerHash != first.WinnerHash || result.Transaction.ExecutionStatus != first.ExecutionStatus {
				t.Fatal("reconciliation changed the original decision on retry")
			}
		}
		return first
	}
	if speedup {
		gas := "0"
		if base && kind == "settle-speedup-original" {
			gas = "4200000000000"
		}
		after := checkBalance("quota-accelerated", remaining, gas)
		if before.Transactions != after.Transactions+1 || before.Rate != after.Rate+1 || before.Outstanding != after.Outstanding {
			t.Fatal("variant count, rate or physical slot", before, after)
		}
	} else {
		gas := "874000"
		if base {
			gas = "0"
		}
		checkBalance("quota-cancel-reserved", remaining, gas)
	}
	var lost [32]byte
	if lostReceipt {
		if e = f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			row, err := tx.Peering().Get(tx.Context(), policyVariant.Wallet.InstanceID, peering.SpendAuthorization, conf.Ref.RequestID)
			if err != nil || row.Body.State != "RESERVED" {
				t.Fatal("missing original reservation on B", err)
			}
			lost = row.Proof.Message.Header.BodyHash
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		if e = f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			r, err := tx.Replacements().Get(tx.Context(), conf.Ref)
			if err != nil || r.State != variant.Confirmed {
				t.Fatal("missing original confirmation", err)
			}
			_, err = tx.Peering().Get(tx.Context(), ref.Wallet.InstanceID, peering.SpendAuthorization, conf.Ref.RequestID)
			if !errors.Is(err, core.ErrNotFound) {
				t.Fatal("unexpected receipt on A", err)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		if time.Until(conf.ValidUntil) > 10*time.Second {
			t.Fatal("replacement outlived the grant")
		}
		time.Sleep(time.Until(conf.ValidUntil))
	}
	if kind == "settle-speedup-rollback" || lostReceipt {
		for range 2 {
			if e = node.ReconcilePolicyQuota(c, policyVariant, nil); e != nil {
				t.Fatal("release replacement", e)
			}
		}
		gas := "42000"
		if lostReceipt {
			gas = "958000"
		}
		checkBalance("quota-released", remaining, gas)
		if view := reconcileVariant(); view.QuotaState != string(quota.Released) || view.State != "ABORTED" || view.NonceFinalized {
			t.Fatalf("expected a released replacement and a live nonce: %+v", view)
		}
		if lostReceipt {
			if e = f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
				row, err := tx.Peering().Get(tx.Context(), ref.Wallet.InstanceID, peering.SpendAuthorization, conf.Ref.RequestID)
				if err != nil || row.Body.SourceHash != lost {
					t.Fatal("A did not recover B's original reservation", err)
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		}
		if e = f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			source := policyVariant
			source.RequestID = ref.RequestID
			root, e := tx.Quota().Get(tx.Context(), source)
			if e != nil {
				return e
			}
			failed, e := tx.Quota().Get(tx.Context(), policyVariant)
			if e != nil {
				return e
			}
			if root.State != quota.Exposed || failed.State != quota.Released {
				t.Fatal("incorrect release", root.State, failed.State)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		return
	}
	request := evm.PayloadReadBody{Ref: conf.Ref, OperationID: "get-original-variant", PlanHash: ph}
	rw, _ := read.EncodePayloadRead(request)
	rh, _ := read.HashPayloadRead(request)
	st, ans := f.a.send(t, f.a.agent, "GET", "/v1/transactions/"+prepared.RequestID+"/signed-payload", nil, rw, proof(identity.ActionTransactionSignedPayload, string(request.OperationID), rh))
	var payload struct {
		Raw string `json:"raw_signed_transaction"`
	}
	if st != 200 || json.Unmarshal(ans, &payload) != nil || len(payload.Raw) < 3 {
		t.Fatalf("read %d %s (confirm %s)", st, ans, out)
	}
	signed, e := hex.DecodeString(payload.Raw[2:])
	if e != nil {
		t.Fatal(e)
	}
	winner := policyVariant
	if kind == "settle-speedup-original" {
		winner.RequestID = ref.RequestID
		signed = originalWire
	}
	clientBroadcastRaw(t, rpc.Endpoint, "0x"+hex.EncodeToString(signed))
	var win types.Transaction
	if e = win.UnmarshalBinary(signed); e != nil {
		t.Fatal(e)
	}
	sim.set(&win, 3)
	ver, stop, e := newEVMChainEvidence(c, f.b.f.cfg.EVMRPCProfiles[0])
	if e != nil {
		t.Fatal(e)
	}
	defer stop()

	for range 2 {
		if e = node.ReconcilePolicyQuota(c, winner, map[chain.Selection]ports.ChainEvidenceVerifier{binding.Selection: ver}); e != nil {
			t.Fatal("winner", e)
		}
	}
	if e = f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		source := policyVariant
		source.RequestID = ref.RequestID
		for _, r := range []job.JobRef{source, policyVariant} {
			entry, e := tx.Quota().Get(tx.Context(), r)
			if e != nil {
				return e
			}
			if base {
				res, err := tx.Quota().MPCResolution(tx.Context(), r)
				if err != nil {
					return err
				}
				if r == winner {
					held := "34200000000000"
					if !speedup {
						held = "64200000000000"
					}
					actual := "39200000000000"
					if kind == "settle-speedup-original" {
						held = "30000000000000"
						actual = "35000000000000"
					}
					if res.Adjustment == nil || res.Adjustment.Held != apiAmount(t, held) || entry.Settlement.ActualGas != apiAmount(t, actual) {
						t.Fatal("wrong group charge", res.Adjustment, entry.Settlement)
					}
				} else if res.Winner != winner.RequestID || res.Adjustment != nil || !entry.Settlement.ActualGas.IsZero() {
					t.Fatal("sibling charged")
				}
			}
			if entry.State != quota.Settled || entry.Settlement.Superseded != (r != winner) {
				t.Fatalf("wrong winner: %+v", entry.Settlement)
			}
			if e = tx.Quota().Verify(tx.Context(), r); e != nil {
				return e
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if speedup {
		gas := "21000"
		if winner.RequestID == ref.RequestID {
			gas = "42000"
		}
		if base {
			gas = "0"
		}
		checkBalance("quota-settled", remaining, gas)
	} else {
		gas := "937000"
		if base {
			gas = "25000000000000"
		}
		checkBalance("quota-cancelled", "80000000000000000", gas)
	}
	view := reconcileVariant()
	expected := "EXECUTED"
	if winner != policyVariant {
		expected = "SUPERSEDED"
	}
	if view.QuotaState != string(quota.Settled) || !view.NonceFinalized || !view.Finalized || view.WinnerHash != win.Hash().Hex() || view.ExecutionStatus != expected {
		t.Fatalf("wrong MPC replacement finality: %+v", view)
	}
	for _, r := range []job.JobRef{conf.Ref, ref} {
		if e = f.a.localNode.management.TaskParticipant().SyncQuotaDecision(c, r); e != nil {
			t.Fatal("finalized decision on A", e)
		}
	}

	if e = f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		l, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
		if e != nil {
			return e
		}
		slot, e := tx.Nonces().Slot(tx.Context(), l.Account, l.Nonce)
		if e != nil {
			return e
		}
		cursor, e := tx.Nonces().Cursor(tx.Context(), l.Account)
		if e != nil {
			return e
		}
		if slot.State != evm.NonceFinalized || cursor.Outstanding != 0 {
			t.Fatal("nonce remained outstanding", slot.State, cursor.Outstanding)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}

}
