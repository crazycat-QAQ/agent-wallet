//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"math/big"
	"net"
	"net/http"
	"strings"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
	"testing"
	"time"
)

func clientBroadcastRaw(t *testing.T, url, raw string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": []string{raw}})
	request, e := http.NewRequest("POST", url, bytes.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Test-Client", "true")
	response, e := http.DefaultClient.Do(request)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("client broadcast", response.StatusCode)
	}
}

// Uses the same actual server, keys and ciphertext pipeline as ordinary txs.
func runVariantScenario(t *testing.T, f *managementFixture, client *http.Client, adminSocket, rpcURL string, sim *apiChain, original evm.ConfirmBody, originalRaw string, mode string, faults *signingFaultStore) {
	t.Helper()
	ctx := context.Background()
	ref := original.Ref
	plans, _ := canonical.NewEVMPlanCodec()
	sourceHash, _ := plans.HashPlan(original.Plan)
	vc, _ := canonical.NewReplacementCodec()
	cc, _ := canonical.NewEVMConfirmationCodec()
	readc, _ := canonical.NewPayloadReadCodec()
	rc, _ := canonical.NewReconcileRequestCodec()
	queryc, _ := canonical.NewQueryCodec()
	adminTransport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", adminSocket)
	}}
	defer adminTransport.CloseIdleConnections()
	adminClient := &http.Client{Transport: adminTransport, Timeout: 20 * time.Second}
	wire := func(c *http.Client, method, path string, body, proof []byte) json.RawMessage {
		t.Helper()
		var request *http.Request
		var e error
		if method == "GET" {
			request, e = http.NewRequest("GET", "http://unix"+path, nil)
		} else {
			data, _ := json.Marshal(struct {
				Body  []byte `json:"body"`
				Proof []byte `json:"proof"`
			}{body, proof})
			request, e = http.NewRequest("POST", "http://unix"+path, bytes.NewReader(data))
			request.Header.Set("Content-Type", "application/json")
		}
		if e != nil {
			t.Fatal(e)
		}
		if method == "GET" {
			request.Header.Set("X-Wallet-Body", base64.StdEncoding.EncodeToString(body))
			request.Header.Set("X-Wallet-Proof", base64.StdEncoding.EncodeToString(proof))
		}
		response, e := c.Do(request)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		var result json.RawMessage
		if e = json.NewDecoder(response.Body).Decode(&result); e != nil {
			t.Fatal(e)
		}
		for _, forbidden := range []string{"CANARY-management-wallet-password", "abandon abandon abandon", "Token\":", "WrappedWDK", "PRIVATE KEY"} {
			if bytes.Contains(result, []byte(forbidden)) {
				t.Fatal("sensitive material in response")
			}
		}
		if response.StatusCode != 200 {
			t.Fatal("variant wire", path, response.StatusCode, string(result))
		}
		return result
	}
	ownerProof := func(action identity.APIAction, op string, hash identity.MessageDigest) []byte {
		rule, _ := action.Permission()
		p := f.proof(t, core.OperationID(op), identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}, rule.BodyType, hash)
		raw, e := f.id.EncodeSignedOwnerCommand(p)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	agentProof := func(action identity.APIAction, op string, hash identity.MessageDigest) []byte {
		p := f.agentProof(t, action, op, ref.Wallet, hash)
		raw, e := f.id.EncodeSignedAgentRequest(p)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	qb := evm.QueryBody{Action: identity.ActionOwnerTransactionRead, Environment: ref.Environment, Wallet: ref.Wallet, RequestID: ref.RequestID, OperationID: "owner-inspect-original"}
	b, _ := queryc.EncodeQuery(qb)
	h, _ := queryc.HashQuery(qb)
	var inspected evm.QueryResult
	if e := json.Unmarshal(wire(adminClient, "GET", "/v1/admin/transactions/"+ref.RequestID, b, ownerProof(qb.Action, string(qb.OperationID), h)), &inspected); e != nil {
		t.Fatal(e)
	}
	if inspected.Transaction == nil || len(inspected.Plan) == 0 {
		t.Fatal("Owner cannot inspect original plan")
	}
	owner := strings.Contains(mode, "owner")
	fill := strings.Contains(mode, "fill")
	reuse := mode == "variant-reuse"

	var queued evm.ConfirmBody
	var queuedRaw string
	normalPrepare := func(op string, amount string) evm.PrepareResult {
		t.Helper()
		ic, _ := canonical.NewEVMIntentCodec()
		native, _ := original.Plan.NativeTransfer()
		source := evm.IntentScope{Selection: original.Plan.Header().Binding.Selection, From: address.Ref{Wallet: ref.Wallet, AddressID: original.Plan.Header().Binding.AddressID}}
		gas, _ := evm.NewGasLimit(21000)
		intent, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: source, To: native.To, Amount: apiAmount(t, amount), Fees: evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: apiAmount(t, "20"), MaxPriorityFeePerGas: apiAmount(t, "2")}})
		if e != nil {
			t.Fatal(e)
		}
		i, _ := evm.NativeIntent(intent)
		raw, _ := ic.EncodeIntent(i)
		h, _ := ic.HashIntent(i)
		var result evm.PrepareResult
		if e = json.Unmarshal(wire(client, "POST", "/v1/transactions:prepare", raw, agentProof(identity.ActionTransactionPrepare, op, h)), &result); e != nil {
			t.Fatal(e)
		}
		return result
	}
	normalSign := func(p evm.PrepareResult, op string) (evm.ConfirmBody, string) {
		t.Helper()
		c, e := cc.DecodeConfirmation(p.ConfirmationBody)
		if e != nil {
			t.Fatal(e)
		}
		h, _ := cc.HashConfirmation(c)
		result := wire(client, "POST", "/v1/transactions/"+p.RequestID+":confirm", p.ConfirmationBody, agentProof(identity.ActionTransactionConfirm, op+"-confirm", h))
		if !bytes.Contains(result, []byte(`"state":"SIGNED"`)) {
			t.Fatal("queued tx not signed")
		}
		hash, _ := plans.HashPlan(c.Plan)
		read := evm.PayloadReadBody{Ref: c.Ref, OperationID: core.OperationID(op + "-raw"), PlanHash: hash}
		raw, _ := readc.EncodePayloadRead(read)
		rh, _ := readc.HashPayloadRead(read)
		var payload map[string]string
		_ = json.Unmarshal(wire(client, "GET", "/v1/transactions/"+c.Ref.RequestID+"/signed-payload", raw, agentProof(identity.ActionTransactionSignedPayload, string(read.OperationID), rh)), &payload)
		return c, payload["raw_signed_transaction"]
	}
	reconcileAgent := func(c evm.ConfirmBody, op string) evm.ReconcileResult {
		t.Helper()
		hash, _ := plans.HashPlan(c.Plan)
		body := evm.ReconcileBody{Ref: c.Ref, OperationID: core.OperationID(op), PlanHash: hash}
		raw, _ := rc.EncodeReconcile(body)
		h, _ := rc.HashReconcile(body)
		var result evm.ReconcileResult
		if e := json.Unmarshal(wire(client, "POST", "/v1/transactions/"+c.Ref.RequestID+":reconcile", raw, agentProof(identity.ActionTransactionReconcile, op, h)), &result); e != nil {
			t.Fatal(e)
		}
		return result
	}
	if mode == "variant-race-cancel" {
		abortCodec, _ := canonical.NewEVMAbortCodec()
		abort := evm.AbortBody{Ref: original.Ref, PlanHash: sourceHash, Generation: original.NonceGeneration, JobVersion: 2, Reason: evm.AbortCancel}
		cancelBody, _ := abortCodec.EncodeAbort(abort)
		cancelHash, _ := abortCodec.HashAbort(abort)
		cancelProof := agentProof(identity.ActionTransactionCancel, "race-cancel", cancelHash)
		confirmBody, _ := cc.EncodeConfirmation(original)
		confirmHash, _ := cc.HashConfirmation(original)
		confirmProof := agentProof(identity.ActionTransactionConfirm, "race-confirm", confirmHash)
		start := make(chan struct{})
		results := make(chan int, 2)
		send := func(suffix string, body, proof []byte) {
			data, _ := json.Marshal(struct {
				Body  []byte `json:"body"`
				Proof []byte `json:"proof"`
			}{body, proof})
			<-start
			r, e := http.NewRequest("POST", "http://unix/v1/transactions/"+ref.RequestID+suffix, bytes.NewReader(data))
			if e != nil {
				results <- 0
				return
			}
			r.Header.Set("Content-Type", "application/json")
			response, e := client.Do(r)
			if e != nil {
				results <- 0
				return
			}
			_ = response.Body.Close()
			results <- response.StatusCode
		}
		go send(":cancel", cancelBody, cancelProof)
		go send(":confirm", confirmBody, confirmProof)
		close(start)
		first, second := <-results, <-results
		if first == 0 || second == 0 || first != 200 && second != 200 || first == 200 && second == 200 {
			t.Fatal("cancel/confirm race did not choose one", first, second)
		}
		if e := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			j, e := tx.Transactions().GetJob(tx.Context(), ref)
			if e != nil {
				return e
			}
			lease, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
			if e != nil {
				return e
			}
			slot, e := tx.Nonces().Slot(tx.Context(), lease.Account, lease.Nonce)
			if e != nil {
				return e
			}
			switch j.State {
			case job.Cancelled:
				if slot.State != evm.NonceReusable {
					t.Fatal("cancel did not free slot")
				}
				if _, e = tx.Quota().Exposure(tx.Context(), ref); !errors.Is(e, core.ErrNotFound) {
					t.Fatal("cancelled task crossed Gate")
				}
			case job.Signed:
				if slot.State != evm.NonceReserved {
					t.Fatal("signed slot freed")
				}
				entry, e := tx.Quota().Get(tx.Context(), ref)
				if e != nil {
					return e
				}
				if entry.State != quota.Exposed {
					t.Fatal("signed risk missing")
				}
			default:
				t.Fatal("race left invalid state", j.State)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		return
	}
	if fill || reuse {
		queued, queuedRaw = normalSign(normalPrepare("queued-next-prepare", "1"), "queued-next")
		nonce, _ := queued.Plan.Parameters().Nonce.Uint64()
		if nonce != 10 {
			t.Fatal("queued nonce changed", nonce)
		}
		aborts, _ := canonical.NewEVMAbortCodec()
		abort := evm.AbortBody{Ref: original.Ref, PlanHash: sourceHash, Generation: original.NonceGeneration, JobVersion: 2, Reason: evm.AbortCancel}
		raw, _ := aborts.EncodeAbort(abort)
		h, _ := aborts.HashAbort(abort)
		p := agentProof(identity.ActionTransactionCancel, "abort-before-sign", h)
		one := wire(client, "POST", "/v1/transactions/"+ref.RequestID+":cancel", raw, p)
		two := wire(client, "POST", "/v1/transactions/"+ref.RequestID+":cancel", raw, p)
		if !bytes.Equal(one, two) {
			t.Fatal("abort retry changed")
		}
		if e := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			slot, e := tx.Nonces().Slot(tx.Context(), queuedAccount(t, tx, queued.Ref), original.Plan.Parameters().Nonce)
			if e != nil {
				return e
			}
			if slot.State != evm.NonceReusable || slot.Generation != 1 {
				t.Fatal("unsigned slot not safely freed")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		if reuse {
			c, raw := normalSign(normalPrepare("reuse-hole-prepare", "2"), "reuse-hole")
			nonce, _ := c.Plan.Parameters().Nonce.Uint64()
			if nonce != 9 || c.NonceGeneration != 2 {
				t.Fatal("smallest hole not reused")
			}
			clientBroadcastRaw(t, rpcURL, raw)
			clientBroadcastRaw(t, rpcURL, queuedRaw)
			data, _ := hex.DecodeString(raw[2:])
			var tx types.Transaction
			_ = tx.UnmarshalBinary(data)
			sim.set(&tx, 3)
			if !reconcileAgent(c, "reused-finality").Transaction.Finalized {
				t.Fatal("reused nonce not finalized")
			}
			data, _ = hex.DecodeString(queuedRaw[2:])
			var queuedTransaction types.Transaction
			_ = queuedTransaction.UnmarshalBinary(data)
			sim.set(&queuedTransaction, 3)
			queuedResult := reconcileAgent(queued, "queued-finality")
			if !queuedResult.Transaction.Finalized {
				t.Fatal("queued transaction still blocked", queuedResult)
			}
			return
		}
	}
	if owner {
		fields := f.nextPolicy(t, ref.Wallet)
		fields.Agent.Status = identity.CredentialRevoked
		revoked, e := f.n.management.WritePolicy(ctx, f.policyRequest(t, fields, "variant-revoke-agent", 0), identity.ActionPolicyWrite)
		if e != nil {
			t.Fatal(e)
		}
		unlock := f.body(identity.ActionWalletUnlock, "variant-owner-unlock", &model.WalletView{WalletID: ref.Wallet.WalletID, Version: revoked.WalletVersion})
		unlock.InputID = "variant-owner-password-input-000001"
		if _, e = f.n.management.Unlock(ctx, f.request(t, unlock), model.Input{Password: f.password}); e != nil {
			t.Fatal(e)
		}
	}
	gas, _ := evm.NewGasLimit(21000)
	fees := evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: apiAmount(t, "22"), MaxPriorityFeePerGas: apiAmount(t, "3")}
	kind := variant.Speedup
	body := variant.PrepareBody{Source: ref, SourcePlanHash: sourceHash, Generation: original.NonceGeneration, Kind: kind}
	if owner || fill {
		kind = variant.Cancel
		if fill {
			kind = variant.Fill
		}
		body.Kind = kind
		grant := variant.Grant{Source: ref, GrantID: "owner-cancel-grant", SourcePlanHash: sourceHash, Generation: original.NonceGeneration, Kind: kind, Fees: fees, TotalGas: apiAmount(t, "1000000"), MaxVariants: 2, NativeMetadata: evm.PolicyAssetMetadata{Decimals: 18, Version: 1}, ExpiresAt: identity.MessageTime(time.Now().Add(10 * time.Minute).UnixMilli())}
		if !owner {
			var binding job.AgentBinding
			if e := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				j, e := tx.Transactions().GetJob(tx.Context(), ref)
				binding = j.Agent
				return e
			}); e != nil {
				t.Fatal(e)
			}
			grant.Agent = &binding
		}
		raw, _ := vc.EncodeGrant(grant)
		gh, _ := vc.HashGrant(grant)
		var result struct {
			ID   string   `json:"grant_id"`
			Hash [32]byte `json:"grant_hash"`
		}
		if e := json.Unmarshal(wire(adminClient, "POST", "/v1/admin/transactions/"+ref.RequestID+":repair-grant", raw, ownerProof(identity.ActionNonceRepairGrant, "grant-owner-cancel", gh)), &result); e != nil {
			t.Fatal(e)
		}
		body.GrantID = result.ID
		body.GrantHash = result.Hash
	}
	native, _ := original.Plan.NativeTransfer()
	to := native.To
	amount := native.Amount
	if owner || fill {
		to = original.Plan.Parameters().From
		amount = apiAmount(t, "0")
	}
	source := evm.IntentScope{Selection: original.Plan.Header().Binding.Selection, From: address.Ref{Wallet: original.Plan.Header().Binding.Wallet, AddressID: original.Plan.Header().Binding.AddressID}}
	intent, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: source, To: to, Amount: amount, Fees: fees})
	if e != nil {
		t.Fatal(e)
	}
	body.Intent, _ = evm.NativeIntent(intent)
	raw, _ := vc.EncodeReplacement(body)
	ph, _ := vc.HashReplacement(body)
	targetClient := client
	path := "/v1/transactions/" + ref.RequestID + ":speedup"
	proof := agentProof(identity.ActionTransactionSpeedup, "variant-prepare", ph)
	if fill {
		path = "/v1/transactions/" + ref.RequestID + ":nonce-repair"
		proof = agentProof(identity.ActionNonceRepairPrepare, "variant-prepare", ph)
	}
	if owner {
		targetClient = adminClient
		path = "/v1/admin/transactions/" + ref.RequestID + ":repair"
		proof = ownerProof(identity.ActionOwnerNonceRepairPrepare, "owner-variant-prepare", ph)
	}
	var prepared evm.PrepareResult
	if e = json.Unmarshal(wire(targetClient, "POST", path, raw, proof), &prepared); e != nil {
		t.Fatal(e)
	}
	confirmation, e := cc.DecodeConfirmation(prepared.ConfirmationBody)
	if e != nil {
		t.Fatal(e)
	}
	if confirmation.Plan.Parameters().Nonce != original.Plan.Parameters().Nonce {
		t.Fatal("new nonce for replacement")
	}
	ch, _ := cc.HashConfirmation(confirmation)
	target := prepared.RequestID
	proof = agentProof(identity.ActionTransactionConfirm, "variant-confirm", ch)
	path = "/v1/transactions/" + target + ":confirm"
	if owner {
		proof = ownerProof(identity.ActionOwnerNonceRepairConfirm, "owner-variant-confirm", ch)
		path = "/v1/admin/transactions/" + target + ":confirm-repair"
	}
	result := wire(targetClient, "POST", path, prepared.ConfirmationBody, proof)
	if strings.Contains(mode, "owner-reserve-") {
		var response struct {
			Variant       *evm.VariantOutcome `json:"variant"`
			Authorization []byte              `json:"authorization"`
			Status        string              `json:"authorization_status"`
			Error         *struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if e := json.Unmarshal(result, &response); e != nil {
			t.Fatal(e)
		}
		expectedStatus, expectedError := "NOT_AUTHORIZED", "QUOTA_INSUFFICIENT"
		if strings.HasSuffix(mode, "unknown") {
			expectedStatus, expectedError = "UNKNOWN", "COMMIT_UNKNOWN"
		}
		if response.Variant == nil || !response.Variant.ConfirmationCommitted || response.Status != expectedStatus || response.Error == nil || response.Error.Code != expectedError || len(response.Authorization) != 0 {
			t.Fatal("Owner repair lost authorization outcome", string(result))
		}
		if faults.gates.Load() != 1 || faults.puts.Load() != 1 {
			t.Fatal("uncertain/failed reservation reached private signing")
		}
		if e := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			entry, e := tx.Quota().Get(tx.Context(), confirmation.Ref)
			if strings.HasSuffix(mode, "unknown") {
				if e != nil || entry.State != quota.Reserved {
					t.Fatal("unknown reservation was not durably committed", e)
				}
			} else if !errors.Is(e, core.ErrNotFound) {
				t.Fatal("failed reservation did not roll back", e)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		result = wire(targetClient, "POST", path, prepared.ConfirmationBody, proof)
	}
	if mode == "variant-gate-unknown" || mode == "variant-save-fail" {
		if !bytes.Contains(result, []byte(`"state":"SIGNATURE_UNKNOWN"`)) {
			t.Fatal("variant fault not isolated", string(result))
		}
		again := wire(targetClient, "POST", path, prepared.ConfirmationBody, proof)
		if !bytes.Equal(result, again) {
			t.Fatal("variant uncertain retry changed")
		}
		if faults.gates.Load() != 2 {
			t.Fatal("variant got second Gate")
		}
		expectedPuts := int64(1)
		if mode == "variant-save-fail" {
			expectedPuts = 2
		}
		if faults.puts.Load() != expectedPuts {
			t.Fatal("variant retried private/save work")
		}
		if e = f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			r, e := tx.Replacements().Get(tx.Context(), confirmation.Ref)
			if e != nil {
				return e
			}
			if r.State != variant.Exposed {
				t.Fatal("unknown variant risk escaped")
			}
			entry, e := tx.Quota().Get(tx.Context(), r.Ref)
			if e != nil {
				return e
			}
			if entry.State != quota.Exposed {
				t.Fatal("unknown variant exposure released")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		return
	}
	if !bytes.Contains(result, []byte(`"state":"SIGNED"`)) {
		t.Fatal("variant not signed", string(result))
	}
	again := wire(targetClient, "POST", path, prepared.ConfirmationBody, proof)
	if !bytes.Equal(result, again) {
		t.Fatal("variant confirm retry changed")
	}
	hash, _ := plans.HashPlan(confirmation.Plan)
	read := evm.PayloadReadBody{Ref: confirmation.Ref, OperationID: "variant-raw-read", PlanHash: hash}
	raw, _ = readc.EncodePayloadRead(read)
	rh, _ := readc.HashPayloadRead(read)
	proof = agentProof(identity.ActionTransactionSignedPayload, "variant-raw-read", rh)
	path = "/v1/transactions/" + target + "/signed-payload"
	if owner {
		proof = ownerProof(identity.ActionOwnerNonceRepairPayload, "variant-raw-read", rh)
		path = "/v1/admin/transactions/" + target + "/repair-payload"
	}
	var payload map[string]string
	if e = json.Unmarshal(wire(targetClient, "GET", path, raw, proof), &payload); e != nil {
		t.Fatal(e)
	}
	var retried map[string]string
	_ = json.Unmarshal(wire(targetClient, "GET", path, raw, proof), &retried)
	if retried["raw_signed_transaction"] != payload["raw_signed_transaction"] {
		t.Fatal("variant raw changed")
	}
	encoded, e := hex.DecodeString(payload["raw_signed_transaction"][2:])
	if e != nil {
		t.Fatal(e)
	}
	var replacementTx types.Transaction
	if e = replacementTx.UnmarshalBinary(encoded); e != nil {
		t.Fatal(e)
	}
	if replacementTx.Nonce() != 9 || replacementTx.GasFeeCap().Cmp(big.NewInt(22)) != 0 {
		t.Fatal("wrong replacement")
	}
	if owner && (replacementTx.Value().Sign() != 0 || len(replacementTx.Data()) != 0) {
		t.Fatal("Owner repair widened")
	}
	if !owner {
		var attempt string
		if e = f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			cert, e := tx.Replacements().Certificate(tx.Context(), confirmation.Ref, "EXPOSURE")
			attempt = cert.Body.AttemptID
			return e
		}); e != nil {
			t.Fatal(e)
		}
		bc, _ := canonical.NewBroadcastReportCodec()
		// A deliberately incorrect hash remains testimony; it cannot replace
		// the verified public hash or release either transaction's risk.
		hint := evm.NewTransactionHash([32]byte{9})
		report := evm.BroadcastReport{Ref: confirmation.Ref, ReportID: "variant-report", PlanHash: hash, Generation: confirmation.NonceGeneration, SigningAttemptID: attempt, Outcome: evm.BroadcastSubmitted, TransactionHash: &hint, Failure: evm.BroadcastNoFailure}
		raw, e := bc.EncodeBroadcastReport(report)
		if e != nil {
			t.Fatal(e)
		}
		rh, _ := bc.HashBroadcastReport(report)
		p := agentProof(identity.ActionTransactionReportBroadcast, "variant-report-proof", rh)
		one := wire(client, "POST", "/v1/transactions/"+target+":report-broadcast", raw, p)
		two := wire(client, "POST", "/v1/transactions/"+target+":report-broadcast", raw, p)
		if !bytes.Equal(one, two) {
			t.Fatal("variant report duplicated")
		}
		for _, list := range []bool{false, true} {
			b := evm.QueryBody{Action: identity.ActionTransactionRead, Environment: ref.Environment, Wallet: ref.Wallet, RequestID: target, OperationID: "variant-report-status"}
			path := "/v1/transactions/" + target
			if list {
				b.RequestID, b.OperationID, b.Limit = "", "variant-report-list", 100
				path = "/v1/transactions"
			}
			raw, _ := queryc.EncodeQuery(b)
			h, _ := queryc.HashQuery(b)
			var view evm.QueryResult
			if e := json.Unmarshal(wire(client, "GET", path, raw, agentProof(b.Action, string(b.OperationID), h)), &view); e != nil {
				t.Fatal(e)
			}
			current := view.Transaction
			if list {
				for i := range view.Transactions {
					if view.Transactions[i].RequestID == target {
						current = &view.Transactions[i]
						break
					}
				}
			}
			if current == nil || current.ClientBroadcast != "SUBMITTED" || current.TransactionHash != replacementTx.Hash().Hex() || current.QuotaState != string(quota.Exposed) || current.Finalized {
				t.Fatal("variant report missing or replaced chain authority", current)
			}
		}
		pending := reconcileAgent(confirmation, "variant-not-yet-broadcast")
		if pending.Transaction.ChainReason == "" || pending.Transaction.ChainReason != pending.Reason || pending.Transaction.Finalized || pending.Transaction.QuotaState != string(quota.Exposed) {
			t.Fatal("variant chain evidence reason missing or risk released", pending)
		}
	}
	if originalRaw != "" {
		clientBroadcastRaw(t, rpcURL, originalRaw)
	}
	clientBroadcastRaw(t, rpcURL, payload["raw_signed_transaction"])
	if fill {
		clientBroadcastRaw(t, rpcURL, queuedRaw)
		if confirmation.NonceGeneration != 2 {
			t.Fatal("fill did not claim new generation")
		}
	}
	winner := &replacementTx
	if mode == "variant-speedup-original" {
		data, _ := hex.DecodeString(originalRaw[2:])
		var old types.Transaction
		if e = old.UnmarshalBinary(data); e != nil {
			t.Fatal(e)
		}
		winner = &old
	}
	sim.set(winner, 3)
	reconcile := evm.ReconcileBody{Ref: confirmation.Ref, OperationID: "variant-finality", PlanHash: hash}
	raw, _ = rc.EncodeReconcile(reconcile)
	digest, _ := rc.HashReconcile(reconcile)
	proof = agentProof(identity.ActionTransactionReconcile, "variant-finality", digest)
	path = "/v1/transactions/" + target + ":reconcile"
	if owner {
		proof = ownerProof(identity.ActionOwnerNonceRepairReconcile, "variant-finality", digest)
		path = "/v1/admin/transactions/" + target + ":reconcile-repair"
	}
	var final evm.ReconcileResult
	if e = json.Unmarshal(wire(targetClient, "POST", path, raw, proof), &final); e != nil {
		t.Fatal(e)
	}
	if !final.Transaction.Finalized || final.Transaction.WinnerHash != winner.Hash().Hex() || final.Transaction.ChainReason != "" {
		t.Fatal("wrong winner", final)
	}
	if final.Transaction.ReceiptBlock == nil || final.Transaction.FinalityAnchor == nil || *final.Transaction.ReceiptBlock > *final.Transaction.FinalityAnchor {
		t.Fatal("replacement missing chain evidence", final.Transaction)
	}
	if e = f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		root, e := tx.Quota().Get(tx.Context(), ref)
		if fill {
			if !errors.Is(e, core.ErrNotFound) {
				t.Fatal("unsigned original invented a quota ledger")
			}
			root = quota.Entry{}
			e = nil
		} else if e != nil {
			return e
		}
		if e != nil {
			return e
		}
		child, e := tx.Quota().Get(tx.Context(), confirmation.Ref)
		if e != nil {
			return e
		}
		if !fill && root.Settlement == nil || child.Settlement == nil {
			t.Fatal("risk not converged")
		}
		held, _ := child.EVM.MaximumGasCost.Decimal()
		if final.Transaction.ReservedFeeWei != held {
			t.Fatal("wrong replacement reservation", final.Transaction)
		}
		if child.Settlement.Superseded {
			if final.Transaction.ActualFeeWei != "" || final.Transaction.TokenTransferProven != nil || final.Transaction.ReceiptSuccess != nil {
				t.Fatal("superseded replacement inherited the winner's evidence", final.Transaction)
			}
		} else if paid, _ := child.Settlement.ActualGas.Decimal(); final.Transaction.ActualFeeWei != paid || final.Transaction.ReceiptSuccess == nil || *final.Transaction.ReceiptSuccess != child.Settlement.Success {
			t.Fatal("execution and ledger disagree", final.Transaction)
		}
		if mode == "variant-speedup-original" && !child.Settlement.Superseded {
			t.Fatal("wrong old winner accounting")
		}
		if owner && !fill && !root.Settlement.Superseded {
			t.Fatal("cancel did not retire original risk")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func queuedAccount(t *testing.T, tx storage.TxPorts, ref job.JobRef) evm.NonceAccount {
	t.Helper()
	v, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
	if e != nil {
		t.Fatal(e)
	}
	return v.Account
}
