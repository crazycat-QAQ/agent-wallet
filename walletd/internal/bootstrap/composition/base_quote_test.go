//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

type quoteTestRPC struct {
	calls, policyCalls atomic.Int32
	missing, raised    atomic.Bool
	l1                 atomic.Int64
	receiptOperator    atomic.Int64
	omitPaidOperator   atomic.Bool
}

func (f *quoteTestRPC) reply(method string, params []json.RawMessage, base bool) (any, bool) {
	f.calls.Add(1)
	switch method {
	case "eth_estimateGas":
		return "0x5208", true
	case "eth_maxPriorityFeePerGas":
		if base {
			return "0xbebc200", true
		}
		return "0x1", true
	case "eth_call":
		var call map[string]string
		if len(params) != 2 || json.Unmarshal(params[0], &call) != nil {
			return nil, true
		}
		if strings.HasPrefix(call["data"], "0x"+hex.EncodeToString(crypto.Keccak256([]byte("getL1Fee(bytes)"))[:4])) {
			if f.raised.Load() {
				return fmt.Sprintf("0x%064x", 50000000000000), true
			}
			if fee := f.l1.Load(); fee != 0 {
				return fmt.Sprintf("0x%064x", fee), true
			}
			return fmt.Sprintf("0x%064x", 9000000000000), true
		}
		if len(params[1]) > 0 && params[1][0] == '{' {
			var block struct {
				BlockHash        string
				RequireCanonical bool
			}
			if json.Unmarshal(params[1], &block) != nil || len(block.BlockHash) != 66 || !block.RequireCanonical || f.omitPaidOperator.Load() {
				return nil, true
			}
			return fmt.Sprintf("0x%064x", f.receiptOperator.Load()), true
		}
		if f.missing.Load() {
			return nil, true
		}
		return fmt.Sprintf("0x%064x", 0), true
	}
	return nil, false
}

type dropPrepareResponse struct {
	transport http.RoundTripper
	captured  []byte
}

func (d *dropPrepareResponse) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := d.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("prepare status %d", resp.StatusCode)
	}
	d.captured, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return nil, io.ErrUnexpectedEOF
}

func TestBaseW1Settlement(t *testing.T) {
	for _, mode := range []string{"high", "low", "equal", "revert", "speedup", "original", "cancel"} {
		t.Run(mode, func(t *testing.T) { runMPCSign(t, true, "base-policy-final-"+mode) })
	}
}
func TestBaseW1PolicyAdmission(t *testing.T) {
	for _, mode := range []string{"exact", "excess", "missing", "a-higher", "hard-cap"} {
		t.Run(mode, func(t *testing.T) { runMPCSign(t, true, "base-policy-"+mode) })
	}
}
func TestBaseW1PrepareResponseLoss(t *testing.T) { runMPCSign(t, true, "base-quote") }

func exerciseLostBaseQuote(t *testing.T, h *pairingHTTP, wire, proof, nextProof []byte, rpc *quoteTestRPC) {
	t.Helper()
	packet, _ := json.Marshal(map[string][]byte{"body": wire, "proof": proof})
	const path = "/v1/transactions:prepare"
	rpc.missing.Store(true)
	if status, _ := h.send(t, h.agent, "POST", path, packet, nil, nil); status == 200 {
		t.Fatal("missing operator fee produced a prepared job")
	}
	rpc.missing.Store(false)
	drop := &dropPrepareResponse{transport: h.agent.Transport}
	client := &http.Client{Transport: drop, Timeout: h.agent.Timeout}
	_, err := client.Post("http://unix"+path, "application/json", bytes.NewReader(packet))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("did not lose committed response", err)
	}
	before := rpc.calls.Load()
	rpc.raised.Store(true)
	status, raw := h.send(t, h.agent, "POST", path, packet, nil, nil)
	if status != 200 || !bytes.Equal(bytes.TrimSpace(drop.captured), raw) || before != rpc.calls.Load() || rpc.policyCalls.Load() != 0 {
		t.Fatal("retry changed response or contacted RPC", status, string(raw))
	}
	var res evm.PrepareResult
	if json.Unmarshal(raw, &res) != nil || res.FeeQuote == nil {
		t.Fatal("missing CLI quote")
	}
	q := *res.FeeQuote
	if q.ChainID != "8453" || q.Nonce != 9 || q.ExecutionFee != apiAmount(t, "21000000000000") || q.L1DataFee != apiAmount(t, "9000000000000") || !q.OperatorFee.IsZero() || q.TotalFee != apiAmount(t, "30000000000000") || q.EstimatedNativeOutlay != apiAmount(t, "50030000000000000") {
		t.Fatal("incorrect W1 quote", q)
	}
	codec, _ := cc.NewEVMConfirmationCodec()
	conf, err := codec.DecodeConfirmation(res.ConfirmationBody)
	if err != nil {
		t.Fatal(err)
	}
	err = h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		rec, e := tx.Transactions().GetPrepared(tx.Context(), conf.Ref)
		if e != nil {
			return e
		}
		if rec.Job.Ref.RequestID != res.RequestID || hex.EncodeToString(rec.Job.Plan.Hash[:]) != res.PlanHash || rec.Plan.Parameters().Quote != q || !rec.Plan.Equal(conf.Plan) || rec.Plan.Value() != apiAmount(t, "50000000000000000") {
			return errors.New("SQLite plan/quote mismatch")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	freshPacket, _ := json.Marshal(map[string][]byte{"body": wire, "proof": nextProof})
	status, raw = h.send(t, h.agent, "POST", path, freshPacket, nil, nil)
	var fresh evm.PrepareResult
	if status != 200 || json.Unmarshal(raw, &fresh) != nil || fresh.RequestID == res.RequestID || fresh.FeeQuote == nil || fresh.FeeQuote.Nonce != 10 || fresh.FeeQuote.L1DataFee != apiAmount(t, "50000000000000") || fresh.FeeQuote.BlockNumber != 2 || fresh.FeeQuote.ExecutionFee != apiAmount(t, "35700000000000") || fresh.FeeQuote.TotalFee != apiAmount(t, "85700000000000") || rpc.policyCalls.Load() != 0 {
		t.Fatal("fresh request did not see new fee", status, string(raw))
	}

}

// Exercise the ordinary Agent contract. Only a verified SIGNED result lets
// the fixture proceed to authorizing the separate same-Nonce cancellation.
func confirmBaseOriginal(t *testing.T, f *peerPairFixture, id string, body, sig []byte, proof func(identity.APIAction, string, identity.MessageDigest) []byte) (int, []byte, []byte) {
	t.Helper()
	ccodec, _ := cc.NewEVMConfirmationCodec()
	confirm, err := ccodec.DecodeConfirmation(body)
	if err != nil || confirm.Ref.RequestID != id {
		t.Fatal("original Base confirmation", err)
	}
	plans, _ := cc.NewEVMPlanCodec()
	ph, err := plans.HashPlan(confirm.Plan)
	if err != nil {
		t.Fatal(err)
	}
	base := "/v1/transactions/" + id
	defer func() {
		if t.Failed() {
			logBaseGate(t, f, confirm.Ref)
		}
	}()
	packet, _ := json.Marshal(map[string][]byte{"body": body, "proof": sig})
	// Retain the fixture's existing client budget across acceptance and reads.
	deadline := time.Now().Add(f.a.agent.Timeout)
	if confirm.ValidUntil.Before(deadline) {
		deadline = confirm.ValidUntil
	}
	request := func(method, path string, packet, readBody, proof []byte) (int, []byte) {
		t.Helper()
		client := *f.a.agent
		client.Timeout = time.Until(deadline)
		if client.Timeout <= 0 {
			t.Fatal("Base original result unavailable within original budget")
		}
		return f.a.send(t, &client, method, path, packet, readBody, proof)
	}
	start := time.Now()
	acceptCode, ack := request("POST", base+":confirm-async", packet, nil, nil)
	var accepted struct {
		ID        string `json:"request_id"`
		State     string
		Committed bool `json:"confirmation_committed"`
	}
	if acceptCode != http.StatusAccepted || json.Unmarshal(ack, &accepted) != nil || accepted.ID != id || !accepted.Committed || accepted.State != "ACCEPTED" {
		t.Fatalf("Base original acceptance: HTTP %d state=%s", acceptCode, accepted.State)
	}
	t.Logf("Base original accepted in %v", time.Since(start).Round(time.Millisecond))
	query := evm.QueryBody{Action: identity.ActionTransactionRead, Environment: confirm.Ref.Environment, Wallet: confirm.Ref.Wallet, RequestID: id, OperationID: "read-base-original"}
	queries, _ := cc.NewQueryCodec()
	qw, err := queries.EncodeQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	qh, err := queries.HashQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	auth := proof(query.Action, string(query.OperationID), qh)
	var view *evm.TransactionView
	for {
		status, raw := request("GET", base, nil, qw, auth)
		if status == http.StatusServiceUnavailable || status == http.StatusConflict || status == http.StatusTooManyRequests {
			var failure struct{ Error struct{ Retryable bool } }
			if json.Unmarshal(raw, &failure) == nil && failure.Error.Retryable {
				time.Sleep(min(2*time.Second, time.Until(deadline)))
				continue
			}
		}
		var result evm.QueryResult
		if status != 200 || json.Unmarshal(raw, &result) != nil || result.Transaction == nil {
			t.Fatalf("Base original status read failed: HTTP %d", status)
		}
		view = result.Transaction
		if view.RequestID != id || view.Nonce != 9 || view.PlanHash != "0x"+hex.EncodeToString(ph[:]) {
			t.Fatal("Base original read returned a different plan")
		}
		if view.State == "SIGNED" {
			break
		}
		if view.State == "ABORTED" {
			t.Fatal("Base original closed without a signature")
		}
		time.Sleep(min(2*time.Second, time.Until(deadline)))
	}
	if view.TransactionHash == "" || view.QuotaState != string(quota.Exposed) {
		t.Fatal("Base original missing signed exposure")
	}
	rc, _ := cc.NewPayloadReadCodec()
	read := evm.PayloadReadBody{Ref: confirm.Ref, OperationID: "fetch-base-original", PlanHash: ph}
	rw, err := rc.EncodePayloadRead(read)
	if err != nil {
		t.Fatal(err)
	}
	rh, err := rc.HashPayloadRead(read)
	if err != nil {
		t.Fatal(err)
	}
	code, raw := request("GET", base+"/signed-payload", nil, rw, proof(identity.ActionTransactionSignedPayload, string(read.OperationID), rh))
	var payload struct {
		ID   string `json:"request_id"`
		Hash string `json:"transaction_hash"`
		Raw  string `json:"raw_signed_transaction"`
	}
	if code != 200 || json.Unmarshal(raw, &payload) != nil || payload.ID != id || payload.Hash != view.TransactionHash || !strings.HasPrefix(payload.Raw, "0x") {
		t.Fatal("Base original signed payload", code)
	}
	wire, e := hex.DecodeString(payload.Raw[2:])
	var tx types.Transaction
	if e != nil || tx.UnmarshalBinary(wire) != nil || tx.Hash().Hex() != payload.Hash || tx.Nonce() != 9 || tx.ChainId().String() != "8453" || tx.Value().String() != "50000000000000000" {
		t.Fatal("invalid signed Base original")
	}
	return acceptCode, ack, wire
}

// Read the original policy ledger while the fixture is still open, including
// when an HTTP request fails. A client-side timeout cannot establish Gate state.
func logBaseGate(t *testing.T, f *peerPairFixture, ref job.JobRef) {
	t.Helper()
	ref.Wallet.InstanceID = f.b.f.cfg.InstanceID
	err := f.b.s.WithinTransaction(storage.PeerAdmission(context.Background()), func(tx storage.TxPorts) error {
		c := tx.Context()
		entry, err := tx.Quota().Get(c, ref)
		if errors.Is(err, core.ErrNotFound) {
			t.Log("Base original B reservation missing")
			return nil
		}
		if err != nil {
			return err
		}
		if err = tx.Quota().Verify(c, ref); err != nil {
			return err
		}
		_, err = tx.Quota().Exposure(c, ref)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		t.Logf("Base original B ledger nonce=%d quota=%s gate=%t", entry.Slot.Nonce, entry.State, err == nil)
		return nil
	})
	if err != nil {
		t.Errorf("Base original B ledger unreadable: %v", err)
	}
}
