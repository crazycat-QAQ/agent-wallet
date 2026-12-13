package composition

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type ownerKeygenView struct {
	Latest     *storage.KeygenEvent  `json:"latest"`
	NextAction string                `json:"next_action"`
	NextCursor uint64                `json:"next_cursor"`
	Events     []storage.KeygenEvent `json:"events"`
	PeerStatus string                `json:"peer_status"`
	Policy     *struct {
		Command []byte       `json:"command"`
		Proof   []byte       `json:"proof"`
		Result  model.Result `json:"result"`
	} `json:"policy"`
}

func TestOwnerKeygenReadSignedBothNodesAndOfflineEvents(t *testing.T) {
	f := pairedPeerPair(t)
	d, _ := stageMPCPair(t, f)
	ctx := context.Background()
	makeQuery := func(op core.OperationID, action model.Action, payload []byte) model.Command {
		return model.Command{Action: action, Environment: d.Scope.Environment, Instance: d.Local.Device.Instance, PairingID: f.pair, OperationID: op, WalletID: d.Scope.WalletID, Version: d.Scope.WalletBindingVersion, Payload: payload}
	}
	read := func(q model.Command) (model.Result, ownerKeygenView) {
		t.Helper()
		code, out, body := peerOwnerCall(t, f.a, q, identity.ActionOwnerKeygenRead)
		var view ownerKeygenView
		if code != 200 || len(out.Receipt) == 0 || json.Unmarshal(out.Payload, &view) != nil {
			t.Fatalf("owner read: HTTP %d %s", code, body)
		}
		return out, view
	}
	q := makeQuery("owner-task-status", model.KeygenInspect, []byte(d.Scope.Operation.WalletCreationID))
	q.Profile = "policy"
	codec, _ := canonicalcbor.NewPeeringCodec()
	firstBody, _ := codec.EncodePeerCommand(q)
	signed := signedKeygenQuery(t, f.a, q, identity.ActionOwnerKeygenRead)
	code, firstResult := f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", firstBody, signed.Proof, "")
	var out model.Result
	var view ownerKeygenView
	if code != 200 || json.Unmarshal(firstResult, &out) != nil || json.Unmarshal(out.Payload, &view) != nil {
		t.Fatal("initial signed read", code)
	}
	if out.State != "KEYGEN_SESSION_STATUS" || view.Latest == nil || view.Latest.State != m.Created || view.Latest.SessionID != d.Scope.SessionID || view.Policy == nil || view.PeerStatus != "VERIFIED" || len(view.Policy.Result.Receipt) == 0 {
		t.Fatal("missing independent A/B receipts", view)
	}
	bCommand, e := codec.DecodePeerCommand(view.Policy.Command)
	if e != nil || bCommand.Action != model.KeygenPeerState || string(bCommand.Payload) != d.Scope.Operation.WalletCreationID || bCommand.Instance != d.Policy.Device.Instance || len(view.Policy.Proof) == 0 {
		t.Fatal("wrong B receipt binding", e)
	}
	feed := makeQuery("owner-event-first", model.KeygenEvents, make([]byte, 8))
	_, first := read(feed)
	if len(first.Events) != 1 || first.Events[0] != *view.Latest || first.NextCursor != first.Events[0].Cursor {
		t.Fatal("first cursor", first)
	}
	testRunning(t, f.a, d.Scope.SessionID)
	if e = f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		return tx.MPCSessions().Interrupt(tx.Context(), identity.MessageTime(d.CreatedAt+100))
	}); e != nil {
		t.Fatal(e)
	}
	feed.OperationID = "owner-event-next"
	binary.BigEndian.PutUint64(feed.Payload, first.NextCursor)
	_, next := read(feed)
	if len(next.Events) != 4 || next.Events[3].State != m.Unknown || !next.Events[3].StartAllocated || next.Events[3].Failure != m.ProcessRestarted {
		t.Fatal("missed changes", next)
	}
	feed.OperationID = "owner-event-empty"
	binary.BigEndian.PutUint64(feed.Payload, next.NextCursor)
	_, empty := read(feed)
	if len(empty.Events) != 0 || empty.NextCursor != next.NextCursor {
		t.Fatal("repeated cursor", empty)
	}
	q.OperationID = "wrong-owner-action"
	if code, _, _ := peerOwnerCall(t, f.a, q, identity.ActionPeerWalletRead); code == 200 {
		t.Fatal("wrong Owner intent accepted")
	}
	q.OperationID = "wrong-binding"
	q.Version++
	if code, _, _ := peerOwnerCall(t, f.a, q, identity.ActionOwnerKeygenRead); code == 200 {
		t.Fatal("wrong wallet binding version")
	}
	q.Version--
	if e = f.server.Close(ctx); e != nil {
		t.Fatal(e)
	}
	code, again := f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", firstBody, signed.Proof, "")
	if code != 200 || string(again) != string(firstResult) {
		t.Fatal("stored A/B receipt unavailable after peer went offline", code)
	}
	q.OperationID = "owner-b-offline"
	_, offline := read(q)
	if offline.Policy != nil || offline.PeerStatus != "UNCONFIRMED" || offline.NextAction != "RECONCILE_CREATION" || offline.Latest.State != m.Unknown {
		t.Fatal("missing B treated as safe to retry", offline)
	}
	denied := q
	denied.OperationID = "agent-cannot-read-owner-keygen"
	proof := signedKeygenQuery(t, f.a, denied, identity.ActionOwnerKeygenRead)
	wire, e := codec.EncodePeerCommand(denied)
	if e != nil {
		t.Fatal(e)
	}
	if code, _ := f.a.call(t, f.a.agent, "POST", "/v1/admin/peer-control", wire, proof.Proof, ""); code == 200 {
		t.Fatal("Owner result on Agent listener")
	}
}
