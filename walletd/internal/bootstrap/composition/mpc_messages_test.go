package composition

import (
	"bytes"
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func testRunning(t *testing.T, h *pairingHTTP, id string) m.Record {
	t.Helper()
	r := recordFor(t, h, id)
	for _, state := range []m.State{m.Opening, m.Authenticated, m.Running} {
		next, e := r.Advance(state, m.NoFailure, identity.MessageDigest{}, identity.MessageTime(time.Now().UnixMilli()))
		if e != nil {
			t.Fatal(e)
		}
		if e = h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), r, next) }); e != nil {
			t.Fatal(e)
		}
		r = next
	}
	return r
}
func TestMPCRoundAuthorityReplayAndRevocation(t *testing.T) {
	f := pairedPeerPair(t)
	d, op := stageMPCPair(t, f)
	ctx := context.Background()
	a, b := mpcGate(t, f.a, op), mpcGate(t, f.b, op)
	ra, rb := testRunning(t, f.a, d.Scope.SessionID), testRunning(t, f.b, d.Scope.SessionID)
	round := m.Round{Number: 2, ID: "message-2", Type: "round", Broadcast: true}
	env, e := a.SealRound(ctx, f.pair, ra, round, []byte("opaque-round-canary"))
	if e != nil {
		t.Fatal(e)
	}
	defer env.Destroy()
	raw, e := a.EncodeRound(env)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	if e = a.Outbound(ctx, f.pair, ra, env.Header); e != nil {
		t.Fatal(e)
	}
	got, fresh, e := b.Inbound(ctx, f.pair, rb, raw)
	if e != nil || !fresh || !bytes.Equal(got.PayloadBytes(), []byte("opaque-round-canary")) {
		t.Fatal("valid round rejected", e)
	}
	got.Destroy()
	if _, fresh, e = b.Inbound(ctx, f.pair, rb, raw); e != nil || fresh {
		t.Fatal("duplicate delivered", e)
	}
	if _, _, e = a.Inbound(ctx, f.pair, ra, raw); e == nil {
		t.Fatal("reflection accepted")
	}
	invalid := env
	invalid.Signature[0] ^= 1
	bad, e := a.EncodeRound(invalid)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(bad)
	if _, _, e = b.Inbound(ctx, f.pair, rb, bad); e == nil {
		t.Fatal("signature bypass")
	}
	round.Number++
	different, e := a.SealRound(ctx, f.pair, ra, round, []byte("different payload"))
	if e != nil {
		t.Fatal(e)
	}
	defer different.Destroy()
	wire, e := a.EncodeRound(different)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(wire)
	if _, _, e = b.Inbound(ctx, f.pair, rb, wire); !errors.Is(e, core.ErrIdempotencyConflict) {
		t.Fatal("ID equivocation", e)
	}
	op.deny.Store(true)
	if _, _, e = b.Inbound(ctx, f.pair, rb, raw); e == nil {
		t.Fatal("replay bypassed operation rejection")
	}
	op.deny.Store(false)
	q := peer.Command{Action: peer.WalletRevoke, Environment: d.Scope.Environment, Instance: d.Policy.Device.Instance, PairingID: f.pair, OperationID: "revoke-after-round", WalletID: d.Scope.WalletID, Version: d.Scope.WalletBindingVersion}
	if code, _, _ := peerOwnerCall(t, f.b, q, identity.ActionPeerWalletRevoke); code != 200 {
		t.Fatal(code)
	}
	if _, _, e = b.Inbound(ctx, f.pair, rb, raw); e == nil {
		t.Fatal("revoked binding bypassed")
	}
	if e = f.a.f.keys.InstanceLocker().Seal(ctx, d.Local.Device.Instance); e != nil {
		t.Fatal(e)
	}
	if _, e = a.SealRound(ctx, f.pair, ra, round, []byte("x")); e == nil {
		t.Fatal("sealed node signed")
	}
}
