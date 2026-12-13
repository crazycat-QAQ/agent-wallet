//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func taskFixture(t *testing.T) (*peerPairFixture, p.OwnerTask) {
	t.Helper()
	return taskFixtureWithClock(t, time.Now)
}

func taskFixtureWithClock(t *testing.T, now func() time.Time) (*peerPairFixture, p.OwnerTask) {
	t.Helper()
	a, af := namedNodeFixture(t, core.RoleLocal, "task-local")
	b, bf := namedNodeFixture(t, core.RolePolicy, "task-policy")
	ah, bh := startPairingHTTPWithClocks(t, a, af, time.Now, now), startPairingHTTPWithClocks(t, b, bf, time.Now, now)
	ah.unseal(t)
	bh.unseal(t)
	return &peerPairFixture{a: ah, b: bh, pair: strings.Repeat("ad", 32)}, taskDeclarationAt(t, af, bf, now())
}
func taskDeclaration(t *testing.T, af, bf *keyRuntimeFixtureConfig) p.OwnerTask {
	return taskDeclarationAt(t, af, bf, time.Now())
}
func taskDeclarationAt(t *testing.T, af, bf *keyRuntimeFixtureConfig, at time.Time) p.OwnerTask {
	t.Helper()
	now := identity.MessageTime(at.Add(-time.Second).UnixMilli())
	pid := strings.Repeat("ad", 32)
	pair := p.Authorization{Environment: af.cfg.Environment, PairingID: pid, Devices: p.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, IssuedAt: now, ExpiresAt: now + 300000}
	c, _ := canonical.NewPairingCodec()
	ph, _ := c.HashPairingAuthorization(pair)
	bhash, _ := c.HashInstanceBinding(p.InstancePeerBinding{Environment: pair.Environment, PairingID: pid, Devices: pair.Devices, AuthorizationHash: ph, Version: 1})
	wallet := p.WalletPeerBinding{Environment: pair.Environment, WalletID: "W1", KeyRef: "K1", InstanceBindingHash: bhash, Devices: pair.Devices, LocalPartyID: "party-a", PolicyPartyID: "party-b", ParticipantSet: [2]string{"party-a", "party-b"}, ProtocolID: p.ProtocolCMP, Threshold: 1, Version: 1, IssuedAt: now, ExpiresAt: now + 3600000}
	return p.OwnerTask{ID: "CREATE1", Kind: p.WalletCreate, EstablishPair: true, RetryOpening: true, Pair: pair, Wallet: wallet, IssuedAt: now, ExpiresAt: now + 300000}
}
func signOwnerTask(t *testing.T, task p.OwnerTask) ([]byte, identity.SignedOwnerCommand) {
	t.Helper()
	return signOwnerTaskWithKey(t, task, 43)
}
func signOwnerTaskWithKey(t *testing.T, task p.OwnerTask, seed byte) ([]byte, identity.SignedOwnerCommand) {
	t.Helper()
	c, _ := canonical.NewPairingCodec()
	raw, e := c.EncodeOwnerTask(task)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := c.HashOwnerTask(task)
	id, _ := canonical.New()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	defer clear(key)
	cmd := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: task.Pair.Environment, Resource: identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: task.Pair.Devices.Local.Instance}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: task.BodyType(), BodyHash: hash}, MessageID: string(task.ID), Request: identity.RequestBinding{RequestID: string(task.ID), IdempotencyKey: string(task.ID)}, CommandSequence: 1, IssuedAt: task.IssuedAt, Expiry: task.ExpiresAt}
	mh, e := id.HashOwnerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	return raw, identity.SignedOwnerCommand{Message: cmd, Signature: identity.MessageSignature(ed25519.Sign(key, mh[:]))}
}
func submitBoth(t *testing.T, f *peerPairFixture, task p.OwnerTask) {
	t.Helper()
	raw, proof := signOwnerTask(t, task)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		code, out := h.call(t, h.client, "POST", "/v1/admin/tasks:submit", raw, proof, "")
		if code != 200 {
			t.Fatalf("%s submit: %d %s", h.f.cfg.InstanceID, code, out)
		}
	}
}
func TestOwnerTaskSingleGrantAcrossAdminSockets(t *testing.T) {
	f, task := taskFixture(t)
	submitBoth(t, f, task)
	submitBoth(t, f, task)
	raw, proof := signOwnerTask(t, task)
	bad := proof
	bad.Signature[0] ^= 1
	if code, _ := f.b.call(t, f.b.client, "POST", "/v1/admin/tasks:submit", raw, bad, ""); code == 200 {
		t.Fatal("invalid signature")
	}
	if code, _ := f.a.call(t, f.a.agent, "POST", "/v1/admin/tasks:submit", raw, proof, ""); code == 200 {
		t.Fatal("Agent installed Owner task")
	}
	changed := task
	changed.Wallet.KeyRef = "OTHER"
	raw, proof = signOwnerTask(t, changed)
	if code, _ := f.a.call(t, f.a.client, "POST", "/v1/admin/tasks:submit", raw, proof, ""); code == 200 {
		t.Fatal("mutated existing task")
	}
	if e := f.b.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		events, e := tx.OwnerTasks().Events(tx.Context(), f.b.f.cfg.InstanceID, task.ID, 0)
		if e != nil {
			return e
		}
		if len(events) != 1 || events[0].Phase != p.TaskAuthorized {
			t.Fatalf("unexpected events %v", events)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func taskEndpoint(t *testing.T, f *peerPairFixture) (*transport.TaskTransport, *peertls.Server) {
	t.Helper()
	id, _ := canonical.New()
	codec, _ := canonical.NewPeeringCodec()
	policy, e := newWalletTaskTransport(f.b.s, f.b.provider.(taskHost), f.b.f.cfg, transcriptProtocol{role: core.RolePolicy})
	if e != nil {
		t.Fatal(e)
	}
	server, e := peertls.StartWithMPC(context.Background(), "127.0.0.1:0", f.b.provider, codec, id, policy)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		server.Close(ctx)
	})
	cfg := f.a.f.cfg
	cfg.PeerEndpoints = map[string]string{"policy": "https://" + server.Address()}
	local, e := newWalletTaskTransport(f.a.s, f.a.provider.(taskHost), cfg, transcriptProtocol{role: core.RoleLocal})
	if e != nil {
		t.Fatal(e)
	}
	return local, server
}
func TestOwnerTaskFirstExistingPairAndKeygenOnly(t *testing.T) {
	f, task := taskFixture(t)
	local, _ := taskEndpoint(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	submitBoth(t, f, task)
	run := func(q p.OwnerTask) {
		t.Helper()
		if e := local.Run(ctx, q.ID); e != nil {
			t.Fatalf("%s: %v", q.ID, e)
		}
		var sid string
		for _, h := range []*pairingHTTP{f.a, f.b} {
			r, e := h.provider.(taskHost).TaskParticipant().Task(storage.PeerAdmission(ctx), q.ID)
			if e != nil || r.Phase != p.TaskWalletConfirmed {
				t.Fatalf("%s: %+v %v", q.ID, r.Phase, e)
			}
			if q.Kind != p.WalletBind {
				if sid != "" && sid != r.SessionID {
					t.Fatal("split session")
				}
				sid = r.SessionID
				deadline := time.Now().Add(6 * time.Second)
				for recordFor(t, h, sid).State != m.Completed && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if recordFor(t, h, sid).State != m.Completed {
					t.Fatal("missing algorithm completion")
				}
			}
		}
	}
	run(task)
	second := task
	second.ID = "CREATE2"
	second.EstablishPair = false
	second.Wallet.WalletID = "W2"
	second.Wallet.KeyRef = "K2"
	submitBoth(t, f, second)
	run(second)
	bind := second
	bind.ID = "BIND3"
	bind.Kind = p.WalletBind
	bind.RetryOpening = false
	bind.Wallet.WalletID = "W3"
	bind.Wallet.KeyRef = "K3"
	submitBoth(t, f, bind)
	run(bind)
	gen := bind
	gen.ID = "GENERATE3"
	gen.Kind = p.KeygenOnly
	submitBoth(t, f, gen)
	run(gen)
	if e := local.Run(ctx, task.ID); e == nil {
		t.Fatal("completed math ran twice")
	}
}

func stagedOwnerTask(t *testing.T) (*peerPairFixture, p.OwnerTask, m.Record) {
	t.Helper()
	f, task := taskFixture(t)
	submitBoth(t, f, task)
	ctx := context.Background()
	a := f.a.provider.(taskHost).TaskParticipant()
	b := f.b.provider.(taskHost).TaskParticipant()
	for _, phase := range []p.TaskPhase{p.TaskPeerConfirmed, p.TaskWalletConfirmed} {
		offer, e := a.BindingStep(ctx, task.ID, phase, nil)
		if e != nil {
			t.Fatal(e)
		}
		reply, e := b.BindingStep(ctx, task.ID, phase, offer)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = a.BindingStep(ctx, task.ID, phase, reply); e != nil {
			t.Fatal(e)
		}
	}
	sid, e := app.NewSessionID(newEntropySource())
	if e != nil {
		t.Fatal(e)
	}
	ar, e := a.Stage(ctx, task.ID, sid)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = b.Stage(ctx, task.ID, sid); e != nil {
		t.Fatal(e)
	}
	return f, task, ar
}
func TestOwnerTaskOpeningLossAutomaticallyHandsOff(t *testing.T) {
	f, q, r := stagedOwnerTask(t)
	ctx := context.Background()
	open, e := r.Advance(m.Opening, m.NoFailure, identity.MessageDigest{}, identity.MessageTime(time.Now().UnixMilli()))
	if e != nil {
		t.Fatal(e)
	}
	lost, e := open.Advance(m.Unknown, m.DeliveryUnknown, identity.MessageDigest{}, open.UpdatedAt)
	if e != nil {
		t.Fatal(e)
	}
	e = f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := tx.MPCSessions().CompareAndSet(tx.Context(), r, open); e != nil {
			return e
		}
		return tx.MPCSessions().CompareAndSet(tx.Context(), open, lost)
	})
	if e != nil {
		t.Fatal(e)
	}
	local, _ := taskEndpoint(t, f)
	if e = local.Run(ctx, q.ID); e != nil {
		t.Fatal("handoff", e)
	}
	var next string
	for _, h := range []*pairingHTTP{f.a, f.b} {
		current, e := h.provider.(taskHost).TaskParticipant().Task(storage.PeerAdmission(ctx), q.ID)
		if e != nil || current.SessionID == r.Descriptor.Scope.SessionID || next != "" && next != current.SessionID {
			t.Fatal("wrong successor", e)
		}
		next = current.SessionID
		if recordFor(t, h, r.Descriptor.Scope.SessionID).State != m.Unknown {
			t.Fatal("rewrote original attempt")
		}
	}
}
func TestOwnerTaskStartedRequiresOneSharedNewGrant(t *testing.T) {
	f, q, r := stagedOwnerTask(t)
	ctx := context.Background()
	a := finishTestKeygen(t, f.a, r.Descriptor, m.Unknown)
	b := finishTestKeygen(t, f.b, r.Descriptor, m.Aborted)
	runner, _ := taskEndpoint(t, f)
	if e := runner.Run(ctx, q.ID); e == nil {
		t.Fatal("silently restarted consumed task")
	}
	al, bl := pairingUnlock(t, f.a.f), pairingUnlock(t, f.b.f)
	next := strings.Repeat("7f", 32)
	cmd, intent := retryCommand(t, f.a, f.pair, a, next, core.OperationID(next))
	proposal, _ := intent.Nomination().Hash()
	evidence := &creationEvidenceFixture{intent: intent, local: retiredProof(t, f.a, al, a, proposal), policy: retiredProof(t, f.b, bl, b, proposal)}
	// The nomination is permanent; the Owner signs after receiving both receipts.
	intent.ValidFrom = identity.MessageTime(time.Now().UnixMilli())
	intent.ValidUntil = intent.ValidFrom + 60000
	cmd.Payload, _ = intent.Encode()
	proof := sharedTaskRetryProof(t, q, cmd, intent)
	var e error
	for i, h := range []*pairingHTTP{f.a, f.b} {
		engine := controlledKeygenRecovery(t, h.s, h.f, newEntropySource(), time.Now, evidence)
		old, lease := a, al
		if i == 1 {
			old, lease = b, bl
		}
		if e = h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return engine.PublishKeygenRetryReady(tx.Context(), tx, old) }); e != nil {
			t.Fatal(e)
		}
		for j := 0; j < 2; j++ {
			if _, e = engine.OwnerControl(ctx, lease, model.OwnerRequest{Body: cmd, Proof: proof}); e != nil {
				t.Fatal("shared retry", e)
			}
		}
	}
	f.a.unsealOperation(t, "resume-task-a")
	f.b.unsealOperation(t, "resume-task-b")
	if e = runner.Run(ctx, q.ID); e != nil {
		t.Fatal("new session", e)
	}
}

func TestOwnerTaskSignedProgressAndCursors(t *testing.T) {
	f, task := taskFixture(t)
	submitBoth(t, f, task)
	q := model.Command{Action: model.TaskInspect, Environment: task.Pair.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, WalletID: task.Wallet.WalletID, Version: 1, OperationID: "inspect-before-pair", Payload: []byte(task.ID)}
	code, out, body := peerOwnerCall(t, f.a, q, identity.ActionOwnerTaskRead)
	if code != 200 || len(out.Receipt) == 0 || !bytes.Contains(out.Payload, []byte("AUTHORIZED")) {
		t.Fatal("query before binding", code, string(body))
	}
	local, server := taskEndpoint(t, f)
	ctx := context.Background()
	if e := local.Run(ctx, task.ID); e != nil {
		t.Fatal(e)
	}
	c, _ := canonical.NewPeeringCodec()
	id, _ := canonical.New()
	client, e := peertls.NewClient(map[string]string{"policy": "https://" + server.Address()}, f.a.provider, c, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.provider.(interface{ InstallPeerCaller(peerport.Caller) error }).InstallPeerCaller(client); e != nil {
		t.Fatal(e)
	}
	q.OperationID = "inspect-after"
	q.Profile = "policy"
	code, out, body = peerOwnerCall(t, f.a, q, identity.ActionOwnerTaskRead)
	if code != 200 || !bytes.Contains(out.Payload, []byte(`"peer_status":"CONFIRMED"`)) || !bytes.Contains(out.Payload, []byte("RECONCILE_CREATION")) || !bytes.Contains(out.Payload, []byte(`"phase":"PROTOCOL_COMPLETED"`)) {
		t.Fatal("missing signed B observation", code, string(body))
	}
	q.Profile = ""
	q.Action = model.TaskEvents
	q.OperationID = "events-first"
	q.Payload = append(make([]byte, 16), []byte(task.ID)...)
	code, out, body = peerOwnerCall(t, f.a, q, identity.ActionOwnerTaskRead)
	var events struct {
		Binding uint64              `json:"binding_cursor"`
		MPC     uint64              `json:"mpc_cursor"`
		Rows    []storage.TaskEvent `json:"binding_events"`
	}
	if code != 200 || json.Unmarshal(out.Payload, &events) != nil || len(events.Rows) != 3 || events.MPC == 0 {
		t.Fatal("bad events page", code, string(body))
	}
	binary.BigEndian.PutUint64(q.Payload, events.Binding)
	binary.BigEndian.PutUint64(q.Payload[8:], events.MPC)
	q.OperationID = "events-next"
	code, out, body = peerOwnerCall(t, f.a, q, identity.ActionOwnerTaskRead)
	if code != 200 || bytes.Contains(out.Payload, []byte("binding_events")) || bytes.Contains(out.Payload, []byte("mpc_events")) {
		t.Fatal("cursor repeats past events", code, string(body))
	}
}

func renewalCommand(t *testing.T, task p.OwnerTask, oldID, next string) ([]byte, identity.SignedOwnerCommand) {
	t.Helper()
	raw, original := signOwnerTask(t, task)
	body := original.Message.Header.BodyHash
	id, _ := canonical.New()
	originalProof, e := id.EncodeSignedOwnerCommand(original)
	if e != nil {
		t.Fatal(e)
	}
	bundle := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	bundle = append(bundle, raw...)
	bundle = append(bundle, originalProof...)
	payload := append([]byte(nil), body[:]...)
	var old [32]byte
	if oldID != "" {
		sid, e := hex.DecodeString(oldID)
		if e != nil {
			t.Fatal(e)
		}
		copy(old[:], sid)
	}
	payload = append(payload, old[:]...)
	payload = append(payload, []byte(task.ID)...)
	cmd := model.Command{Action: model.TaskRenew, Instance: task.Pair.Devices.Local.Instance, Environment: task.Pair.Environment, PairingID: task.Pair.PairingID, WalletID: task.Wallet.WalletID, Version: task.Wallet.Version, OperationID: core.OperationID(next), Payload: payload, Possession: bundle}
	wire, _ := canonical.NewPeeringCodec()
	hash, e := wire.HashPeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	now := identity.MessageTime(time.Now().UnixMilli())
	msg := original.Message
	msg.Header.BodyHash = hash
	msg.Header.BodyType = model.TaskRenewBodyType
	msg.MessageID, msg.Request.RequestID, msg.Request.IdempotencyKey = next, next, next
	msg.IssuedAt, msg.Expiry = now, now+60000
	digest, e := id.HashOwnerCommand(msg)
	if e != nil {
		t.Fatal(e)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	defer clear(key)
	encoded, e := wire.EncodePeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	return encoded, identity.SignedOwnerCommand{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(key, digest[:]))}
}
func TestOwnerTaskExpiredBeforeBReceivedOriginal(t *testing.T) {
	// Keep the original two-second grant window entirely under test control.
	// Start in the recent past so the later real-time renewal is already eligible.
	start := time.Now().UTC().Add(-2 * time.Second)
	var frozen atomic.Int64
	frozen.Store(start.UnixMilli())
	now := func() time.Time {
		if ms := frozen.Load(); ms != 0 {
			return time.UnixMilli(ms).UTC()
		}
		return time.Now().UTC()
	}
	f, q := taskFixtureWithClock(t, now)
	q.IssuedAt = identity.MessageTime(start.UnixMilli())
	q.ExpiresAt = q.IssuedAt + 2000
	raw, proof := signOwnerTask(t, q)
	code, out := f.a.call(t, f.a.client, "POST", "/v1/admin/tasks:submit", raw, proof, "")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	if err := f.a.s.WithinTransaction(storage.PeerAdmission(t.Context()), func(tx storage.TxPorts) error {
		row, err := tx.OwnerTasks().Get(tx.Context(), f.a.f.cfg.InstanceID, q.ID)
		if err != nil {
			return err
		}
		if row.Task != q || row.Proof != proof || row.Phase != p.TaskAuthorized {
			return core.ErrScopeMismatch
		}
		return nil
	}); err != nil {
		t.Fatal("A did not persist the original grant before expiry", err)
	}
	frozen.Store(int64(q.ExpiresAt))
	if code, out = f.b.call(t, f.b.client, "POST", "/v1/admin/tasks:submit", raw, proof, ""); code != 401 || !bytes.Contains(out, []byte(`"code":"AUTHENTICATION_EXPIRED"`)) {
		t.Fatal("original grant at exclusive expiry", code, string(out))
	}
	if err := f.b.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		_, e := tx.OwnerTasks().Get(tx.Context(), f.b.f.cfg.InstanceID, q.ID)
		if !errors.Is(e, core.ErrNotFound) {
			return core.ErrInvalidTransition
		}
		return nil
	}); err != nil {
		t.Fatal("expired grant registered on B", err)
	}
	frozen.Store(0) // The new Owner proof, TLS and protocol use their real clocks.
	next := strings.Repeat("17", 32)
	r, pf := renewalCommand(t, q, "", next)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		for i := 0; i < 2; i++ {
			code, out = h.call(t, h.client, "POST", "/v1/admin/peer-control", r, pf, "")
			if code != 200 {
				t.Fatal(code, string(out))
			}
		}
	}
	runner, _ := taskEndpoint(t, f)
	if e := runner.Run(context.Background(), q.ID); e != nil {
		t.Fatal(e)
	}
	if recordFor(t, f.a, next).State != m.Completed {
		t.Fatal("renewal did not use exact nominated ID")
	}
}
func TestWalletTaskWorkerPicksUpLateSecondDelivery(t *testing.T) {
	a, af := namedNodeFixture(t, core.RoleLocal, "worker-a")
	b, bf := namedNodeFixture(t, core.RolePolicy, "worker-b")
	bh := startPairingHTTP(t, b, bf)
	bh.unseal(t)
	endp, e := newWalletTaskTransport(b, bh.provider.(taskHost), bf.cfg, nil)
	if e != nil {
		t.Fatal(e)
	}
	wire, _ := canonical.NewPeeringCodec()
	id, _ := canonical.New()
	server, e := peertls.StartWithMPC(context.Background(), "127.0.0.1:0", bh.provider, wire, id, endp)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		server.Close(ctx)
	})
	af.cfg.PeerEndpoints = map[string]string{"policy": "https://" + server.Address()}
	ah := startPairingHTTP(t, a, af)
	ah.unseal(t)
	q := taskDeclaration(t, af, bf)
	raw, proof := signOwnerTask(t, q)
	code, out := ah.call(t, ah.client, "POST", "/v1/admin/tasks:submit", raw, proof, "")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	if _, e = bh.provider.(taskHost).TaskParticipant().Task(context.Background(), q.ID); e == nil {
		t.Fatal("A delivery authorized B")
	}
	code, out = bh.call(t, bh.client, "POST", "/v1/admin/tasks:submit", raw, proof, "")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	ctx, cancel := context.WithTimeout(storage.PeerAdmission(context.Background()), 15*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		row, e := ah.provider.(taskHost).TaskParticipant().Task(ctx, q.ID)
		if e == nil && row.Phase == p.TaskWalletConfirmed {
			if row.SessionID != "" {
				t.Fatal("production started fake Keygen")
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("durable task worker did not complete binding", ctx.Err())
}

func TestExpiredOneSidedStagingRequiresBothStopReceipts(t *testing.T) {
	f, q := taskFixture(t)
	q.ExpiresAt = identity.MessageTime(time.Now().Add(5 * time.Second).UnixMilli())
	q.RetryOpening = false
	submitBoth(t, f, q)
	ctx := storage.PeerAdmission(context.Background())
	a, b := f.a.provider.(taskHost).TaskParticipant(), f.b.provider.(taskHost).TaskParticipant()
	for _, stage := range []p.TaskPhase{p.TaskPeerConfirmed, p.TaskWalletConfirmed} {
		x, e := a.BindingStep(ctx, q.ID, stage, nil)
		if e != nil {
			t.Fatal(e)
		}
		y, e := b.BindingStep(ctx, q.ID, stage, x)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = a.BindingStep(ctx, q.ID, stage, y); e != nil {
			t.Fatal(e)
		}
	}
	old, next := strings.Repeat("23", 32), strings.Repeat("42", 32)
	if _, e := a.Stage(ctx, q.ID, old); e != nil {
		t.Fatal(e)
	}
	time.Sleep(time.Until(time.UnixMilli(int64(q.ExpiresAt))) + time.Millisecond)
	raw, proof := renewalCommand(t, q, old, next)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		code, out := h.call(t, h.client, "POST", "/v1/admin/peer-control", raw, proof, "")
		if code != 200 {
			t.Fatal(code, string(out))
		}
	}
	runner, _ := taskEndpoint(t, f)
	if e := runner.Run(ctx, q.ID); e != nil {
		t.Fatal(e)
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		deadline := time.Now().Add(10 * time.Second)
		for recordFor(t, h, next).State == m.Running && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if previous, current := recordFor(t, h, old), recordFor(t, h, next); previous.State != m.Unknown || current.State != m.Completed {
			t.Fatalf("handoff %s: original %s, successor %s", h.f.cfg.NodeRole, previous.State, current.State)
		}
	}
}

func TestTaskTLSRecoversAdmissionBeforeCertificatePublication(t *testing.T) {
	f, q := taskFixture(t)
	_, proof := signOwnerTask(t, q)
	if e := f.b.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		_, e := tx.OwnerTasks().Register(tx.Context(), f.b.f.cfg.InstanceID, p.SignedTask{Task: q, Proof: proof})
		return e
	}); e != nil {
		t.Fatal(e)
	}
	// Durable state left by a crash between acceptance and generating the TLS key.
	id, e := f.b.provider.PeerTLSIdentity(context.Background(), f.pair)
	if e != nil {
		t.Fatal(e)
	}
	defer id.Destroy()
	if len(id.DER()) == 0 {
		t.Fatal("missing recovered TLS certificate")
	}
}

func TestExistingWalletTaskChecksPolicyWhenConnecting(t *testing.T) {
	f, q := taskFixture(t)
	q.Kind = p.WalletBind
	q.RetryOpening = false
	local, server := taskEndpoint(t, f)
	submitBoth(t, f, q)
	ctx := storage.PeerAdmission(context.Background())
	if e := local.Run(ctx, q.ID); e != nil {
		t.Fatal(e)
	}
	wire, _ := canonical.NewPeeringCodec()
	id, _ := canonical.New()
	client, e := peertls.NewClient(map[string]string{"policy": "https://" + server.Address()}, f.a.provider, wire, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.provider.(interface{ InstallPeerCaller(peerport.Caller) error }).InstallPeerCaller(client); e != nil {
		t.Fatal(e)
	}
	manifest, pop, _ := mpcManifest(t, f, q.Wallet, 1, [32]byte{})
	if code, _, msg := installMPCPolicy(t, f, f.pair, q.Wallet, 1, manifest, pop, "install-at-B"); code != 200 {
		t.Fatal(code, string(msg))
	}
	gen := q
	gen.Kind = p.KeygenOnly
	gen.EstablishPair = false
	gen.ID = "keygen-after-policy"
	submitBoth(t, f, gen)
	if e = local.Run(ctx, gen.ID); e != nil {
		t.Fatal(e)
	}
	if e = f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		record, x := tx.Peering().Get(tx.Context(), f.a.f.cfg.InstanceID, model.PolicyRecord, string(q.Wallet.WalletID))
		if x != nil {
			return x
		}
		var st struct{ Manifest []byte }
		if json.Unmarshal(record.Body.Payload, &st) != nil || !bytes.Equal(st.Manifest, manifest) {
			t.Fatal("policy not synchronized at open")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestEqualTaskBodiesSignedByDifferentOwnersCannotPair(t *testing.T) {
	a, af := namedNodeWithOwner(t, core.RoleLocal, "owner-a", 43)
	b, bf := namedNodeWithOwner(t, core.RolePolicy, "owner-b", 87)
	ah, bh := startPairingHTTP(t, a, af), startPairingHTTP(t, b, bf)
	ah.unseal(t)
	bh.unseal(t)
	q := taskDeclaration(t, af, bf)
	for _, h := range []*pairingHTTP{ah, bh} {
		raw, proof := signOwnerTaskWithKey(t, q, h.f.ownerSeed)
		if code, msg := h.call(t, h.client, "POST", "/v1/admin/tasks:submit", raw, proof, ""); code != 200 {
			t.Fatal(code, string(msg))
		}
	}
	f := &peerPairFixture{a: ah, b: bh, pair: q.Pair.PairingID}
	client, _ := taskEndpoint(t, f)
	if e := client.Run(context.Background(), q.ID); e == nil {
		t.Fatal("different Owner signatures satisfied one task")
	}
	for _, h := range []*pairingHTTP{ah, bh} {
		rec, e := h.provider.(taskHost).TaskParticipant().Task(storage.PeerAdmission(context.Background()), q.ID)
		if e != nil || rec.Phase != p.TaskAuthorized || rec.SessionID != "" {
			t.Fatal("foreign grant advanced local task", rec.Phase, e)
		}
	}
}

func TestLegacyPairClaimCannotCompleteTaskPair(t *testing.T) {
	f, q := taskFixture(t)
	ctx := context.Background()
	wire, _ := canonical.NewPairingCodec()
	raw, e := wire.EncodePairingAuthorization(q.Pair)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := wire.HashPairingAuthorization(q.Pair)
	code, msg := f.a.call(t, f.a.client, "POST", "/v1/admin/instances:pair", raw, pairingProof(t, f.a.s, f.a.f, identity.ActionPairingAuthorize, "legacy-pair-a", hash), "")
	if code != 200 {
		t.Fatal(code, string(msg))
	}
	issuePeerCertificate(t, f.a, f.pair, "legacy-cert-a")
	grant, proof := signOwnerTask(t, q)
	code, msg = f.b.call(t, f.b.client, "POST", "/v1/admin/tasks:submit", grant, proof, "")
	if code != 200 {
		t.Fatal(code, string(msg))
	}
	codec, _ := canonical.NewPeeringCodec()
	id, _ := canonical.New()
	server, e := peertls.Start(ctx, "127.0.0.1:0", f.b.provider, codec, id)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { c, stop := context.WithTimeout(ctx, 5*time.Second); defer stop(); server.Close(c) }()
	client, e := peertls.NewClient(map[string]string{"policy": "https://" + server.Address()}, f.a.provider, codec, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.provider.(interface{ InstallPeerCaller(peerport.Caller) error }).InstallPeerCaller(client); e != nil {
		t.Fatal(e)
	}
	cmd := model.Command{Action: model.PairConnect, Environment: q.Pair.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "legacy-connect", Profile: "policy"}
	if code, _, _ := peerOwnerCall(t, f.a, cmd, identity.ActionPeerConnect); code == 200 {
		t.Fatal("legacy route bypassed bilateral task confirmation")
	}
	if e = f.b.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, x := tx.Peering().Get(tx.Context(), f.b.f.cfg.InstanceID, model.InstanceBinding, f.pair)
		if !errors.Is(x, core.ErrNotFound) {
			t.Fatal("unexpected B binding", x)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func sharedTaskRetryProof(t *testing.T, q p.OwnerTask, cmd model.Command, intent model.KeygenRetryIntent) identity.SignedOwnerCommand {
	t.Helper()
	next := intent.NextID
	wire, _ := canonical.NewPeeringCodec()
	hash, _ := wire.HashPeerCommand(cmd)
	id, _ := canonical.New()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	defer clear(key)
	msg := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: q.Pair.Environment, Resource: identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: q.Pair.Devices.Local.Instance}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: model.TaskRetryBodyType, BodyHash: hash}, MessageID: next, Request: identity.RequestBinding{RequestID: next, IdempotencyKey: next}, CommandSequence: 1, IssuedAt: intent.ValidFrom, Expiry: intent.ValidUntil}
	digest, e := id.HashOwnerCommand(msg)
	if e != nil {
		t.Fatal(e)
	}
	proof := identity.SignedOwnerCommand{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(key, digest[:]))}
	return proof
}
