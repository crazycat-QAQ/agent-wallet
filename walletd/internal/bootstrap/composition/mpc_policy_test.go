package composition

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Only tests may stand in for an operation authority. Pin exact descriptor.
type testMPCOperation struct {
	approved   m.Descriptor
	additional m.Descriptor
	deny       atomic.Bool
	retry      bool
}

func (a *testMPCOperation) AuthorizeMPC(_ context.Context, _ storage.TxPorts, d m.Descriptor) error {
	if a.deny.Load() || (d != a.approved && d != a.additional) {
		return core.ErrAuthorizationDenied
	}
	return nil
}
func stageMPCPair(t *testing.T, f *peerPairFixture) (m.Descriptor, *testMPCOperation) {
	t.Helper()
	id, e := app.NewSessionID(newEntropySource())
	if e != nil {
		t.Fatal(e)
	}
	return stageMPCWallet(t, f, "mpc-opening", id)
}
func stageMPCWallet(t *testing.T, f *peerPairFixture, w core.WalletID, id string) (m.Descriptor, *testMPCOperation) {
	t.Helper()
	b := boundWallet(t, f, w)
	codec, _ := canonicalcbor.NewPairingCodec()
	hash, e := codec.HashWalletBinding(b)
	if e != nil {
		t.Fatal(e)
	}
	now := identity.MessageTime(time.Now().UnixMilli())
	d := m.Descriptor{Scope: m.Scope{ProtocolVersion: 1, ProtocolID: b.ProtocolID, Environment: b.Environment, WalletID: b.WalletID, KeyRef: b.KeyRef, SessionID: id, WalletBindingHash: hash, WalletBindingVersion: b.Version, ParticipantSet: b.ParticipantSet, Operation: m.OperationContext{Kind: m.Keygen, WalletCreationID: "create-" + string(w), OwnerCommandHash: sha256.Sum256([]byte("test-owner-grant/" + string(w)))}}, Local: m.Participant{Device: b.Devices.Local, PartyID: b.LocalPartyID}, Policy: m.Participant{Device: b.Devices.Policy, PartyID: b.PolicyPartyID}, Coordinator: b.Devices.Local.Instance, CreatedAt: now, ExpiresAt: now + 120000}
	op := &testMPCOperation{approved: d}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if _, e = mpcGate(t, h, op).Stage(context.Background(), f.pair, d, d.ExpiresAt); e != nil {
			t.Fatal(e)
		}
	}
	return d, op
}
func mpcGate(t *testing.T, h *pairingHTTP, a *testMPCOperation) *app.Gate {
	sig, e := newIdentitySignatures()
	if e != nil {
		t.Fatal(e)
	}
	codec, _ := canonicalcbor.NewMPCEnvelopeCodec()
	rounds, _ := crypt.NewMPCEnvelopeSignatures(codec)
	g, e := app.NewGate(h.s, h.provider.(app.Trust), a, sig, h.f.cfg.InstanceID, h.f.cfg.NodeRole, time.Now, codec, rounds)
	if e != nil {
		t.Fatal(e)
	}
	return g
}
func recordFor(t *testing.T, h *pairingHTTP, id string) m.Record {
	t.Helper()
	var r m.Record
	if e := h.s.WithinTransaction(storage.PeerAdmission(context.Background()), func(tx storage.TxPorts) error { s, e := tx.MPCSessions().Get(tx.Context(), id); r = s.Record; return e }); e != nil {
		t.Fatal(e)
	}
	return r
}
func serveMPC(t *testing.T, f *peerPairFixture, g *app.Gate, connected transport.Connected) *peertls.Server {
	t.Helper()
	codec, _ := canonicalcbor.New()
	pc, _ := canonicalcbor.NewPeeringCodec()
	handler, e := transport.NewPeerMPCWebSocketHandler(g, codec, connected)
	if e != nil {
		t.Fatal(e)
	}
	s, e := peertls.StartWithMPC(context.Background(), "127.0.0.1:0", f.b.provider, pc, codec, handler)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if e := s.Close(ctx); e != nil {
			t.Error(e)
		}
	})
	return s
}
func TestMPCPolicyAuthorizationBeforeUpgrade(t *testing.T) {
	f := pairedPeerPair(t)
	d, op := stageMPCPair(t, f)
	gate := mpcGate(t, f.b, op)
	reached := make(chan struct{}, 1)
	server := serveMPC(t, f, gate, func(ctx context.Context, _ m.Record, _ *transport.Connection) { reached <- struct{}{}; <-ctx.Done() })
	ctx := context.Background()
	r := recordFor(t, f.a, d.Scope.SessionID)
	opening, e := r.Advance(m.Opening, m.NoFailure, identity.MessageDigest{}, identity.MessageTime(time.Now().UnixMilli()))
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), r, opening) }); e != nil {
		t.Fatal(e)
	}
	proof, e := f.a.provider.(app.Trust).SignMPCHandshake(ctx, f.pair, opening, false)
	if e != nil {
		t.Fatal(e)
	}
	local, e := f.a.provider.PeerTLSIdentity(ctx, f.pair)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Destroy()
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: f.pair + ".peer.agent-wallet", InsecureSkipVerify: true, Certificates: []tls.Certificate{{Certificate: [][]byte{local.DER()}, PrivateKey: local.Signer()}}, VerifyConnection: func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 {
			return core.ErrAuthenticationFailed
		}
		s, e := f.a.provider.VerifyPeerTLS(ctx, cs.PeerCertificates[0].Raw)
		if e != nil || s.PairingID != f.pair {
			return core.ErrAuthenticationFailed
		}
		return nil
	}}
	tr := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	codec, _ := canonicalcbor.New()
	call := func(path string, p identity.SignedPeerEnvelope, modify func(*http.Request)) int {
		raw, e := codec.EncodeSignedPeerEnvelope(p)
		if e != nil {
			t.Fatal(e)
		}
		req, e := http.NewRequest("GET", "https://"+server.Address()+transport.SessionPath+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Key", "MDEyMzQ1Njc4OWFiY2RlZg==")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Protocol", transport.Subprotocol)
		req.Header.Set("X-Wallet-MPC-Open", base64.StdEncoding.EncodeToString(raw))
		if modify != nil {
			modify(req)
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		return res.StatusCode
	}
	bad := proof
	bad.Signature[0] ^= 1
	if call(d.Scope.SessionID, bad, nil) != 403 || call(strings.Repeat("e", 64), proof, nil) != 403 || call(d.Scope.SessionID, proof, func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") }) != 403 || call(d.Scope.SessionID, proof, func(r *http.Request) { r.Header.Set("Sec-WebSocket-Protocol", "wrong") }) != 403 {
		t.Fatal("invalid session upgraded")
	}
	op.deny.Store(true)
	if call(d.Scope.SessionID, proof, nil) != 403 {
		t.Fatal("binding replaced operation approval")
	}
	op.deny.Store(false)
	if recordFor(t, f.b, d.Scope.SessionID).State != m.Created {
		t.Fatal("rejection consumed session")
	}
	// This test verifies that
	// all admission checks precede HTTP 101, including replay fencing.
	if call(d.Scope.SessionID, proof, nil) != 101 {
		t.Fatal("authorized upgrade failed")
	}
	if call(d.Scope.SessionID, proof, nil) != 403 {
		t.Fatal("second upgrade admitted")
	}
}

func TestMPCPolicyRejectsRevocationAfterDeviceProof(t *testing.T) {
	f := pairedPeerPair(t)
	d, op := stageMPCPair(t, f)
	ctx := context.Background()
	r := recordFor(t, f.a, d.Scope.SessionID)
	opening, err := r.Advance(m.Opening, m.NoFailure, identity.MessageDigest{}, identity.MessageTime(time.Now().UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	if err = f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.MPCSessions().CompareAndSet(tx.Context(), r, opening) }); err != nil {
		t.Fatal(err)
	}
	proof, err := f.a.provider.(app.Trust).SignMPCHandshake(ctx, f.pair, opening, false)
	if err != nil {
		t.Fatal(err)
	}
	tlsID, err := f.a.provider.PeerTLSIdentity(ctx, f.pair)
	if err != nil {
		t.Fatal(err)
	}
	defer tlsID.Destroy()
	stmt, err := f.b.provider.VerifyPeerTLS(ctx, tlsID.DER())
	if err != nil {
		t.Fatal(err)
	}
	q := peer.Command{Action: peer.WalletRevoke, Environment: d.Scope.Environment, Instance: d.Policy.Device.Instance, PairingID: f.pair, OperationID: "revoke-before-upgrade", WalletID: d.Scope.WalletID, Version: d.Scope.WalletBindingVersion}
	if code, _, _ := peerOwnerCall(t, f.b, q, identity.ActionPeerWalletRevoke); code != 200 {
		t.Fatal(code)
	}
	if _, err = mpcGate(t, f.b, op).PolicyBegin(ctx, f.pair, d.Scope.SessionID, stmt, proof); err == nil {
		t.Fatal("stale device proof reopened revoked wallet")
	}
	if recordFor(t, f.b, d.Scope.SessionID).State != m.Created {
		t.Fatal("revoked request claimed session")
	}
}

func (a *testMPCOperation) AuthorizeUnstartedRetry(_ context.Context, _ storage.TxPorts, old, next m.Descriptor) error {
	if !a.retry || old != a.approved || next != a.additional {
		return core.ErrAuthorizationDenied
	}
	return nil
}

type delayedApproval struct {
	clock   *identity.MessageTime
	expires identity.MessageTime
}

func (a delayedApproval) AuthorizeMPC(context.Context, storage.TxPorts, m.Descriptor) error {
	*a.clock = a.expires
	return nil
}
func TestMPCAdmissionRechecksClockAfterAuthorization(t *testing.T) {
	f := pairedPeerPair(t)
	d, _ := stageMPCPair(t, f)
	now := d.CreatedAt
	codec, _ := canonicalcbor.NewMPCEnvelopeCodec()
	rounds, _ := crypt.NewMPCEnvelopeSignatures(codec)
	sig, _ := newIdentitySignatures()
	gate, e := app.NewGate(f.a.s, f.a.provider.(app.Trust), delayedApproval{&now, d.ExpiresAt}, sig, d.Local.Device.Instance, core.RoleLocal, func() time.Time { return time.UnixMilli(int64(now)) }, codec, rounds)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = gate.LocalBegin(context.Background(), f.pair, d); e == nil {
		t.Fatal("authorized using stale pre-check time")
	}
	if recordFor(t, f.a, d.Scope.SessionID).State != m.Created {
		t.Fatal("expired admission consumed opening")
	}
}
