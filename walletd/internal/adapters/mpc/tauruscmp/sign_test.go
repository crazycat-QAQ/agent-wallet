package tauruscmp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	eth "github.com/ethereum/go-ethereum/crypto"
)

type testRoundWire struct {
	t          *testing.T
	d          m.Descriptor
	sender     m.Participant
	send, recv chan m.Envelope
}

func (w testRoundWire) Send(c context.Context, r m.Round, b []byte) error {
	e := envelope(w.t, w.d, w.sender, r, b)
	select {
	case w.send <- e:
		return nil
	case <-c.Done():
		e.Destroy()
		return c.Err()
	}
}
func (w testRoundWire) Receive(c context.Context) (m.Envelope, error) {
	select {
	case e := <-w.recv:
		return e, nil
	case <-c.Done():
		return m.Envelope{}, c.Err()
	}
}

type operationFixture struct {
	d      m.Descriptor
	scopes [2]mpc.ConfigScope
	blobs  [2]secret.SecretBytes
	infos  [2]mpc.ConfigInfo
	params mpc.SignParameters
}

func newOperationFixture(t *testing.T) *operationFixture {
	t.Helper()
	f := &operationFixture{d: descriptor(t)}
	now := time.Now()
	f.d.CreatedAt = identity.MessageTime(now.Add(-time.Second).UnixMilli())
	f.d.ExpiresAt = identity.MessageTime(now.Add(3 * time.Minute).UnixMilli())
	for i, cfg := range publicConfigs(t) {
		role := core.RoleLocal
		if i == 1 {
			role = core.RolePolicy
		}
		s, e := mpc.ConfigScopeFor(f.d, role)
		if e != nil {
			t.Fatal(e)
		}
		blob, info, e := encodeConfig(context.Background(), s, cfg)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(blob.Destroy)
		f.scopes[i], f.blobs[i], f.infos[i] = s, blob, info
	}
	if f.infos[0].ConfigID != f.infos[1].ConfigID {
		t.Fatal("fixture roots differ")
	}
	p := &f.params
	p.RootIdentityHash = (wallet.CreationPublic{Root: f.infos[0].RootPublicKey, Chain: f.infos[0].ChainKeyHash}).RootIdentityHash()
	p.Prefix, _ = wallet.ParseDerivationPath("m/0")
	path, _ := wallet.ParseDerivationPath("m/0/7")
	op := m.OperationContext{Kind: m.Sign, RequestID: "request-1", PlanHash: identity.MessageDigest{2}, ActiveConfigID: hex.EncodeToString(f.infos[0].ConfigID[:]), AuthorizationKind: signing.AuthorizationAgent, RequestProofHash: identity.MessageDigest{3}, AuthorizationReceiptHash: identity.MessageDigest{4}}
	f.d.Scope.Operation = op
	p.Input = signing.ApprovedSigningInput{Root: wallet.RootKeyBinding{Ref: core.WalletRef{InstanceID: f.d.Local.Device.Instance, WalletID: f.d.Scope.WalletID}, KeyRef: f.d.Scope.KeyRef}, BackendID: wallet.MPCBackendID, RequestID: op.RequestID, PlanHash: op.PlanHash, SigningDigest: sha256.Sum256([]byte("isolated test digest")), DerivationPath: path, ChainID: "1", AuthorizationKind: op.AuthorizationKind, RequestProofHash: op.RequestProofHash, AuthorizationReceiptHash: op.AuthorizationReceiptHash, ReservationID: "reserve-1", ActiveConfigID: op.ActiveConfigID}
	var e error
	p.PublicKey, e = DerivePublic(context.Background(), f.scopes[0], f.blobs[0], f.infos[0].ConfigID, p.Prefix, path)
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func (f *operationFixture) read(i int) mpc.ConfigSource {
	return func(c context.Context, ref core.WalletRef, id identity.MessageDigest, use func(context.Context, mpc.ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error {
		s := f.scopes[i]
		host := s.LocalInstance
		if i == 1 {
			host = s.PolicyInstance
		}
		if ref.InstanceID != host || ref.WalletID != s.WalletID || id != f.infos[i].ConfigID {
			return core.ErrScopeMismatch
		}
		return use(c, s, id, f.blobs[i])
	}
}
func exercisePair(t *testing.T, d m.Descriptor, run func(context.Context, int, mpc.MessageIO) error) [2]error {
	t.Helper()
	c, cancel := context.WithDeadline(t.Context(), time.UnixMilli(int64(d.ExpiresAt)))
	defer cancel()
	ab, ba := make(chan m.Envelope, 12), make(chan m.Envelope, 12)
	done := make(chan int, 2)
	var errs [2]error
	for i, w := range []testRoundWire{{t, d, d.Local, ab, ba}, {t, d, d.Policy, ba, ab}} {
		go func() {
			defer func() { done <- i }()
			errs[i] = run(c, i, w)
			if errs[i] != nil {
				cancel()
			}
		}()
	}
	<-done
	<-done
	close(ab)
	close(ba)
	for e := range ab {
		e.Destroy()
	}
	for e := range ba {
		e.Destroy()
	}
	return errs
}
func recordedCommit(_ context.Context, d m.Descriptor, in signing.ApprovedSigningInput) (mpc.GateCommit, error) {
	return mpc.GateCommit{Input: in, SessionID: d.Scope.SessionID, ExposureReceipt: identity.MessageDigest{8}, JournalHead: identity.MessageDigest{9}, Version: 1, CommittedAt: time.Now().UTC()}, nil
}
func TestDirectSignWithRealDerivedShares(t *testing.T) {
	f := newOperationFixture(t)
	var results [2]signing.SignatureResult
	errs := exercisePair(t, f.d, func(c context.Context, i int, w mpc.MessageIO) error {
		v, e := directSign(c, f.d, f.scopes[i].Role, f.params, f.read(i), w, recordedCommit)
		results[i] = v
		return e
	})
	if errs != [2]error{} {
		t.Fatal("sign", errs)
	}
	if results[0] != results[1] || results[0].PublicKey != f.params.PublicKey || !eth.VerifySignature(f.params.PublicKey[:], f.params.Input.SigningDigest[:], results[0].Signature[:64]) {
		t.Fatal("bad child signature")
	}
	pk, e := eth.SigToPub(f.params.Input.SigningDigest[:], results[0].Signature[:])
	if e != nil || [33]byte(eth.CompressPubkey(pk)) != f.params.PublicKey {
		t.Fatal("recovery", e)
	}
	for _, change := range []func(*mpc.SignParameters){func(p *mpc.SignParameters) { p.Input.RequestID = "foreign" }, func(p *mpc.SignParameters) { p.Input.PlanHash[0] ^= 1 }, func(p *mpc.SignParameters) { p.Input.AuthorizationReceiptHash[0] ^= 1 }, func(p *mpc.SignParameters) { p.Input.ActiveConfigID = "bad" }, func(p *mpc.SignParameters) { p.Input.SigningDigest[0] ^= 1 }, func(p *mpc.SignParameters) { p.Input.ReservationID = "other" }} {
		p := f.params
		change(&p)
		errs := exercisePair(t, f.d, func(c context.Context, i int, w mpc.MessageIO) error {
			q := f.params
			if i == 1 {
				q = p
			}
			_, e := directSign(c, f.d, f.scopes[i].Role, q, f.read(i), w, recordedCommit)
			return e
		})
		if errs[0] == nil || errs[1] == nil {
			t.Fatal("accepted changed commitment", errs)
		}
	}
}
