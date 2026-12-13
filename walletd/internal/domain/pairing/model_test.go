package pairing

import (
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"strings"
	"testing"
)

func fixtureAuthorization() Authorization {
	device := func(id string, role core.NodeRole, k byte) Device {
		pub := identity.IdentityPublicKey{k}
		return Device{Instance: core.InstanceID(id), DeviceID: id + "-device", Role: role, Key: identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}, CredentialVersion: 1}
	}
	return Authorization{Environment: "test", PairingID: strings.Repeat("a", 64), Devices: Devices{Local: device("local-a", core.RoleLocal, 1), Policy: device("policy-b", core.RolePolicy, 2)}, IssuedAt: 1700000000000, ExpiresAt: 1700000300000}
}
func fixtureWallet() WalletPeerBinding {
	a := fixtureAuthorization()
	return WalletPeerBinding{Environment: a.Environment, WalletID: "wallet-a", KeyRef: "mpc-root-a", InstanceBindingHash: identity.MessageDigest{1}, Devices: a.Devices, LocalPartyID: "a", PolicyPartyID: "b", ParticipantSet: [2]string{"a", "b"}, ProtocolID: ProtocolCMP, Threshold: 1, Version: 1, IssuedAt: a.IssuedAt, ExpiresAt: a.ExpiresAt}
}
func TestPairingShapeRejectsAmbiguousDevicesAndParticipants(t *testing.T) {
	a := fixtureAuthorization()
	if a.Validate() != nil {
		t.Fatal("fixture")
	}
	for _, change := range []func(*Authorization){
		func(a *Authorization) { a.Environment = "" }, func(a *Authorization) { a.PairingID = "code" }, func(a *Authorization) { a.PairingID = strings.Repeat("0", 64) }, func(a *Authorization) { a.PairingID = strings.Repeat("A", 64) }, func(a *Authorization) { a.ExpiresAt++ }, func(a *Authorization) { a.IssuedAt = a.ExpiresAt }, func(a *Authorization) { a.Devices.Policy.Role = core.RoleLocal }, func(a *Authorization) { a.Devices.Policy.Instance = a.Devices.Local.Instance }, func(a *Authorization) { a.Devices.Policy.Key = a.Devices.Local.Key }, func(a *Authorization) { a.Devices.Local.Key.KeyID[0] ^= 1 }, func(a *Authorization) { a.Devices.Local.CredentialVersion = 0 },
	} {
		b := a
		change(&b)
		if b.Validate() == nil {
			t.Fatal("invalid pairing admitted", b)
		}
	}
	w := fixtureWallet()
	if w.Validate() != nil {
		t.Fatal("wallet fixture")
	}
	for _, change := range []func(*WalletPeerBinding){
		func(w *WalletPeerBinding) { w.LocalPartyID = w.PolicyPartyID }, func(w *WalletPeerBinding) { w.ParticipantSet = [2]string{"b", "a"} }, func(w *WalletPeerBinding) { w.ParticipantSet = [2]string{"a", "c"} }, func(w *WalletPeerBinding) { w.Threshold = 2 }, func(w *WalletPeerBinding) { w.Threshold = 0 }, func(w *WalletPeerBinding) { w.ProtocolID = "unknown" }, func(w *WalletPeerBinding) { w.InstanceBindingHash = identity.MessageDigest{} }, func(w *WalletPeerBinding) { w.KeyRef = "" }, func(w *WalletPeerBinding) { w.Version = 2 }, func(w *WalletPeerBinding) { w.PreviousHash = identity.MessageDigest{1} },
	} {
		b := w
		change(&b)
		if b.Validate() == nil {
			t.Fatal("invalid wallet binding admitted", b)
		}
	}
}
func TestPairingCommitUnknownCannotExpireOrRestart(t *testing.T) {
	a := fixtureAuthorization()
	s := Session{Authorization: a, State: Created, Version: 1, UpdatedAt: a.IssuedAt}
	for _, state := range []SessionState{Authorized, Connecting, Committing} {
		n := s
		n.State = state
		n.Version++
		n.UpdatedAt++
		n.AuthorizationHash = identity.MessageDigest{1}
		if e := CheckSessionAdvance(s, n); e != nil {
			t.Fatal(state, e)
		}
		s = n
	}
	for _, state := range []SessionState{Created, Authorized, Connecting, Failed, Expired} {
		n := s
		n.State = state
		n.Version++
		n.UpdatedAt = a.ExpiresAt
		if CheckSessionAdvance(s, n) == nil {
			t.Fatal("committing session discarded", state)
		}
	}
	n := s
	n.State = Active
	n.Version++
	n.UpdatedAt = a.ExpiresAt + 1000
	if e := CheckSessionAdvance(s, n); e != nil {
		t.Fatal("original commit recovery denied", e)
	}
	if e := CheckSessionAdvance(n, n); e != nil {
		t.Fatal("read retry rejected", e)
	}
	bad := n
	bad.Version++
	if CheckSessionAdvance(n, bad) == nil {
		t.Fatal("terminal version bumped")
	}
	bad = n
	bad.State = Connecting
	bad.Version++
	if CheckSessionAdvance(n, bad) == nil {
		t.Fatal("active restarted")
	}
}
func TestPairingFailureLimitAndExpiryAreFenced(t *testing.T) {
	a := fixtureAuthorization()
	s := Session{Authorization: a, State: Created, Version: 1, UpdatedAt: a.IssuedAt}
	for i := uint64(1); i <= MaxPairingAttempts; i++ {
		n := s
		n.Attempts = i
		n.Version++
		n.UpdatedAt++
		if i == MaxPairingAttempts {
			n.State = Failed
		}
		if e := CheckSessionAdvance(s, n); e != nil {
			t.Fatal(e)
		}
		s = n
	}
	n := s
	n.Attempts++
	n.Version++
	if CheckSessionAdvance(s, n) == nil {
		t.Fatal("unbounded attempts")
	}
	s = Session{Authorization: a, State: Created, Version: 1, UpdatedAt: a.IssuedAt}
	n = s
	n.State = Expired
	n.Version++
	n.UpdatedAt = a.ExpiresAt - 1
	if CheckSessionAdvance(s, n) == nil {
		t.Fatal("early expiry")
	}
	n.UpdatedAt = a.ExpiresAt
	if e := CheckSessionAdvance(s, n); e != nil {
		t.Fatal(e)
	}
	n = s
	n.Version++
	n.Authorization.Devices.Local.DeviceID = "other"
	if CheckSessionAdvance(s, n) == nil {
		t.Fatal("session device mutated")
	}
	for _, state := range []BindingState{BindingRevoked, BindingConflict} {
		if state.CanTransitionTo(BindingActive) {
			t.Fatal("old binding revived")
		}
	}
	if !BindingPending.CanTransitionTo(BindingActive) || !BindingActive.CanTransitionTo(BindingSuspended) || !BindingSuspended.CanTransitionTo(BindingActive) {
		t.Fatal("binding lifecycle incomplete")
	}
}
func TestBindingVersionScopesConflictsAndReplay(t *testing.T) {
	a := fixtureAuthorization()
	b := InstancePeerBinding{Environment: a.Environment, PairingID: a.PairingID, Devices: a.Devices, AuthorizationHash: identity.MessageDigest{1}, Version: 1}
	h := InstanceHead{Environment: b.Environment, Local: b.Devices.Local.Instance, Policy: b.Devices.Policy.Instance}
	first := identity.MessageDigest{2}
	if x, e := CheckInstanceVersion(h, b, first); e != nil || x != Genesis {
		t.Fatal(x, e)
	}
	h.Version = 1
	h.Hash = first
	if x, e := CheckInstanceVersion(h, b, first); e != nil || x != Unchanged {
		t.Fatal(x, e)
	}
	if _, e := CheckInstanceVersion(h, b, identity.MessageDigest{3}); !errors.Is(e, core.ErrVersionConflict) {
		t.Fatal("same version conflict", e)
	}
	b.Version = 2
	b.PreviousHash = first
	if x, e := CheckInstanceVersion(h, b, identity.MessageDigest{3}); e != nil || x != Advance {
		t.Fatal(x, e)
	}
	b.PreviousHash = identity.MessageDigest{4}
	if _, e := CheckInstanceVersion(h, b, identity.MessageDigest{3}); e == nil {
		t.Fatal("wrong predecessor")
	}
	w := fixtureWallet()
	wh := WalletHead{Environment: w.Environment, WalletID: w.WalletID, KeyRef: w.KeyRef}
	if x, e := CheckWalletVersion(wh, w, first); e != nil || x != Genesis {
		t.Fatal(x, e)
	}
	wh.WalletID = "other"
	if _, e := CheckWalletVersion(wh, w, first); !errors.Is(e, core.ErrScopeMismatch) {
		t.Fatal("cross wallet accepted", e)
	}
	wh.WalletID = w.WalletID
	wh.KeyRef = "other"
	if _, e := CheckWalletVersion(wh, w, first); !errors.Is(e, core.ErrScopeMismatch) {
		t.Fatal("root substituted", e)
	}
}
