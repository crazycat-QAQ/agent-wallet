package mpcsession

import (
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
)

func testDescriptor(kind OperationKind) Descriptor {
	device := func(id string, role core.NodeRole, k byte) pairing.Device {
		pub := identity.IdentityPublicKey{k}
		return pairing.Device{Instance: core.InstanceID(id), DeviceID: id + "-device", Role: role, Key: identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}, CredentialVersion: 1}
	}
	d := Descriptor{Scope: testHeader().Scope, Local: Participant{Device: device("local", core.RoleLocal, 1), PartyID: "a"}, Policy: Participant{Device: device("policy", core.RolePolicy, 2), PartyID: "b"}, Coordinator: "local", CreatedAt: 1000, ExpiresAt: 20000}
	switch kind {
	case Keygen:
		d.Scope.Operation = OperationContext{Kind: Keygen, WalletCreationID: "create", OwnerCommandHash: identity.MessageDigest{1}}
	case Refresh:
		d.Scope.Operation = OperationContext{Kind: Refresh, RefreshSessionID: strings.Repeat("c", 64), OldActiveConfigID: "config", OwnerCommandHash: identity.MessageDigest{2}}
	}
	return d
}
func descriptorBinding(d Descriptor) pairing.WalletPeerBinding {
	return pairing.WalletPeerBinding{Environment: d.Scope.Environment, WalletID: d.Scope.WalletID, KeyRef: d.Scope.KeyRef, InstanceBindingHash: identity.MessageDigest{8}, Devices: pairing.Devices{Local: d.Local.Device, Policy: d.Policy.Device}, LocalPartyID: d.Local.PartyID, PolicyPartyID: d.Policy.PartyID, ParticipantSet: d.Scope.ParticipantSet, ProtocolID: d.Scope.ProtocolID, Threshold: 1, Version: d.Scope.WalletBindingVersion, IssuedAt: 900, ExpiresAt: 30000}
}
func testRecord(d Descriptor) Record {
	return Record{Descriptor: d, DescriptorHash: identity.MessageDigest{9}, State: Created, Version: 1, UpdatedAt: d.CreatedAt}
}
func runningRecord(t testing.TB, d Descriptor) Record {
	t.Helper()
	r := testRecord(d)
	for _, s := range []State{Opening, Authenticated, Running} {
		next, err := r.Advance(s, NoFailure, identity.MessageDigest{}, r.UpdatedAt+1)
		if err != nil {
			t.Fatal(err)
		}
		r = next
	}
	return r
}

func TestMPCDescriptorBindingAndSenderIsolation(t *testing.T) {
	for _, kind := range []OperationKind{Sign, Keygen, Refresh} {
		d := testDescriptor(kind)
		b := descriptorBinding(d)
		if d.Validate() != nil || d.ValidateForBinding(b, d.Scope.WalletBindingHash) != nil {
			t.Fatal("descriptor", kind)
		}
		for _, role := range []core.NodeRole{core.RoleLocal, core.RolePolicy} {
			h := testHeader()
			h.Scope = d.Scope
			h.Sender = d.Local.Sender()
			if role == core.RolePolicy {
				h.Sender = d.Policy.Sender()
			}
			if d.ValidateHeader(h, role, 1500) != nil {
				t.Fatal("bound header")
			}
		}
		for name, change := range map[string]func(*Descriptor){
			"wallet":            func(d *Descriptor) { d.Scope.WalletID = "other" },
			"key":               func(d *Descriptor) { d.Scope.KeyRef = "other" },
			"environment":       func(d *Descriptor) { d.Scope.Environment = "other" },
			"protocol":          func(d *Descriptor) { d.Scope.ProtocolID = "other/v1" },
			"binding-hash":      func(d *Descriptor) { d.Scope.WalletBindingHash[0] ^= 1 },
			"binding-version":   func(d *Descriptor) { d.Scope.WalletBindingVersion++ },
			"device":            func(d *Descriptor) { d.Local.Device.DeviceID = "other" },
			"device-generation": func(d *Descriptor) { d.Policy.Device.CredentialVersion++ },
			"device-key": func(d *Descriptor) {
				d.Policy.Device.Key.PublicKey[1]++
				d.Policy.Device.Key.KeyID = identity.IdentityKeyID(d.Policy.Device.Key.PublicKey)
			},
			"party-role":  func(d *Descriptor) { d.Local.Device.Role = core.RolePolicy },
			"participant": func(d *Descriptor) { d.Scope.ParticipantSet[1] = "c" },
			"coordinator": func(d *Descriptor) { d.Coordinator = d.Policy.Device.Instance },
			"lifetime":    func(d *Descriptor) { d.ExpiresAt = d.CreatedAt + MaxSessionLifetimeMillis + 1 },
		} {
			t.Run(string(kind)+"/"+name, func(t *testing.T) {
				v := d
				change(&v)
				if v.ValidateForBinding(b, d.Scope.WalletBindingHash) == nil {
					t.Fatal("binding substitution")
				}
			})
		}
		h := testHeader()
		h.Scope = d.Scope
		h.Sender = d.Local.Sender()
		for _, change := range []func(*Header){func(h *Header) { h.Scope.SessionID = strings.Repeat("b", 64) }, func(h *Header) { h.Sender.Role = core.RolePolicy }, func(h *Header) { h.Sender.PartyID = "b" }, func(h *Header) { h.Sender.CredentialVersion++ }, func(h *Header) { h.Scope.Operation.OwnerCommandHash[0] ^= 1 }, func(h *Header) { h.ExpiresAt = d.ExpiresAt + 1 }} {
			v := h
			change(&v)
			if d.ValidateHeader(v, core.RoleLocal, 1500) == nil {
				t.Fatal("header escaped descriptor")
			}
		}
		if d.ValidateHeader(h, core.RolePolicy, 1500) == nil || d.ValidateAt(d.ExpiresAt) == nil {
			t.Fatal("role or expiry")
		}
	}
	// A correctly shaped owner recovery proof is still a different scope.
	d := testDescriptor(Sign)
	h := testHeader()
	h.Scope = d.Scope
	h.Sender = d.Local.Sender()
	h.Scope.Operation.AuthorizationKind = signing.AuthorizationOwnerRecovery
	if h.Validate() != nil || d.ValidateHeader(h, core.RoleLocal, 1500) == nil {
		t.Fatal("recovery masqueraded as agent")
	}
}

func TestMPCSessionTransitionMatrixAndCAS(t *testing.T) {
	states := []State{Created, Opening, Authenticated, Running, Completed, Aborted, Unknown}
	forward := map[State]State{Created: Opening, Opening: Authenticated, Authenticated: Running, Running: Completed}
	for _, from := range states {
		for _, to := range states {
			want := !from.Terminal() && (forward[from] == to || to == Aborted || to == Unknown)
			if from.CanTransitionTo(to) != want {
				t.Fatal("transition matrix", from, to)
			}
		}
	}
	if State("other").CanTransitionTo(Running) || Running.CanTransitionTo(State("other")) {
		t.Fatal("unknown state")
	}
	r := runningRecord(t, testDescriptor(Sign))
	completed, err := r.Advance(Completed, NoFailure, identity.MessageDigest{1}, r.UpdatedAt+1)
	if err != nil {
		t.Fatal(err)
	}
	if CheckRecordAdvance(completed, completed) != nil {
		t.Fatal("exact retry")
	}
	for _, change := range []func(*Record){func(r *Record) { r.Version++ }, func(r *Record) { r.State = Running; r.OutcomeHash = identity.MessageDigest{}; r.Version++ }, func(r *Record) { r.OutcomeHash[0] ^= 1; r.Version++ }, func(r *Record) { r.Descriptor.Scope.Operation.ActiveConfigID = "other"; r.Version++ }} {
		v := completed
		change(&v)
		if CheckRecordAdvance(completed, v) == nil {
			t.Fatal("terminal rewrite")
		}
	}
	for _, change := range []func(*Record){func(r *Record) { r.Version += 2 }, func(r *Record) { r.UpdatedAt-- }, func(r *Record) { r.DescriptorHash[0] ^= 1 }, func(r *Record) { r.Descriptor.Scope.KeyRef = "other" }} {
		v := r
		v.Version++
		v.State = Unknown
		v.Failure = DeliveryUnknown
		change(&v)
		if CheckRecordAdvance(r, v) == nil {
			t.Fatal("invalid CAS")
		}
	}
	if _, err = r.Advance(Aborted, CancelledBeforeRun, identity.MessageDigest{1}, r.UpdatedAt+1); err == nil {
		t.Fatal("running cancellation claimed definite abort")
	}
	if _, err = r.Advance(Aborted, ProtocolAborted, identity.MessageDigest{1}, r.UpdatedAt+1); err != nil {
		t.Fatal("confirmed protocol abort", err)
	}
	if _, err = r.Advance(Completed, NoFailure, identity.MessageDigest{}, r.UpdatedAt+1); err == nil {
		t.Fatal("transport close became completion")
	}
	if _, err = r.Advance(Completed, NoFailure, identity.MessageDigest{1}, r.Descriptor.ExpiresAt); err == nil {
		t.Fatal("completion after deadline")
	}
	created := testRecord(testDescriptor(Keygen))
	if _, err = created.Advance(Aborted, ExpiredBeforeRun, identity.MessageDigest{1}, created.UpdatedAt+1); err == nil {
		t.Fatal("premature expiry")
	}
}

func TestMPCConcurrencyMatrixKeepsUnknownLocked(t *testing.T) {
	for _, a := range []OperationKind{Sign, Keygen, Refresh} {
		for _, b := range []OperationKind{Sign, Keygen, Refresh} {
			old := runningRecord(t, testDescriptor(a))
			incoming := testDescriptor(b)
			incoming.Scope.SessionID = strings.Repeat("b", 64)
			if CheckConcurrency(old, incoming) == nil {
				t.Fatal("same key parallel operation", a, b)
			}
			if incoming.Scope.Operation.Kind == Sign {
				incoming.Scope.Operation.ActiveConfigID = "config-v2"
				if CheckConcurrency(old, incoming) == nil {
					t.Fatal("different config bypassed same key")
				}
			}
			unknown, err := old.Advance(Unknown, LeaseExpired, identity.MessageDigest{}, old.Descriptor.ExpiresAt+100)
			if err != nil {
				t.Fatal(err)
			}
			if !unknown.BlocksNewSession() || CheckConcurrency(unknown, incoming) == nil {
				t.Fatal("lease expiry released unknown key")
			}
			for _, s := range []State{Opening, Authenticated, Running, Completed, Aborted} {
				if _, err = unknown.Advance(s, NoFailure, identity.MessageDigest{}, unknown.UpdatedAt+1); err == nil {
					t.Fatal("unknown resumed")
				}
			}
			incoming.Scope.WalletID = "other-wallet"
			incoming.Scope.KeyRef = "other-key"
			if CheckConcurrency(unknown, incoming) != nil {
				t.Fatal("unrelated key blocked")
			}
		}
	}
	d := testDescriptor(Sign)
	r := runningRecord(t, d)
	done, err := r.Advance(Completed, NoFailure, identity.MessageDigest{1}, r.UpdatedAt+1)
	if err != nil {
		t.Fatal(err)
	}
	fresh := d
	fresh.Scope.SessionID = strings.Repeat("b", 64)
	for name, change := range map[string]func(*Descriptor){
		"same-wallet-new-key":   func(d *Descriptor) { d.Scope.KeyRef = "new-key" },
		"same-key-new-wallet":   func(d *Descriptor) { d.Scope.WalletID = "new-wallet" },
		"new-device-generation": func(d *Descriptor) { d.Local.Device.CredentialVersion++ },
		"new-config":            func(d *Descriptor) { d.Scope.Operation.ActiveConfigID = "config-v2" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := fresh
			change(&candidate)
			if CheckConcurrency(r, candidate) == nil {
				t.Fatal("logical key collision bypassed serialization")
			}
			forward, err := DescriptorsConflict(r.Descriptor, candidate)
			reverse, reverseErr := DescriptorsConflict(candidate, r.Descriptor)
			if err != nil || reverseErr != nil || !forward || forward != reverse {
				t.Fatal("asymmetric key collision")
			}
		})
	}
	otherEnvironment := fresh
	otherEnvironment.Scope.Environment = "other"
	if CheckConcurrency(r, otherEnvironment) != nil {
		t.Fatal("separate environment blocked")
	}
	if CheckConcurrency(done, fresh) != nil {
		t.Fatal("serial config reuse rejected")
	}
	if CheckConcurrency(done, d) == nil {
		t.Fatal("session ID reused after completion")
	}
	aborted, err := r.Advance(Aborted, ProtocolAborted, identity.MessageDigest{2}, r.UpdatedAt+1)
	if err != nil || CheckConcurrency(aborted, fresh) != nil || CheckConcurrency(aborted, d) == nil {
		t.Fatal("aborted ID reuse or lock", err)
	}
	if (Record{}).BlocksNewSession() == false {
		t.Fatal("invalid record failed open")
	}
}
