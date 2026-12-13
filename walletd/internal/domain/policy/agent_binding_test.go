package policy_test

import (
	"bytes"
	"crypto/ed25519"
	"reflect"
	"testing"
	"time"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

func bindingTestKey(n byte) identity.CredentialKey {
	p := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32))
	key := identity.IdentityPublicKey(p[32:])
	return identity.CredentialKey{PublicKey: key, KeyID: identity.IdentityKeyID(key)}
}
func bindingCurrent(t testing.TB) identity.AgentCredential {
	b := policyvectors.Load(t)[0].Fields(t).Agent
	at := time.Unix(1800000000, 0).UTC()
	return identity.AgentCredential{Ref: identity.AgentCredentialRef{Wallet: core.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"}, AgentID: b.AgentID, CredentialVersion: 1}, Key: b.Key, Scopes: b.Scopes, Status: identity.CredentialActive, BindingVersion: 1, RecordVersion: core.RecordVersion{Version: 2, CreatedAt: at, UpdatedAt: at}}
}
func bindingTarget(current identity.AgentCredential) model.AgentBinding {
	return model.AgentBinding{AgentID: current.Ref.AgentID, Key: current.Key, CredentialVersion: current.Ref.CredentialVersion, BindingVersion: current.BindingVersion, Status: current.Status, Scopes: append([]string(nil), current.Scopes...)}
}
func bindingHistory(t testing.TB, current *identity.AgentCredential, target model.AgentBinding) model.BindingHistory {
	t.Helper()
	f := model.BindingHistoryFields{Wallet: core.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"}, TargetAgentID: target.AgentID, TargetKeyID: target.Key.KeyID, LatestBinding: current}
	if current != nil {
		if current.Status == identity.CredentialActive {
			f.Active = current
		}
		if current.Ref.AgentID == target.AgentID {
			f.TargetLatest = current
			if current.Key == target.Key {
				f.TargetKeyUse = current
			}
		}
	}
	h, err := model.NewBindingHistory(f)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestBindingLifecycleUsesExistingGenerationsAndCAS(t *testing.T) {
	base := bindingCurrent(t)
	for _, kind := range []model.BindingChangeKind{model.BindingKeep, model.BindingEnroll, model.BindingReplace, model.BindingRotate, model.BindingSuspend, model.BindingResume, model.BindingRevoke} {
		t.Run(string(kind), func(t *testing.T) {
			old := base.Clone()
			target := bindingTarget(old)
			current := &old
			switch kind {
			case model.BindingEnroll:
				current = nil
			case model.BindingReplace:
				target.AgentID = "agent-2"
				target.Key = bindingTestKey(21)
				target.BindingVersion = 2
			case model.BindingRotate:
				target.Key = bindingTestKey(22)
				target.BindingVersion = 2
				target.CredentialVersion = 2
			case model.BindingSuspend:
				target.Status = identity.CredentialSuspended
			case model.BindingResume:
				old.Status = identity.CredentialSuspended
			case model.BindingRevoke:
				target.Status = identity.CredentialRevoked
			}
			h := bindingHistory(t, current, target)
			change, err := model.PlanAgentBinding(h, target)
			if err != nil || change.Kind() != kind {
				t.Fatal(change.Kind(), err)
			}
			writes, err := change.Stage(base.UpdatedAt.Add(time.Second))
			if err != nil || !target.MatchesCredential(writes.Final) {
				t.Fatal(writes, err)
			}
			newGeneration := kind == model.BindingEnroll || kind == model.BindingReplace || kind == model.BindingRotate
			if (writes.Candidate != nil) != newGeneration || change.RequiresPossession() != (newGeneration || kind == model.BindingResume) {
				t.Fatal("wrong lifecycle classification")
			}
			if newGeneration {
				if writes.Candidate.Status != identity.CredentialCandidate || writes.Candidate.Version != 1 || writes.Final.Version != 2 || writes.ExpectedFinalVersion != 1 {
					t.Fatal("wrong activation sequence")
				}
			}
			if kind == model.BindingSuspend || kind == model.BindingResume || kind == model.BindingRevoke {
				if writes.Candidate != nil || writes.Final.Ref != old.Ref || writes.Final.BindingVersion != old.BindingVersion || writes.Final.Version != old.Version+1 {
					t.Fatal("status change reset credential/binding history")
				}
			}
			if kind == model.BindingReplace || kind == model.BindingRotate {
				if writes.Retired == nil || writes.Retired.Status != identity.CredentialRevoked || writes.Retired.Ref != old.Ref {
					t.Fatal("old generation not retired")
				}
			}
		})
	}
}

func TestBindingRejectsResetsRevokedKeysAndVersionOverflow(t *testing.T) {
	base := bindingCurrent(t)
	cases := map[string]func(*identity.AgentCredential, *model.AgentBinding){
		"skipped binding":    func(o *identity.AgentCredential, n *model.AgentBinding) { n.BindingVersion = 3 },
		"reset binding":      func(o *identity.AgentCredential, n *model.AgentBinding) { n.BindingVersion = 1 },
		"skipped credential": func(o *identity.AgentCredential, n *model.AgentBinding) { n.CredentialVersion = 3 },
		"reset credential":   func(o *identity.AgentCredential, n *model.AgentBinding) { n.CredentialVersion = 1 },
		"revoked same key": func(o *identity.AgentCredential, n *model.AgentBinding) {
			o.Status = identity.CredentialRevoked
			n.Key = o.Key
		},
		"revoked same generation": func(o *identity.AgentCredential, n *model.AgentBinding) {
			o.Status = identity.CredentialRevoked
			n.Key = o.Key
			n.CredentialVersion = 1
			n.BindingVersion = 1
		},
		"same key no scope change": func(o *identity.AgentCredential, n *model.AgentBinding) { n.Key = o.Key },
		"binding overflow": func(o *identity.AgentCredential, n *model.AgentBinding) {
			o.BindingVersion = core.StateVersion(core.MaxVersion)
		},
		"credential overflow": func(o *identity.AgentCredential, n *model.AgentBinding) {
			o.Ref.CredentialVersion = identity.CredentialVersion(core.MaxVersion)
		},
		"row CAS overflow": func(o *identity.AgentCredential, n *model.AgentBinding) {
			o.Version = core.StateVersion(core.MaxVersion)
		},
		"new generation suspended": func(o *identity.AgentCredential, n *model.AgentBinding) { n.Status = identity.CredentialSuspended },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			old := base.Clone()
			target := bindingTarget(old)
			target.Key = bindingTestKey(42)
			target.CredentialVersion = 2
			target.BindingVersion = 2
			mutate(&old, &target)
			h := bindingHistory(t, &old, target)
			if c, err := model.PlanAgentBinding(h, target); err == nil || c.Kind() != "" {
				t.Fatal("invalid transition accepted", c.Kind(), err)
			}
		})
	}
	target := bindingTarget(base)
	target.CredentialVersion = 2
	target.BindingVersion = 2
	target.Scopes = []string{"wallet.read"}
	if c, err := model.PlanAgentBinding(bindingHistory(t, &base, target), target); err != nil || c.Kind() != model.BindingRotate {
		t.Fatal("current key scope change rejected", err)
	}
	target.Key = bindingTestKey(43)
	h := bindingHistory(t, &base, target)
	f := h.Fields()
	used := base.Clone()
	used.Key = target.Key
	used.Ref.CredentialVersion = 1
	used.Status = identity.CredentialRevoked
	newer := base.Clone()
	newer.Ref.CredentialVersion = 2
	newer.BindingVersion = 2
	f.LatestBinding = &newer
	f.Active = &newer
	f.TargetLatest = &newer
	f.TargetKeyUse = &used
	h, err := model.NewBindingHistory(f)
	if err != nil {
		t.Fatal(err)
	}
	target.CredentialVersion = 3
	target.BindingVersion = 3
	if _, err := model.PlanAgentBinding(h, target); err == nil {
		t.Fatal("historical retired key reused")
	}
}

func TestBindingHistoryAndPreparationsOwnTheirLists(t *testing.T) {
	old := bindingCurrent(t)
	target := bindingTarget(old)
	target.Scopes = []string{"wallet.read"}
	target.CredentialVersion = 2
	target.BindingVersion = 2
	h := bindingHistory(t, &old, target)
	c, err := model.PlanAgentBinding(h, target)
	if err != nil {
		t.Fatal(err)
	}
	old.Scopes[0] = "owner.rotate"
	target.Scopes[0] = "owner.rotate"
	fields := h.Fields()
	fields.LatestBinding.Scopes[0] = "owner.rotate"
	copy := c.Target()
	copy.Scopes[0] = "owner.rotate"
	writes, err := c.Stage(time.Unix(1800000001, 0).UTC())
	if err != nil || !reflect.DeepEqual(writes.Final.Scopes, []string{"wallet.read"}) || h.Validate() != nil {
		t.Fatal("mutable alias", err)
	}
	writes.Candidate.Scopes[0] = "owner.rotate"
	if writes.Final.Scopes[0] != "wallet.read" {
		t.Fatal("candidate/final alias")
	}
	b := identity.AgentRotationBody{Wallet: writes.Final.Ref.Wallet, OperationID: "rotate-1", AgentID: writes.Final.Ref.AgentID, ExpectedCredentialVersion: 1, ExpectedRecordVersion: 2, ExpectedBindingVersion: 1, PublicKey: writes.Final.Key.PublicKey, Scopes: []string{"wallet.read"}}
	if err = c.CheckRotationBody(b); err != nil {
		t.Fatal(err)
	}
	b.Scopes = []string{"transaction.prepare"}
	if err = c.CheckRotationBody(b); err == nil {
		t.Fatal("rotation outside Manifest accepted")
	}
}

func TestBindingHistoryRejectsIncompleteOrInconsistentSnapshots(t *testing.T) {
	old := bindingCurrent(t)
	target := bindingTarget(old)
	base := bindingHistory(t, &old, target).Fields()
	for name, mutate := range map[string]func(*model.BindingHistoryFields){
		"missing global history": func(f *model.BindingHistoryFields) { f.LatestBinding = nil }, "missing target history": func(f *model.BindingHistoryFields) { f.TargetLatest = nil }, "missing key history": func(f *model.BindingHistoryFields) { f.TargetKeyUse = nil }, "missing active": func(f *model.BindingHistoryFields) { f.Active = nil },
		"wrong wallet": func(f *model.BindingHistoryFields) { f.Wallet.WalletID = "other" }, "wrong target": func(f *model.BindingHistoryFields) { f.TargetAgentID = "other" }, "candidate row": func(f *model.BindingHistoryFields) { f.LatestBinding.Status = identity.CredentialCandidate }, "inconsistent active": func(f *model.BindingHistoryFields) { f.Active.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := model.NewBindingHistory(base)
			f := h.Fields()
			mutate(&f)
			if _, err := model.NewBindingHistory(f); err == nil {
				t.Fatal("incomplete snapshot accepted")
			}
		})
	}
}

func FuzzAgentBindingVersions(f *testing.F) {
	old := bindingCurrent(f)
	f.Add(uint64(2), uint64(2), uint8(0))
	f.Add(uint64(core.MaxVersion), uint64(core.MaxVersion), uint8(1))
	f.Fuzz(func(t *testing.T, generation, binding uint64, mode uint8) {
		current := old.Clone()
		target := bindingTarget(current)
		target.Key = bindingTestKey(52)
		target.CredentialVersion = identity.CredentialVersion(generation)
		target.BindingVersion = core.StateVersion(binding)
		if mode&1 != 0 {
			current.Status = identity.CredentialRevoked
		}
		history := bindingHistory(t, &current, target)
		change, err := model.PlanAgentBinding(history, target)
		if err != nil {
			return
		}
		writes, err := change.Stage(old.UpdatedAt.Add(time.Second))
		if err != nil || writes.Final.Ref.CredentialVersion <= current.Ref.CredentialVersion || writes.Final.BindingVersion <= current.BindingVersion || writes.Final.Status != identity.CredentialActive {
			t.Fatal("accepted rollback/invalid stage", err)
		}
	})
}
