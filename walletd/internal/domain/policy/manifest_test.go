package policy_test

import (
	"encoding/json"
	"reflect"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

func TestManifestRejectsInvalidScopeBindingRulesAndBounds(t *testing.T) {
	v := policyvectors.Load(t)[0]
	cases := map[string]func(*policymodel.ManifestFields){
		"unknown version": func(f *policymodel.ManifestFields) { f.Version++ },
		"bad environment": func(f *policymodel.ManifestFields) { f.Scope.Environment = "test\x00other" },
		"missing wallet":  func(f *policymodel.ManifestFields) { f.Scope.Wallet.WalletID = "" },
		"missing key":     func(f *policymodel.ManifestFields) { f.Scope.KeyRef = "" },
		"zero version":    func(f *policymodel.ManifestFields) { f.PolicyVersion = 0 },
		"oversized version": func(f *policymodel.ManifestFields) {
			f.PolicyVersion = domaincore.StateVersion(domaincore.MaxVersion + 1)
		},
		"false genesis":         func(f *policymodel.ManifestFields) { f.PreviousPolicyHash[0] = 1 },
		"missing predecessor":   func(f *policymodel.ManifestFields) { f.PolicyVersion = 2 },
		"missing owner version": func(f *policymodel.ManifestFields) { f.OwnerCredentialVersion = 0 },
		"missing owner key":     func(f *policymodel.ManifestFields) { f.OwnerKeyID = identitymodel.SigningKeyID{} },
		"owner agent key reuse": func(f *policymodel.ManifestFields) { f.OwnerKeyID = f.Agent.Key.KeyID },
		"bad agent key id":      func(f *policymodel.ManifestFields) { f.Agent.Key.KeyID[0] ^= 1 },
		"zero agent version":    func(f *policymodel.ManifestFields) { f.Agent.CredentialVersion = 0 },
		"zero binding":          func(f *policymodel.ManifestFields) { f.Agent.BindingVersion = 0 },
		"candidate agent":       func(f *policymodel.ManifestFields) { f.Agent.Status = identitymodel.CredentialCandidate },
		"owner scope":           func(f *policymodel.ManifestFields) { f.Agent.Scopes = []string{"policy.write"} },
		"unknown scope":         func(f *policymodel.ManifestFields) { f.Agent.Scopes = []string{"transaction.sign-hash"} },
		"unsorted scopes": func(f *policymodel.ManifestFields) {
			f.Agent.Scopes[0], f.Agent.Scopes[1] = f.Agent.Scopes[1], f.Agent.Scopes[0]
		},
		"duplicate scope":      func(f *policymodel.ManifestFields) { f.Agent.Scopes[1] = f.Agent.Scopes[0] },
		"missing validity":     func(f *policymodel.ManifestFields) { f.NotBefore = 0 },
		"empty validity":       func(f *policymodel.ManifestFields) { f.ExpiresAt = f.NotBefore },
		"time overflow":        func(f *policymodel.ManifestFields) { f.ExpiresAt = identitymodel.MaxMessageTime + 1 },
		"unknown rules":        func(f *policymodel.ManifestFields) { f.Rules.Version++ },
		"unknown window":       func(f *policymodel.ManifestFields) { f.Rules.Window = "local_day" },
		"zero rate window":     func(f *policymodel.ManifestFields) { f.Rules.Rate.WindowSeconds = 0 },
		"count overflow":       func(f *policymodel.ManifestFields) { f.Rules.TransactionCount = domaincore.MaxVersion + 1 },
		"missing native value": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].NativeValue.PerTransaction = domainevm.Uint256{} },
		"non EVM chain":        func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Selection.Chain.Namespace = "solana" },
		"chain alias":          func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Selection.Chain.Reference = "01" },
		"unknown profile":      func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Selection.Profile.RulesVersion++ },
		"duplicate chain":      func(f *policymodel.ManifestFields) { f.Rules.EVM = append(f.Rules.EVM, f.Rules.EVM[0]) },
		"too many chains": func(f *policymodel.ManifestFields) {
			for len(f.Rules.EVM) <= policymodel.MaxPolicyChains {
				f.Rules.EVM = append(f.Rules.EVM, f.Rules.EVM[0])
			}
		},
		"duplicate recipient": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Recipients[1] = f.Rules.EVM[0].Recipients[0] },
		"missing recipient":   func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Recipients[0] = domainevm.Address{} },
		"too many recipients": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Recipients = make([]domainevm.Address, domainevm.MaxPolicyAddresses+1)
		},
		"duplicate token": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Tokens = append(f.Rules.EVM[0].Tokens, f.Rules.EVM[0].Tokens[0])
		},
		"missing metadata version": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Tokens[0].Metadata.Version = 0 },
		"per tx above window": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Tokens[0].Amount.PerTransaction, _ = domainevm.ParseUint256("5000001")
		},
		"duplicate trusted call": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].TrustedCalls = append(f.Rules.EVM[0].TrustedCalls, f.Rules.EVM[0].TrustedCalls[0])
		},
		"selector instead of full trust": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].TrustedCalls[0].Methods = "transfer" },
		"wrong accounting": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].TrustedCalls[0].Accounting = domainevm.TransferAccounting
		},
		"missing gas": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Fees.MaxGasLimit = domainevm.GasLimit{} },
		"priority exceeds fee": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Fees.MaxPriorityFeePerGas, _ = domainevm.ParseUint256("3000000000")
		},
		"gas outlay overflow": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Fees.MaxFeePerGas = domainevm.Uint256FromBytes([32]byte{255, 255, 255, 255})
		},
		"zero outstanding": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].MaxOutstanding = 0 },
		"zero variants":    func(f *policymodel.ManifestFields) { f.Rules.EVM[0].MaxVariantsPerNonce = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := v.Fields(t)
			mutate(&f)
			m, err := policymodel.NewManifest(f)
			if err == nil || !reflect.DeepEqual(m, policymodel.Manifest{}) {
				t.Fatalf("accepted invalid input: %v", err)
			}
		})
	}
}

func TestManifestOwnsAllNestedInputAndOutputLists(t *testing.T) {
	f := policyvectors.Load(t)[0].Fields(t)
	m, err := policymodel.NewManifest(f)
	if err != nil {
		t.Fatal(err)
	}
	before := m.Fields()
	mutate := func(f *policymodel.ManifestFields) {
		f.Agent.Scopes[0] = "owner.rotate"
		f.Rules.EVM[0].Recipients[0] = domainevm.Address{}
		f.Rules.EVM[0].DeniedRecipients[0] = domainevm.Address{}
		f.Rules.EVM[0].Tokens[0].Contract = domainevm.Address{}
		f.Rules.EVM[0].TrustedCalls[0].Methods = "none"
		f.Rules.EVM[0].MaxOutstanding++
	}
	mutate(&f)
	detached := m.Fields()
	mutate(&detached)
	if !reflect.DeepEqual(before, m.Fields()) || m.Validate() != nil {
		t.Fatal("manifest aliases mutable lists")
	}
	if _, err := json.Marshal(m); err == nil {
		t.Fatal("implicit manifest JSON allowed")
	}
	if err := json.Unmarshal([]byte("{}"), &m); err == nil || m.Validate() == nil {
		t.Fatal("failed decode retained valid manifest")
	}
}

func TestPolicyVersionChainAndExactRetry(t *testing.T) {
	v := policyvectors.Load(t)
	first := v[0].Manifest(t)
	second := v[3].Manifest(t)
	hash := policymodel.ManifestHash(policyvectors.Hex(t, v[0].HashHex))
	next := policymodel.ManifestHash(policyvectors.Hex(t, v[3].HashHex))
	empty := policymodel.Head{Scope: first.Fields().Scope}
	current := empty
	current.Version, current.Hash = 1, hash
	for _, c := range []struct {
		name string
		head policymodel.Head
		m    policymodel.Manifest
		hash policymodel.ManifestHash
		want policymodel.Transition
	}{
		{"genesis", empty, first, hash, policymodel.Genesis}, {"advance", current, second, next, policymodel.Advance}, {"retry", current, first, hash, policymodel.Unchanged},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := policymodel.CheckVersion(c.head, c.m, c.hash)
			if err != nil || got != c.want {
				t.Fatal(got, err)
			}
		})
	}
	badHead := current
	badHead.Scope.Wallet.WalletID = "other"
	newer := current
	newer.Version = 2
	newer.Hash = next
	for _, c := range []struct {
		h    policymodel.Head
		m    policymodel.Manifest
		hash policymodel.ManifestHash
	}{
		{policymodel.Head{}, first, hash}, {badHead, first, hash}, {current, first, next}, {empty, second, next}, {newer, first, hash}, {current, second, hash}, {current, second, policymodel.ManifestHash{}},
	} {
		if got, err := policymodel.CheckVersion(c.h, c.m, c.hash); err == nil || got != "" {
			t.Fatal("bad history accepted", got, err)
		}
	}
	f := second.Fields()
	f.PolicyVersion = 3
	skip, _ := policymodel.NewManifest(f)
	if _, err := policymodel.CheckVersion(current, skip, next); err == nil {
		t.Fatal("skipped version accepted")
	}
	f = second.Fields()
	f.PreviousPolicyHash[0] ^= 1
	broken, _ := policymodel.NewManifest(f)
	if _, err := policymodel.CheckVersion(current, broken, next); err == nil {
		t.Fatal("broken predecessor accepted")
	}
	max := v[5].Manifest(t)
	maxHash := policymodel.ManifestHash(policyvectors.Hex(t, v[5].HashHex))
	h := policymodel.Head{Scope: max.Fields().Scope, Version: domaincore.StateVersion(domaincore.MaxVersion), Hash: maxHash}
	if transition, err := policymodel.CheckVersion(h, max, maxHash); err != nil || transition != policymodel.Unchanged {
		t.Fatal("maximum exact retry rejected")
	}
	if _, err := policymodel.CheckVersion(h, first, hash); err == nil {
		t.Fatal("version overflow/rollback accepted")
	}
}
