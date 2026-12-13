// Package policyvectors loads public, immutable reference inputs for tests only.
// It never computes expected CBOR, hashes or signatures with production code.
package policyvectors

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
)

const OwnerPublicHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
const AgentPublicHex = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
const OwnerSeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
const AgentSeedHex = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"

type Vector struct {
	Name                                                        string
	Input                                                       Input
	CborHex, HashHex, RulesHashHex, SignatureHex, SignedCborHex string
}
type Input struct {
	Environment, Instance, Wallet, KeyRef, PolicyVersion, PreviousHash, OwnerVersion string
	AgentID, AgentVersion, BindingVersion, AgentStatus, NotBefore, ExpiresAt         string
	Scopes                                                                           []string
	Rules                                                                            RulesInput
}
type RulesInput struct {
	Window, Count string
	CountReverted bool
	Rate          [2]string
	Chains        []ChainInput
}
type ChainInput struct {
	ChainID                                string
	AllowNative                            bool
	Recipients, Denied, Trusted            []string
	Tokens                                 []TokenInput
	NativeMetadata, NativeValue, GasBudget [2]string
	Fees                                   [3]string
	Outstanding, Variants                  string
}
type TokenInput struct {
	Contract         string
	Metadata, Amount [2]string
}

func Load(t testing.TB) []Vector {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "../../../protocol/testdata/policy-manifest-v1/vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Schema  string
		Vectors []Vector
	}
	if err = json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Schema != "agent-wallet/policy-manifest-vectors/v1" || len(corpus.Vectors) != 6 {
		t.Fatal("wrong fixture corpus")
	}
	return corpus.Vectors
}
func Hex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func Number(t testing.TB, s string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
func amount(t testing.TB, values [2]string) domainevm.AmountLimit {
	t.Helper()
	a, err := domainevm.ParseUint256(values[0])
	if err != nil {
		t.Fatal(err)
	}
	b, err := domainevm.ParseUint256(values[1])
	if err != nil {
		t.Fatal(err)
	}
	return domainevm.AmountLimit{PerTransaction: a, PerWindow: b}
}
func metadata(t testing.TB, values [2]string) domainevm.PolicyAssetMetadata {
	t.Helper()
	n := Number(t, values[0])
	if n > 255 {
		t.Fatal("bad fixture decimals")
	}
	return domainevm.PolicyAssetMetadata{Decimals: uint8(n), Version: domaincore.StateVersion(Number(t, values[1]))}
}
func address(t testing.TB, s string) domainevm.Address {
	t.Helper()
	a, err := domainevm.ParseCanonicalAddress("0x" + s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func addresses(t testing.TB, list []string) []domainevm.Address {
	t.Helper()
	result := make([]domainevm.Address, len(list))
	for i, s := range list {
		result[i] = address(t, s)
	}
	return result
}
func (v Vector) Fields(t testing.TB) policymodel.ManifestFields {
	t.Helper()
	i := v.Input
	owner := identitymodel.IdentityPublicKey(Hex(t, OwnerPublicHex))
	agent := identitymodel.IdentityPublicKey(Hex(t, AgentPublicHex))
	rules := policymodel.Rules{Version: 1, Window: policymodel.Window(i.Rules.Window), TransactionCount: Number(t, i.Rules.Count), CountReverted: i.Rules.CountReverted,
		Rate: policymodel.RateLimit{WindowSeconds: Number(t, i.Rules.Rate[0]), MaxRequests: Number(t, i.Rules.Rate[1])}, EVM: make([]domainevm.PolicyRules, len(i.Rules.Chains))}
	for j, chain := range i.Rules.Chains {
		gas, err := domainevm.ParseGasLimit(chain.Fees[0])
		if err != nil {
			t.Fatal(err)
		}
		fee, err := domainevm.ParseUint256(chain.Fees[1])
		if err != nil {
			t.Fatal(err)
		}
		tip, err := domainevm.ParseUint256(chain.Fees[2])
		if err != nil {
			t.Fatal(err)
		}
		r := domainevm.PolicyRules{Selection: domainchain.Selection{Chain: domainchain.Ref{Namespace: domainevm.Namespace, Reference: chain.ChainID}, Profile: domainevm.Descriptor().Ref},
			AllowNativeTransfer: chain.AllowNative, Recipients: addresses(t, chain.Recipients), DeniedRecipients: addresses(t, chain.Denied),
			NativeMetadata: metadata(t, chain.NativeMetadata), NativeValue: amount(t, chain.NativeValue), GasBudget: amount(t, chain.GasBudget),
			Fees: domainevm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}, MaxOutstanding: Number(t, chain.Outstanding), MaxVariantsPerNonce: Number(t, chain.Variants),
			Tokens: make([]domainevm.TokenPolicy, len(chain.Tokens)), TrustedCalls: make([]domainevm.TrustedContractPolicy, len(chain.Trusted))}
		for k, token := range chain.Tokens {
			r.Tokens[k] = domainevm.TokenPolicy{Contract: address(t, token.Contract), Metadata: metadata(t, token.Metadata), Amount: amount(t, token.Amount)}
		}
		for k, contract := range chain.Trusted {
			r.TrustedCalls[k] = domainevm.TrustedContractPolicy{Contract: address(t, contract), Methods: domainevm.AllContractMethods, Accounting: domainevm.OuterTransactionOnly}
		}
		rules.EVM[j] = r
	}
	return policymodel.ManifestFields{Version: 1, Scope: policymodel.Scope{Environment: i.Environment, Wallet: domaincore.WalletRef{InstanceID: domaincore.InstanceID(i.Instance), WalletID: domaincore.WalletID(i.Wallet)}, KeyRef: i.KeyRef},
		PolicyVersion: domaincore.StateVersion(Number(t, i.PolicyVersion)), PreviousPolicyHash: policymodel.ManifestHash(Hex(t, i.PreviousHash)), OwnerCredentialVersion: identitymodel.CredentialVersion(Number(t, i.OwnerVersion)), OwnerKeyID: identitymodel.IdentityKeyID(owner),
		Agent:     policymodel.AgentBinding{AgentID: i.AgentID, Key: identitymodel.CredentialKey{PublicKey: agent, KeyID: identitymodel.IdentityKeyID(agent)}, CredentialVersion: identitymodel.CredentialVersion(Number(t, i.AgentVersion)), BindingVersion: domaincore.StateVersion(Number(t, i.BindingVersion)), Status: identitymodel.CredentialStatus(i.AgentStatus), Scopes: append([]string(nil), i.Scopes...)},
		NotBefore: identitymodel.MessageTime(Number(t, i.NotBefore)), ExpiresAt: identitymodel.MessageTime(Number(t, i.ExpiresAt)), Rules: rules}
}
func (v Vector) Manifest(t testing.TB) policymodel.Manifest {
	t.Helper()
	m, err := policymodel.NewManifest(v.Fields(t))
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func (v Vector) Signed(t testing.TB) policymodel.SignedManifest {
	t.Helper()
	return policymodel.SignedManifest{Manifest: v.Manifest(t), Signature: identitymodel.MessageSignature(Hex(t, v.SignatureHex))}
}
