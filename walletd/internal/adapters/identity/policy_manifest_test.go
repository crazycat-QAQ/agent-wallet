package identity_test

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

func TestPolicySignaturesMatchIndependentVectors(t *testing.T) {
	c, _ := canonicalcbor.NewPolicyManifestCodec()
	s, err := identityadapter.NewPolicySignatures(c)
	if err != nil {
		t.Fatal(err)
	}
	owner := identitymodel.IdentityPublicKey(policyvectors.Hex(t, policyvectors.OwnerPublicHex))
	wrong := identitymodel.IdentityPublicKey(policyvectors.Hex(t, policyvectors.AgentPublicHex))
	for _, v := range policyvectors.Load(t) {
		t.Run(v.Name, func(t *testing.T) {
			signed := v.Signed(t)
			if err := s.VerifyPolicyManifest(context.Background(), owner, signed); err != nil {
				t.Fatal(err)
			}
			if err := s.VerifyPolicyManifest(context.Background(), wrong, signed); err == nil {
				t.Fatal("wrong authority accepted")
			}
			signed.Signature[0] ^= 1
			if err := s.VerifyPolicyManifest(context.Background(), owner, signed); err != domaincore.ErrIdentitySignatureInvalid {
				t.Fatal(err)
			}
		})
	}
}

func TestPolicySignaturesCommitEveryMeaningfulField(t *testing.T) {
	c, _ := canonicalcbor.NewPolicyManifestCodec()
	s, _ := identityadapter.NewPolicySignatures(c)
	v := policyvectors.Load(t)[0]
	owner := identitymodel.IdentityPublicKey(policyvectors.Hex(t, policyvectors.OwnerPublicHex))
	mutations := map[string]func(*policymodel.ManifestFields){
		"environment": func(f *policymodel.ManifestFields) { f.Scope.Environment = "prod" }, "instance": func(f *policymodel.ManifestFields) { f.Scope.Wallet.InstanceID = "other" }, "wallet": func(f *policymodel.ManifestFields) { f.Scope.Wallet.WalletID = "other" }, "keyRef": func(f *policymodel.ManifestFields) { f.Scope.KeyRef = "other" },
		"policy version": func(f *policymodel.ManifestFields) { f.PolicyVersion = 2; f.PreviousPolicyHash[0] = 1 }, "owner version": func(f *policymodel.ManifestFields) { f.OwnerCredentialVersion++ },
		"agent ID": func(f *policymodel.ManifestFields) { f.Agent.AgentID = "other" }, "agent credential": func(f *policymodel.ManifestFields) { f.Agent.CredentialVersion++ }, "binding": func(f *policymodel.ManifestFields) { f.Agent.BindingVersion++ }, "status": func(f *policymodel.ManifestFields) { f.Agent.Status = identitymodel.CredentialSuspended }, "scopes": func(f *policymodel.ManifestFields) { f.Agent.Scopes = f.Agent.Scopes[:2] },
		"not before": func(f *policymodel.ManifestFields) { f.NotBefore++ }, "expiry": func(f *policymodel.ManifestFields) { f.ExpiresAt++ }, "window": func(f *policymodel.ManifestFields) { f.Rules.Window = policymodel.UTCDay }, "count": func(f *policymodel.ManifestFields) { f.Rules.TransactionCount++ }, "count reverted": func(f *policymodel.ManifestFields) { f.Rules.CountReverted = false }, "rate window": func(f *policymodel.ManifestFields) { f.Rules.Rate.WindowSeconds++ }, "rate count": func(f *policymodel.ManifestFields) { f.Rules.Rate.MaxRequests++ },
		"chain": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Selection.Chain.Reference = "137" }, "native permission": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].AllowNativeTransfer = false }, "recipient": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Recipients = f.Rules.EVM[0].Recipients[:1] }, "deny list": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].DeniedRecipients = nil },
		"token contract": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Tokens[0].Contract = f.Rules.EVM[0].Recipients[0] }, "token decimals": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Tokens[0].Metadata.Decimals++ }, "token metadata": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Tokens[0].Metadata.Version++ }, "token per tx": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Tokens[0].Amount.PerTransaction, _ = domainevm.ParseUint256("1")
		}, "token per window": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Tokens[0].Amount.PerWindow, _ = domainevm.ParseUint256("5000001")
		},
		"trusted target": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].TrustedCalls[0].Contract = f.Rules.EVM[0].Recipients[0]
		}, "trusted removed": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].TrustedCalls = nil }, "native decimals": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].NativeMetadata.Decimals++ }, "native metadata": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].NativeMetadata.Version++ },
		"native per tx": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].NativeValue.PerTransaction, _ = domainevm.ParseUint256("1")
		}, "native per window": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].NativeValue.PerWindow, _ = domainevm.ParseUint256("5000000000000000001")
		}, "gas limit": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].Fees.MaxGasLimit, _ = domainevm.NewGasLimit(99999) }, "max fee": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Fees.MaxFeePerGas, _ = domainevm.ParseUint256("2000000001")
		}, "priority fee": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].Fees.MaxPriorityFeePerGas, _ = domainevm.ParseUint256("1000000001")
		},
		"gas per tx": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].GasBudget.PerTransaction, _ = domainevm.ParseUint256("1")
		}, "gas per window": func(f *policymodel.ManifestFields) {
			f.Rules.EVM[0].GasBudget.PerWindow, _ = domainevm.ParseUint256("1000000000000001")
		}, "outstanding": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].MaxOutstanding++ }, "variants": func(f *policymodel.ManifestFields) { f.Rules.EVM[0].MaxVariantsPerNonce++ },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			fields := v.Fields(t)
			mutate(&fields)
			changed, err := policymodel.NewManifest(fields)
			if err != nil {
				t.Fatal("invalid mutation does not exercise signature", err)
			}
			signed := v.Signed(t)
			signed.Manifest = changed
			if err := s.VerifyPolicyManifest(context.Background(), owner, signed); err != domaincore.ErrIdentitySignatureInvalid {
				t.Fatal("field not committed", err)
			}
		})
	}
}

type policyHashFault struct {
	protocolports.PolicyManifestCodec
	cancel context.CancelFunc
}

func (c policyHashFault) HashManifest(m policymodel.Manifest) (policymodel.ManifestHash, error) {
	h, e := c.PolicyManifestCodec.HashManifest(m)
	c.cancel()
	return h, e
}

func TestPolicySignatureStrictKeysContextAndDomain(t *testing.T) {
	c, _ := canonicalcbor.NewPolicyManifestCodec()
	s, _ := identityadapter.NewPolicySignatures(c)
	v := policyvectors.Load(t)[0]
	signed := v.Signed(t)
	owner := identitymodel.IdentityPublicKey(policyvectors.Hex(t, policyvectors.OwnerPublicHex))
	if err := s.VerifyPolicyManifest(nil, owner, signed); err != domaincore.ErrInvalidArgument {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.VerifyPolicyManifest(ctx, owner, signed); err != context.Canceled {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	fault, _ := identityadapter.NewPolicySignatures(policyHashFault{c, cancel})
	if err := fault.VerifyPolicyManifest(ctx, owner, signed); err != context.Canceled {
		t.Fatal("cancelled digest published", err)
	}
	for _, key := range []identitymodel.IdentityPublicKey{{}, {1}, {0xed, 0xff, 0xff, 0xff}} {
		if err := s.VerifyPolicyManifest(context.Background(), key, signed); err == nil {
			t.Fatal("invalid Owner point accepted")
		}
	}
	f := v.Fields(t)
	f.Agent.Key.PublicKey = identitymodel.IdentityPublicKey{1}
	f.Agent.Key.KeyID = identitymodel.IdentityKeyID(f.Agent.Key.PublicKey)
	signed.Manifest, _ = policymodel.NewManifest(f)
	h, _ := c.HashManifest(signed.Manifest)
	private := ed25519.NewKeyFromSeed(policyvectors.Hex(t, policyvectors.OwnerSeedHex))
	signed.Signature = identitymodel.MessageSignature(ed25519.Sign(private, h[:]))
	if err := s.VerifyPolicyManifest(context.Background(), owner, signed); err != domaincore.ErrInvalidIdentityPublicKey {
		t.Fatal("Owner signature accepted invalid Agent point", err)
	}
	signed = v.Signed(t)
	encoded, _ := c.EncodeManifest(signed.Manifest)
	signed.Signature = identitymodel.MessageSignature(ed25519.Sign(private, encoded))
	if err := s.VerifyPolicyManifest(context.Background(), owner, signed); err != domaincore.ErrIdentitySignatureInvalid {
		t.Fatal("raw CBOR signature accepted", err)
	}
	h, _ = c.HashManifest(signed.Manifest)
	agentPrivate := ed25519.NewKeyFromSeed(policyvectors.Hex(t, policyvectors.AgentSeedHex))
	signed.Signature = identitymodel.MessageSignature(ed25519.Sign(agentPrivate, h[:]))
	if err := s.VerifyPolicyManifest(context.Background(), owner, signed); err != domaincore.ErrIdentitySignatureInvalid {
		t.Fatal("Agent signed Owner policy", err)
	}
}

func FuzzPolicyManifestSignatureBinding(f *testing.F) {
	c, _ := canonicalcbor.NewPolicyManifestCodec()
	s, _ := identityadapter.NewPolicySignatures(c)
	v := policyvectors.Load(f)[0]
	signed := v.Signed(f)
	owner := identitymodel.IdentityPublicKey(policyvectors.Hex(f, policyvectors.OwnerPublicHex))
	f.Add(uint8(0), uint8(1))
	f.Add(uint8(63), uint8(128))
	f.Fuzz(func(t *testing.T, index, mask uint8) {
		if mask == 0 {
			return
		}
		bad := signed
		bad.Signature[index%64] ^= mask
		if err := s.VerifyPolicyManifest(context.Background(), owner, bad); err == nil {
			t.Fatal("mutated signature accepted")
		}
	})
}
