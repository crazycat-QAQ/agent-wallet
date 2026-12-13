package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Read-only fixed internal evaluator. Authorization/Reserve/Gate must consume a
// freshly evaluated snapshot in their own UOW; no route or signer is installed.
func newEVMPolicyEngine(store storage.UnitOfWork) (*policy.EVMPolicyEngine, error) {
	m, e := canonical.NewPolicyManifestCodec()
	if e != nil {
		return nil, e
	}
	ms, e := identityadapter.NewPolicySignatures(m)
	if e != nil {
		return nil, e
	}
	b, e := canonical.NewPolicyActivationCodec()
	if e != nil {
		return nil, e
	}
	c, e := canonical.New()
	if e != nil {
		return nil, e
	}
	sig, e := identityadapter.New(c)
	if e != nil {
		return nil, e
	}
	evidence, e := auth.NewCommittedPolicyActivationVerifier(c, sig)
	if e != nil {
		return nil, e
	}
	ic, e := canonical.NewEVMIntentCodec()
	if e != nil {
		return nil, e
	}
	pc, e := canonical.NewEVMPlanCodec()
	if e != nil {
		return nil, e
	}
	cc, e := canonical.NewEVMConfirmationCodec()
	if e != nil {
		return nil, e
	}
	rc, e := canonical.NewReplacementCodec()
	if e != nil {
		return nil, e
	}
	return policy.NewEVMPolicyEngine(policy.EVMPolicyDependencies{Replacements: rc, Store: store, Manifests: m, ManifestSignatures: ms, ActivationBodies: b, IdentityCodec: c, IdentitySignatures: sig, ActivationEvidence: evidence, Intents: ic, Plans: pc, Confirmations: cc, Native: chainadapter.NativeTransferCodec{}, ERC20: chainadapter.ERC20TransferCodec{}, Contract: chainadapter.TrustedContractCallCodec{}, Capabilities: localhd.KeyCapabilities(), Now: func() time.Time { return time.Now().UTC() }})
}
