package composition

import (
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	management "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/management"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	reconciliation "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/reconciliation"
	replacement "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/replacement"
	signingapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/signing"
	transaction "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	config "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func newManagement(store storage.UnitOfWork, n *LocalNode, cfg config.Config) (*management.Service, error) {
	return newLocalManagement(store, n, cfg, true)
}
func newLocalManagement(store storage.UnitOfWork, n *LocalNode, cfg config.Config, enableSigning bool) (*management.Service, error) {
	codec, e := canonical.NewManagementCodec()
	if e != nil {
		return nil, e
	}
	id, e := canonical.New()
	if e != nil {
		return nil, e
	}
	sig, e := crypt.New(id)
	if e != nil {
		return nil, e
	}
	pc, e := canonical.NewPolicyManifestCodec()
	if e != nil {
		return nil, e
	}
	ps, e := crypt.NewPolicySignatures(pc)
	if e != nil {
		return nil, e
	}
	pairings := n.pairings
	opts := auth.AuthenticationOptions{LocalPolicySignatures: ps, InstanceID: cfg.InstanceID, NodeRole: core.RoleLocal, MPCAddressAgent: pairings.MPCAddressAgent, MPCTransactionAgent: pairings.MPCTransactionAgent}
	a, e := auth.NewAuthenticators(store, id, sig, opts)
	if e != nil {
		return nil, e
	}
	az, e := auth.NewAPIAuthorizer(store, opts)
	if e != nil {
		return nil, e
	}
	replay, e := auth.NewReplayGuard(store, opts)
	if e != nil {
		return nil, e
	}
	ac, e := canonical.NewPolicyActivationCodec()
	if e != nil {
		return nil, e
	}
	engine, e := policy.NewActivationEngine(pc, ps, ac, id, sig, policy.LocalHDPolicyKeys{}, func() time.Time { return time.Now().UTC() })
	if e != nil {
		return nil, e
	}
	passwords, e := keyruntime.NewManagementPasswords(n.keys)
	if e != nil {
		return nil, e
	}
	export, e := keyruntime.NewWalletBackupRuntime(n.keys, newEnvelopeCipher())
	if e != nil {
		return nil, e
	}
	audit, ar, e := newAuditServices(n.keys)
	if e != nil {
		return nil, e
	}
	journal, jr, e := newCriticalJournal(n.keys)
	if e != nil {
		return nil, e
	}
	dc, e := canonical.NewAddressDerivationCodec()
	if e != nil {
		return nil, e
	}
	ic, e := canonical.NewEVMIntentCodec()
	if e != nil {
		return nil, e
	}
	plans, e := canonical.NewEVMPlanCodec()
	if e != nil {
		return nil, e
	}
	cc, e := canonical.NewEVMConfirmationCodec()
	if e != nil {
		return nil, e
	}
	qc, e := canonical.NewAuthorizationCodec()
	if e != nil {
		return nil, e
	}
	preparers := map[chain.Selection]*transaction.EVMPreparer{}
	for selection, services := range n.evm {
		if services.prepare != nil {
			preparers[selection] = services.prepare
		}
	}
	sa, e := newEVMSignatureAdapter()
	if e != nil {
		return nil, e
	}
	assembler, e := newEVMSignatureAssembler()
	if e != nil {
		return nil, e
	}
	payloads, e := newEVMSignedPayloadCodec()
	if e != nil {
		return nil, e
	}
	stored, e := evmadapter.NewStoredPayloadVerifier(assembler, payloads)
	if e != nil {
		return nil, e
	}
	runtime, e := keyruntime.NewSigningRuntime(n.keys, newEnvelopeCipher(), localhd.BIP32Deriver{})
	if e != nil {
		return nil, e
	}
	factory := func(lease secret.InstanceUnlockLease) (*signingapp.LocalHD, error) {
		gate, e := n.quota.LocalHDGate(lease)
		if e != nil {
			return nil, e
		}
		return signingapp.NewLocalHD(n.quota, gate, runtime, localhd.Secp256k1Signer{})
	}
	reads, e := canonical.NewPayloadReadCodec()
	if e != nil {
		return nil, e
	}
	queries, e := canonical.NewQueryCodec()
	if e != nil {
		return nil, e
	}
	bc, e := canonical.NewBroadcastReportCodec()
	if e != nil {
		return nil, e
	}
	rc, e := canonical.NewReconcileRequestCodec()
	if e != nil {
		return nil, e
	}
	observations, e := canonical.NewReconciliationCodec()
	if e != nil {
		return nil, e
	}
	reconcilers := map[chain.Selection]*reconciliation.Service{}
	for selection, services := range n.evm {
		if services.reconcile != nil {
			reconcilers[selection] = services.reconcile
		}
	}
	variantCodec, e := canonical.NewReplacementCodec()
	if e != nil {
		return nil, e
	}
	abortCodec, e := canonical.NewEVMAbortCodec()
	if e != nil {
		return nil, e
	}
	critical, e := canonical.NewCriticalCodec()
	if e != nil {
		return nil, e
	}
	variants := map[chain.Selection]*replacement.Service{}
	for selection, services := range n.evm {
		if services.replace != nil {
			variants[selection] = services.replace
		}
	}
	variantFactory := func(lease secret.InstanceUnlockLease, service *replacement.Service) (*signingapp.LocalHD, error) {
		gate, e := service.LocalHDGate(lease, critical)
		if e != nil {
			return nil, e
		}
		return signingapp.NewLocalHD(service, gate, runtime, localhd.Secp256k1Signer{})
	}
	mpcAddresses, e := newMPCAddressDerivation(n.keys)
	if e != nil {
		return nil, e
	}
	inv := recoveryInventory(store, cfg, n.keys)
	return management.New(management.Dependencies{FinalityRules: cfg.FinalityRules(), OpenInput: n.keys.OpenOwnerInput, RecipientVersion: cfg.RecipientVersion(), PolicySignatures: ps, BindingSignatures: sig, Inventory: inv, MPCAddresses: mpcAddresses, Pairings: pairings, Replacements: variants, ReplacementCodec: variantCodec, Aborts: abortCodec, Aborter: n.abort, VariantSigners: variantFactory, Reconcilers: reconcilers, ReconcileCodec: rc, ChainObservations: observations, Broadcast: n.broadcast, BroadcastCodec: bc, Queries: queries, PayloadReads: reads, EnableSigning: enableSigning, AsyncMPCWorker: len(cfg.PeerEndpoints) > 0, Signers: factory, WalletKeys: n.keys.Wallets(), Cipher: newEnvelopeCipher(), Signatures: sa, Assembler: assembler, Payloads: payloads, StoredPayloads: stored, Preparers: preparers, Confirmer: n.confirm, Quota: n.quota, Intents: ic, Plans: plans, Confirmations: cc, Authorizations: qc, Addresses: n.addresses, DeriveCodec: dc, Store: store, Instance: cfg.InstanceID, Environment: cfg.Environment, Auth: a, Authorize: az, Replay: replay, Codec: codec, Identity: id, Candidates: n.candidates, Backups: n.backups, Readiness: n.readiness, ReadWalletLease: n.keys.ReadWalletLease, InstanceLocker: n.keys.InstanceLocker(), WalletLocker: n.keys.WalletLocker(), Passwords: passwords, Export: export, PolicyEngine: engine, Policies: pc, ActivationBodies: ac, PolicyWriter: n.activation, Audit: audit, AuditRuntime: ar, Journal: journal, JournalRuntime: jr, Now: func() time.Time { return time.Now().UTC() }, Mnemonic: newMnemonicCodec(), Importer: newMnemonicMaterialImporter(), Roots: localhd.RootDeriver{}})
}
