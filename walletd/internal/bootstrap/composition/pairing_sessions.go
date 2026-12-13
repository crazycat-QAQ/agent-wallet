package composition

import (
	"context"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"time"
)

func newPairingSessions(store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config) (*pairing.Sessions, error) {
	return newPairingSessionsWithClock(store, keys, cfg, time.Now)
}

func newPairingSessionsWithClock(store storage.UnitOfWork, keys *keyruntime.KeyRuntime, cfg config.Config, now func() time.Time) (*pairing.Sessions, error) {
	a, e := NewAuthenticators(store, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	az, e := NewAPIAuthorizer(store, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	r, e := NewReplayGuard(store, cfg.InstanceID, cfg)
	if e != nil {
		return nil, e
	}
	c, e := canonical.NewPairingCodec()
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
	managementCodec, e := canonical.NewManagementCodec()
	if e != nil {
		return nil, e
	}
	peerCodec, e := canonical.NewPeeringCodec()
	if e != nil {
		return nil, e
	}
	materials, e := peertls.New(peertls.Dependencies{Store: store, Keys: keys.Instances(), Devices: keys.Devices(), Cipher: newEnvelopeCipher(), Codec: peerCodec, Pairs: c, Identity: id, Signatures: sig, Entropy: newEntropySource(), Now: func() time.Time { return time.Now().UTC() }})
	if e != nil {
		return nil, e
	}
	policies, e := canonical.NewPolicyManifestCodec()
	if e != nil {
		return nil, e
	}
	policySignatures, e := crypt.NewPolicySignatures(policies)
	if e != nil {
		return nil, e
	}
	rotations, e := NewCredentialRotations(keys)
	if e != nil {
		return nil, e
	}
	envelopes, e := canonical.NewMPCEnvelopeCodec()
	if e != nil {
		return nil, e
	}
	roundSigs, e := crypt.NewMPCEnvelopeSignatures(envelopes)
	if e != nil {
		return nil, e
	}
	roundSigner, e := keyruntime.NewMPCRoundSigner(keys, roundSigs)
	if e != nil {
		return nil, e
	}
	creation, e := newProtectedKeygen(store, keys, cfg.NodeRole, recoveryInventory(store, cfg, keys).Files)
	if e != nil {
		return nil, e
	}
	creation.logger = cfg.Logger
	intents, e := canonical.NewEVMIntentCodec()
	if e != nil {
		return nil, e
	}
	confirms, e := canonical.NewEVMConfirmationCodec()
	if e != nil {
		return nil, e
	}
	plans, e := canonical.NewEVMPlanCodec()
	if e != nil {
		return nil, e
	}
	aud, ar, e := newAuditServices(keys)
	if e != nil {
		return nil, e
	}
	queries, e := canonical.NewQueryCodec()
	if e != nil {
		return nil, e
	}
	digest, public := installSignDigests(keys)
	assembler, e := newEVMSignatureAssembler()
	if e != nil {
		return nil, e
	}
	payloads, e := newEVMSignedPayloadCodec()
	if e != nil {
		return nil, e
	}
	assemble := func(c context.Context, p evm.TransactionPlan, sig signing.SignatureCheckpoint) (evm.SignedPayload, error) {
		txSig, err := evm.NewTransactionSignature(p, evm.NewSigningDigest(sig.SigningDigest), sig.PublicKey, sig.Signature)
		if err != nil {
			return evm.SignedPayload{}, err
		}
		tx, err := assembler.Assemble(c, p, txSig)
		if err != nil {
			return evm.SignedPayload{}, err
		}
		return payloads.BuildSignedPayload(c, p, tx)
	}
	vault := &keyruntime.SignatureVault{Keys: keys, Store: store, Cipher: newEnvelopeCipher(), Environment: cfg.Environment, Assemble: assemble}
	journalService, journalRuntime, e := newCriticalJournal(keys)
	if e != nil {
		return nil, e
	}
	exposureCodec, e := canonical.NewExposureCodec()
	if e != nil {
		return nil, e
	}
	exposureSignatures, e := crypt.NewExposureSignatures(exposureCodec)
	if e != nil {
		return nil, e
	}
	exposureRuntime, e := keyruntime.NewExposureRuntime(keys, exposureSignatures)
	if e != nil {
		return nil, e
	}
	auditCodec, e := canonical.NewAuditCodec()
	if e != nil {
		return nil, e
	}
	auditSigs, e := crypt.NewAuditSignatures(auditCodec)
	if e != nil {
		return nil, e
	}
	variants, e := canonical.NewReplacementCodec()
	if e != nil {
		return nil, e
	}
	backupChecks, e := nodeRecoveryService(store, keys, cfg, managementCodec, nil)
	if e != nil {
		return nil, e
	}
	return pairing.NewSessions(pairing.SessionDependencies{FinalityRules: cfg.FinalityRules(), Logger: cfg.Logger, BackupChecks: backupChecks, Networks: evm.RegisteredNetworks(cfg.EVMRPCProfiles), ReadyRPCs: func(c context.Context, allowed []chain.Selection) []chain.Selection {
		return walletRPCs(c, cfg, allowed)
	}, Refresh: refreshBackend{new(sync.Map), store, keys, cfg.NodeRole, recoveryInventory(store, cfg, keys).Files}, Replacements: variants, AuditCodec: auditCodec, AuditSignatures: auditSigs, ExposureCodec: exposureCodec, ExposureSignatures: exposureSignatures, ResultRecipient: keys.ResultRecipient, SealResult: keyruntime.SealResult, OpenResult: keys.OpenResult, Queries: queries, SigningDigest: digest, SpendPublic: public, VerifySignature: localhd.Secp256k1Signer{}.Verify, RestoreSignature: vault.Restore, SealSignature: vault.Seal, OpenSignature: vault.Open, OpenPayload: vault.OpenPayload, Assemble: assemble, BeginJournal: func(c context.Context, l secret.InstanceUnlockLease) (pairing.JournalSigner, error) {
		return journalRuntime.BeginJournal(c, l)
	}, BeginExposure: func(c context.Context, l secret.InstanceUnlockLease) (pairing.ExposureSigner, error) {
		return exposureRuntime.BeginExposure(c, l)
	}, AppendCritical: func(c context.Context, tx storage.TxPorts, signer pairing.JournalSigner, chain audit.Chain, id string) (journal.SignedRecord, error) {
		session, ok := signer.(journalapp.Session)
		if !ok {
			return journal.SignedRecord{}, core.ErrAuthorizationDenied
		}
		return journalService.Append(c, tx, session, chain, id)
	}, HashExposure: exposureCodec.HashSignedExposure, OutboxDestinations: []outbox.Destination{{ID: "policy-events", Kind: outbox.CLI}}, BeginSpendAudit: func(c context.Context, l secret.InstanceUnlockLease) (pairing.SpendAuditSession, error) {
		session, err := ar.BeginAudit(c, l)
		if err != nil {
			return nil, err
		}
		return spendAuditSession{aud, session}, nil
	}, Plans: plans, RecoveryEvidence: recoveryEvidence(cfg.EVMRPCProfiles), CheckCancellation: checkCancellation(cfg.EVMRPCProfiles), QuoteSpend: quoteMPCSpend(cfg.EVMRPCProfiles), VerifySpend: verifyMPCSpend(keys), Intents: intents, Confirmations: confirms, ReadWalletLease: keys.ReadWalletLease, CheckConfigLease: keys.CheckMPCConfigLease, MPCWallets: keys, ManagementCodec: managementCodec, ChangePassword: keys.ChangeAuthorizedWalletPassword, ResolvePassword: keys.PasswordChanges().Resolve, OpenProtectorInput: keys.OpenProtectorInput, OpenInput: keys.OpenOwnerInput, RecipientVersion: cfg.RecipientVersion(), Keygen: creation, KeygenRecovery: creation, RoundSigner: roundSigner, Policies: policies, PolicySignatures: policySignatures, Rotations: rotations, PeerCodec: peerCodec, Materials: materials, Instance: cfg.InstanceID, Environment: cfg.Environment, Role: cfg.NodeRole, Store: store, Authenticate: a, Authorize: az, Replay: r, Codec: c, Control: c, Identity: id, Signatures: sig, LiveDeviceIdentity: keys.LiveDeviceIdentity, Devices: keys.Devices(), Entropy: newEntropySource(), Now: func() time.Time { return now().UTC() }})
}
