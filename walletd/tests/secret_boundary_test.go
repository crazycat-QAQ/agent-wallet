package tests

import (
	"context"
	"fmt"
	addressmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	auditmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	chainmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	evmmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	journalmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	managementmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	mpcmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	outboxmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	pairingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peeringmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	quotamodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	reconciliationmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	recoverymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	replacementmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	transactionmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
	"time"
)

// Explicitly reviewed opaque storage fields. A new []byte/[N]byte field is a
// review point: it must not quietly become a raw password, IDK, WDK or seed.
// OperationRecord.Result is the established public-response codec; behavioral
// canary tests are still needed because Go's type system cannot prove its data
// (or an arbitrary string) is non-secret.
var publicStorageBuffers = map[reflect.Type]map[string]bool{
	// Drafts contain canonical public policy and a short Agent signature. The
	// SQLite adapter validates the typed draft and encodes the signed proof.
	reflect.TypeFor[managementmodel.BindingDraft](): {"Body": true, "Proof": true, "KeyID": true},
	reflect.TypeFor[identitymodel.AgentKeyLookup](): {"KeyID": true},
	reflect.TypeFor[pairingmodel.RecipientRef]():    {"KeyID": true},
	reflect.TypeFor[pairingmodel.NodeDelivery]():    {"CipherHash": true},
	reflect.TypeFor[walletmodel.ConfigBackup]():     {"encoded": true}, // bounded encrypted package
	// MPC storage accepts fixed-width public commitments only. A complete
	// Envelope (with its opaque payload) is intentionally not on this list.
	reflect.TypeFor[peeringmodel.KeygenNomination]():  {"PreviousDescriptor": true}, // scope of the signed retirement
	reflect.TypeFor[peeringmodel.KeygenRetryIntent](): {"PreviousDescriptor": true}, // immutable descriptor commitment
	reflect.TypeFor[storageports.ArchivedConfig]():    {"Config": true},
	reflect.TypeFor[mpcmodel.RefreshStatement]():      {"Placement": true, "Config": true, "Envelope": true, "Package": true, "Chain": true, "Root": true, "Prior": true, "Other": true},
	// Refresh grants store exactly three public digests and two HPKE ciphertext commitments.
	reflect.TypeFor[peeringmodel.Command]():              {"Payload": true, "Possession": true},
	reflect.TypeFor[storageports.ConfigCandidate]():      {"Descriptor": true, "ConfigID": true, "RootPublic": true, "ChainHash": true, "EnvelopeHash": true},
	reflect.TypeFor[pairingmodel.ProtectionCommitment](): {"RecoveryID": true, "InputMAC": true},
	reflect.TypeFor[storageports.KeygenReportScope]():    {"BindingHash": true}, // public wallet-binding commitment
	reflect.TypeFor[walletmodel.CreationMaterial]():      {"Placement": true, "Config": true, "Backup": true},
	reflect.TypeFor[walletmodel.CreationPublic]():        {"Root": true, "Chain": true},
	reflect.TypeFor[mpcmodel.Control]():                  {"Hash": true},
	reflect.TypeFor[mpcmodel.Scope]():                    {"WalletBindingHash": true},
	reflect.TypeFor[mpcmodel.OperationContext]():         {"PlanHash": true, "RequestProofHash": true, "AuthorizationReceiptHash": true, "OwnerCommandHash": true},
	reflect.TypeFor[mpcmodel.Record]():                   {"DescriptorHash": true, "OutcomeHash": true},
	reflect.TypeFor[mpcmodel.Header]():                   {"PayloadHash": true},
	// Fixed public commitments for a WDK-sealed signature. The raw signature
	// stays in ciphertext and is not a storage-port field.
	reflect.TypeFor[signingmodel.SignatureCommitment](): {"PlanHash": true, "SignatureHash": true},
	reflect.TypeFor[mpcmodel.Sender]():                  {"KeyID": true},
	reflect.TypeFor[peeringmodel.Record]():              {"PreviousHash": true, "SourceHash": true, "Payload": true},
	reflect.TypeFor[peeringmodel.Head]():                {"Hash": true},
	reflect.TypeFor[peeringmodel.RequestReceipt]():      {"Hash": true, "Request": true, "Response": true},
	// Pairing storage admits only reviewed public hashes/signatures and bounded
	// canonical Draft/Authorization bodies. No password/lease/key material.
	reflect.TypeFor[pairingmodel.Head]():    {"Hash": true},
	reflect.TypeFor[pairingmodel.Session](): {"AuthorizationHash": true},
	// Both fields are fixed-size hashes of public binding declarations.
	reflect.TypeFor[pairingmodel.TaskRecord]():          {"ProofHash": true},
	reflect.TypeFor[pairingmodel.TaskRenewal]():         {"PreviousGrant": true, "SigningHash": true},
	reflect.TypeFor[peeringmodel.RenewalRequest]():      {"PreviousGrant": true},
	reflect.TypeFor[pairingmodel.WalletPeerBinding]():   {"InstanceBindingHash": true, "PreviousHash": true},
	reflect.TypeFor[pairingmodel.Checkpoint]():          {"PreviousHash": true, "RequestHash": true, "OwnerProofHash": true},
	reflect.TypeFor[pairingmodel.Record]():              {"Hash": true},
	reflect.TypeFor[pairingmodel.Event]():               {"RequestBody": true},
	reflect.TypeFor[identitymodel.SignedPeerEnvelope](): {"Signature": true},
	// Signed public management commitments and AEAD encrypted backup bytes only.
	// Recovery inventory exposes only fixed public commitments and a compressed root point.
	reflect.TypeFor[identitymodel.SignedRecoveryCommand](): {"Signature": true},
	reflect.TypeFor[identitymodel.RecoveryCommand]():       {"PreviousCommandHash": true},
	reflect.TypeFor[recoverymodel.CancellationBatch]():     {"Config": true, "RecipientPublic": true},
	reflect.TypeFor[storageports.ConfirmedCancellation]():  {"PlanHash": true},
	reflect.TypeFor[recoverymodel.Freeze]():                {"Binding": true, "Config": true},
	reflect.TypeFor[recoverymodel.MPCIdentity]():           {"Config": true, "Chain": true, "Root": true},
	reflect.TypeFor[recoverymodel.Verification]():          {"BodyHash": true},
	reflect.TypeFor[walletmodel.LocalHDRestoreCandidate](): {"PackageHash": true},
	reflect.TypeFor[managementmodel.Body]():                {"PolicyHash": true, "PackageHash": true, "ConfigID": true},
	reflect.TypeFor[managementmodel.Record]():              {"BodyHash": true, "CommandHash": true, "ProofHash": true},
	reflect.TypeFor[walletmodel.LocalHDRecoveryPackage]():  {"encoded": true},
	reflect.TypeFor[reconciliationmodel.Resolution]():      {"EntryHash": true},
	reflect.TypeFor[reconciliationmodel.FinalizedRecord](): {"Hash": true},
	reflect.TypeFor[reconciliationmodel.Observation]():     {"TransactionHash": true},
	reflect.TypeFor[replacementmodel.Grant]():              {"SourcePlanHash": true},
	reflect.TypeFor[replacementmodel.GrantRecord]():        {"Hash": true},
	reflect.TypeFor[replacementmodel.PrepareBody]():        {"SourcePlanHash": true, "GrantHash": true},
	reflect.TypeFor[replacementmodel.Record]():             {"PlanHash": true, "ConfirmationHash": true},
	reflect.TypeFor[replacementmodel.Receipt]():            {"PlanHash": true},
	reflect.TypeFor[replacementmodel.CertificateBody]():    {"GrantHash": true, "RulesHash": true, "AuthorizationHash": true},
	reflect.TypeFor[evmmodel.BroadcastReport]():            {"PlanHash": true},
	reflect.TypeFor[evmmodel.BroadcastReceipt]():           {"BodyHash": true, "ProofHash": true},
	reflect.TypeFor[evmmodel.TransactionHash]():            {"value": true},
	reflect.TypeFor[quotamodel.MPCResolution]():            {"PlanHash": true, "ExposureHash": true},
	reflect.TypeFor[quotamodel.MPCCheckpoint]():            {"Hash": true},
	reflect.TypeFor[quotamodel.LockExposureRequest]():      {"AuthorizationHash": true, "PlanHash": true},
	reflect.TypeFor[quotamodel.SignedExposure]():           {"Signature": true},
	reflect.TypeFor[quotamodel.GateRecord]():               {"ExposureHash": true, "JournalHash": true},
	reflect.TypeFor[quotamodel.EVMFinalized]():             {"TransactionHash": true},
	reflect.TypeFor[quotamodel.SettlementRecord]():         {"PlanHash": true, "ExposureHash": true},
	reflect.TypeFor[quotamodel.AuthorizationReceipt]():     {"IntentProofHash": true, "RulesHash": true},
	reflect.TypeFor[quotamodel.Authority]():                {"KeyID": true},
	reflect.TypeFor[quotamodel.SignedAuthorization]():      {"Signature": true},
	reflect.TypeFor[quotamodel.Entry]():                    {"PolicyHash": true, "ProofHash": true, "GrantHash": true},
	reflect.TypeFor[quotamodel.Settlement]():               {"EvidenceHash": true},
	reflect.TypeFor[journalmodel.Head]():                   {"Hash": true},
	reflect.TypeFor[journalmodel.Record]():                 {"PreviousHash": true, "AuditHash": true, "KeyID": true},
	reflect.TypeFor[journalmodel.SignedRecord]():           {"Signature": true},
	reflect.TypeFor[outboxmodel.Envelope]():                {"AuditKey": true},
	reflect.TypeFor[outboxmodel.Item]():                    {"EventHash": true},
	reflect.TypeFor[auditmodel.Head]():                     {"Hash": true},
	reflect.TypeFor[auditmodel.Event]():                    {"PreviousHash": true, "RelatedHash": true, "KeyID": true},
	reflect.TypeFor[auditmodel.Fact]():                     {"StateHash": true},
	reflect.TypeFor[auditmodel.SignedEvent]():              {"Signature": true},
	// Static policy decisions expose only existing public proof/rules commitments.
	reflect.TypeFor[policymodel.Decision]():         {"ConfirmationProofHash": true},
	reflect.TypeFor[policymodel.EvaluationPolicy](): {"RulesHash": true},
	// Confirmation receipts/events contain fixed public Plan and proof commitments.
	reflect.TypeFor[evmmodel.ConfirmationEvent]():   {"PlanHash": true, "ProofHash": true},
	reflect.TypeFor[evmmodel.ConfirmationReceipt](): {"PlanHash": true, "ProofHash": true},
	// Nonce release checkpoints contain public proof hashes, never bearer keys.
	reflect.TypeFor[evmmodel.AbortBody]():              {"PlanHash": true},
	reflect.TypeFor[evmmodel.NonceReleaseCheckpoint](): {"ProofHash": true},
	// Typed public Intent/Plan persistence includes explicitly bounded calldata.
	reflect.TypeFor[evmmodel.Calldata]():              {"value": true},
	reflect.TypeFor[transactionmodel.PreparedEvent](): {"PlanHash": true},
	// EVM nonce leases store public request/block commitments only.
	reflect.TypeFor[evmmodel.NonceLease]():     {"RequestHash": true},
	reflect.TypeFor[evmmodel.BlockReference](): {"Hash": true},
	// Transaction workflow carries only public commitments and record IDs.
	reflect.TypeFor[transactionmodel.Job]():            {"IntentHash": true, "ConfirmationProofHash": true, "ResolutionEvidenceHash": true},
	reflect.TypeFor[transactionmodel.AgentBinding]():   {"KeyID": true},
	reflect.TypeFor[transactionmodel.PlanCommitment](): {"Hash": true},
	reflect.TypeFor[transactionmodel.SigningResult]():  {"Hash": true},
	reflect.TypeFor[chainmodel.PlanBinding]():          {"RootIdentityHash": true},
	// Closed public Owner policy values: addresses, integer ceilings, hashes and
	// signatures; no secret, lease or arbitrary transaction bytes are admitted.
	reflect.TypeFor[policymodel.Record]():           {"Hash": true, "RootIdentityHash": true},
	reflect.TypeFor[policymodel.SignedManifest]():   {"Signature": true},
	reflect.TypeFor[policymodel.ManifestFields]():   {"PreviousPolicyHash": true, "OwnerKeyID": true},
	reflect.TypeFor[policymodel.Head]():             {"Hash": true},
	reflect.TypeFor[policymodel.ActivationBody]():   {"ManifestHash": true, "PossessionHash": true},
	reflect.TypeFor[policymodel.ActivationRecord](): {"BodyHash": true, "RootIdentityHash": true, "CommandHash": true, "ProofHash": true},
	reflect.TypeFor[policymodel.ActivationResult](): {"ManifestHash": true},
	reflect.TypeFor[evmmodel.Address]():             {"value": true},
	reflect.TypeFor[evmmodel.Uint256]():             {"value": true},
	// Full public root identity commitment and compressed derived public point.
	reflect.TypeFor[addressmodel.Scope]():  {"RootIdentityHash": true},
	reflect.TypeFor[addressmodel.Record](): {"PublicKey": true, "ConfigID": true},
	// Complete BIP-32 PUBLIC root identity; never seed/xprv/private scalar.
	reflect.TypeFor[walletmodel.LocalHDRootIdentity]():       {"PublicKey": true, "ChainCode": true},
	reflect.TypeFor[walletmodel.LocalHDBackupVerification](): {"PackageHash": true, "SourceHash": true},
	reflect.TypeFor[storagemodel.OperationRecord]():          {"Result": true},
	reflect.TypeFor[storagemodel.IdempotencyRecord]():        {"BodyHash": true},
	reflect.TypeFor[secretmodel.PasswordChangeRecord]():      {"WrapperHash": true},
	// Bootstrap persists only public Ed25519 keys, their IDs and public-message
	// hashes. Seeds and the caller's password never enter these DTOs.
	reflect.TypeFor[identitymodel.InstanceInitIntent]():         {"OwnerPublicKey": true},
	reflect.TypeFor[identitymodel.InstanceInitBinding]():        {"BodyHash": true},
	reflect.TypeFor[identitymodel.InstanceIdentityRecord]():     {"DevicePublicKey": true, "DeviceKeyID": true, "AuditPublicKey": true, "AuditKeyID": true, "OwnerCommandHash": true},
	reflect.TypeFor[identitymodel.InstanceIdentityInitResult](): {"OwnerPublicKey": true, "OwnerKeyID": true},
	reflect.TypeFor[identitymodel.DeviceIdentity]():             {"PublicKey": true, "KeyID": true},
	reflect.TypeFor[identitymodel.InstanceIdentityStatus]():     {"AuditKeyID": true},
	reflect.TypeFor[identitymodel.CredentialKey]():              {"PublicKey": true, "KeyID": true},
	// Immutable normal-rotation history carries public signed evidence only.
	reflect.TypeFor[identitymodel.OwnerRotationBody]():        {"PublicKey": true},
	reflect.TypeFor[identitymodel.AgentRotationBody]():        {"PublicKey": true},
	reflect.TypeFor[identitymodel.DeviceRotationStatement]():  {"PreviousPublicKey": true, "PublicKey": true, "OwnerCommandHash": true},
	reflect.TypeFor[identitymodel.CredentialRotationRecord](): {"PreviousDeviceSignature": true, "DeviceSignature": true, "PublicKey": true, "KeyID": true, "CommandHash": true, "ProofHash": true},
	reflect.TypeFor[identitymodel.MessageHeader]():            {"KeyID": true, "BodyHash": true},
	reflect.TypeFor[identitymodel.OwnerCommand]():             {"PreviousCommandHash": true},
	reflect.TypeFor[identitymodel.SignedOwnerCommand]():       {"Signature": true},
	reflect.TypeFor[identitymodel.SignedAgentRequest]():       {"Signature": true},
	// Public commitments only; the authenticated envelope and business body are
	// not copied into replay storage. These fixed hashes carry no key capability.
	reflect.TypeFor[identitymodel.ReplayProof]():           {"PreviousCommandHash": true},
	reflect.TypeFor[identitymodel.ReplayRecord]():          {"RequestHash": true, "SigningHash": true, "ProofHash": true},
	reflect.TypeFor[identitymodel.CommandChainHead]():      {"CommandHash": true},
	reflect.TypeFor[secretmodel.EncryptedSecretEnvelope](): {"Nonce": true, "Ciphertext": true, "AADHash": true},
	reflect.TypeFor[secretmodel.WrappedKeyMaterial]():      {"KDFParameters": true, "Salt": true, "Nonce": true, "Ciphertext": true, "ContextHash": true},
}

func secretBoundaryViolations(root reflect.Type) []string {
	// Context/error belong to method signatures. A DTO containing one would
	// hide arbitrary values/error chains, so nested occurrences are rejected.
	if root == reflect.TypeFor[context.Context]() || root == reflect.TypeFor[error]() {
		return nil
	}
	var violations []string
	visiting := map[reflect.Type]bool{}
	var walk func(reflect.Type, string, bool)
	walk = func(typ reflect.Type, path string, reviewedBuffer bool) {
		if typ == reflect.TypeFor[time.Time]() {
			return
		}
		if typ == reflect.TypeFor[secretmodel.SecretBytes]() || typ.Implements(reflect.TypeFor[secretmodel.DataKeyHandle]()) || typ.Implements(reflect.TypeFor[identitymodel.DeviceKeyHandle]()) ||
			typ.Implements(reflect.TypeFor[walletmodel.RootKeyHandle]()) || typ.Implements(reflect.TypeFor[walletmodel.ChildKeyHandle]()) ||
			typ == reflect.TypeFor[secretmodel.InstanceUnlockLease]() || typ == reflect.TypeFor[secretmodel.WalletUnlockLease]() {
			violations = append(violations, path+": secret material or bearer capability")
			return
		}
		if (typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array) && typ.Elem().Kind() == reflect.Uint8 {
			if !reviewedBuffer {
				violations = append(violations, path+": unreviewed byte buffer")
			}
			return
		}
		if visiting[typ] {
			return
		}
		// Only break recursive type cycles. Repeated fields need independent
		// checks because reviewedBuffer belongs to the field, not its type.
		visiting[typ] = true
		defer delete(visiting, typ)
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(typ.Elem(), path+"[]", reviewedBuffer)
		case reflect.Map:
			walk(typ.Key(), path+".key", false)
			walk(typ.Elem(), path+".value", false)
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				field := typ.Field(i)
				walk(field.Type, path+"."+field.Name, publicStorageBuffers[typ][field.Name])
			}
		case reflect.Interface, reflect.Func, reflect.Chan, reflect.UnsafePointer:
			// any, callbacks and opaque capabilities could carry arbitrary keys.
			violations = append(violations, path+": opaque capability")
		}
	}
	walk(root, root.String(), false)
	return violations
}

func TestStoragePortsExcludePlaintextAndKeyCapabilities(t *testing.T) {
	// Discover repositories through TxPorts, so new stores join this check
	// automatically instead of depending on a list of interface names.
	tx := reflect.TypeFor[storageports.TxPorts]()
	for i := 0; i < tx.NumMethod(); i++ {
		accessor := tx.Method(i)
		if accessor.Name == "Context" {
			continue
		}
		if accessor.Type.NumIn() != 0 || accessor.Type.NumOut() != 1 || accessor.Type.Out(0).Kind() != reflect.Interface {
			t.Fatalf("TxPorts.%s is not a repository accessor", accessor.Name)
		}
		repository := accessor.Type.Out(0)
		for j := 0; j < repository.NumMethod(); j++ {
			method := repository.Method(j)
			for direction, count := range map[string]int{"input": method.Type.NumIn(), "output": method.Type.NumOut()} {
				for index := 0; index < count; index++ {
					var typ reflect.Type
					if direction == "input" {
						typ = method.Type.In(index)
					} else {
						typ = method.Type.Out(index)
					}
					for _, violation := range secretBoundaryViolations(typ) {
						t.Errorf("%s.%s %s %d: %s", repository.Name(), method.Name, direction, index, violation)
					}
				}
			}
		}
	}
}

func TestMPCStorageBuffersAreOnlyFixedCommitments(t *testing.T) {
	for typ, fields := range publicStorageBuffers {
		if typ.PkgPath() != reflect.TypeFor[mpcmodel.Scope]().PkgPath() {
			continue
		}
		for name := range fields {
			f, ok := typ.FieldByName(name)
			// The refresh statement also signs the fixed-width compressed public root.
			if typ == reflect.TypeFor[mpcmodel.RefreshStatement]() && name == "Root" && ok && f.Type == reflect.TypeFor[[33]byte]() {
				continue
			}
			if !ok || (f.Type != reflect.TypeFor[identitymodel.MessageDigest]() && f.Type != reflect.TypeFor[identitymodel.SigningKeyID]()) {
				t.Fatalf("unexpected MPC persistence field %s.%s", typ, name)
			}
		}
	}
}

func TestKeyStatusResultsExcludeSecretsAndLeaseTokens(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeFor[secretmodel.LockStatus](),
		reflect.TypeFor[identitymodel.InstanceInitResult](),
		reflect.TypeFor[identitymodel.InstanceIdentityInitResult](),
		reflect.TypeFor[identitymodel.DeviceIdentity](),
		reflect.TypeFor[identitymodel.InstanceIdentityStatus](),
		reflect.TypeFor[secretmodel.PasswordChangeResult](),
	} {
		for _, violation := range secretBoundaryViolations(typ) {
			t.Error(violation)
		}
	}
}

func TestSecretBoundaryDetectsNestedMaterial(t *testing.T) {
	for i, typ := range []reflect.Type{
		reflect.TypeFor[mpcmodel.Envelope](),
		reflect.TypeFor[secretmodel.SecretBytes](),
		reflect.TypeFor[walletmodel.GeneratedMnemonicMaterial](),
		reflect.TypeFor[walletmodel.ImportedMnemonicMaterial](),
		reflect.TypeFor[struct {
			Nested []*walletmodel.ImportedMnemonicMaterial
		}](),
		reflect.TypeFor[struct {
			Nested []walletmodel.GeneratedMnemonicMaterial
		}](),
		reflect.TypeFor[struct{ Nested []*secretmodel.SecretBytes }](),
		reflect.TypeFor[struct{ Key secretmodel.DataKeyHandle }](),
		reflect.TypeFor[struct{ Device identitymodel.DeviceKeyHandle }](),
		reflect.TypeFor[struct{ Root walletmodel.RootKeyHandle }](),
		reflect.TypeFor[struct{ Child walletmodel.ChildKeyHandle }](),
		reflect.TypeFor[struct {
			Principal identitymodel.PrincipalContext
		}](),
		reflect.TypeFor[struct {
			Nested map[string]secretmodel.WalletKeyHandle
		}](),
		reflect.TypeFor[struct {
			Lease secretmodel.InstanceUnlockLease
		}](),
		reflect.TypeFor[struct {
			Lease *secretmodel.WalletUnlockLease
		}](),
		reflect.TypeFor[struct{ Opaque any }](),
		reflect.TypeFor[struct{ Context context.Context }](),
		reflect.TypeFor[struct{ Error error }](),
		reflect.TypeFor[struct{ RawKey []byte }](),
		reflect.TypeFor[struct{ RawKey [32]byte }](),
		reflect.TypeFor[struct {
			Callback func() secretmodel.SecretBytes
		}](),
		reflect.TypeFor[struct{ Values chan secretmodel.SecretBytes }](),
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if len(secretBoundaryViolations(typ)) == 0 {
				t.Fatal("secret boundary accepted nested secret or opaque capability")
			}
		})
	}
	if got := secretBoundaryViolations(reflect.TypeFor[secretmodel.InstanceKeyEnvelope]()); len(got) != 0 {
		t.Fatalf("reviewed ciphertext envelope rejected: %v", got)
	}
}

func TestSecretBoundaryDoesNotShareFieldApproval(t *testing.T) {
	type futureRecord struct {
		Reviewed *[]byte
		Secret   *[]byte
	}
	typ := reflect.TypeFor[futureRecord]()
	publicStorageBuffers[typ] = map[string]bool{"Reviewed": true}
	defer delete(publicStorageBuffers, typ)
	if got := secretBoundaryViolations(typ); len(got) != 1 {
		t.Fatal("field approval leaked to another field of the same type")
	}
}

func TestTransactionJobExcludesSecretsAndCapabilities(t *testing.T) {
	for _, violation := range secretBoundaryViolations(reflect.TypeFor[transactionmodel.Job]()) {
		t.Error(violation)
	}
}

func TestPolicyDecisionResultsExcludeSecretsAndCapabilities(t *testing.T) {
	for _, violation := range secretBoundaryViolations(reflect.TypeFor[policymodel.Decision]()) {
		t.Error(violation)
	}
}
