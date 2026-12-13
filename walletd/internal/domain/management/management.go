// Package management defines public Owner intents, never raw secret hashes.
package management

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"log/slog"
	"time"
)

const Domain = "agent-wallet/local-management-body/v1"
const ChangeProtector identity.APIAction = "wallet.change-protector"
const Activate identity.APIAction = "wallet.activate"
const Backup identity.APIAction = "wallet.backup"
const CandidateStatus identity.APIAction = "wallet.restore-status"
const MPCCandidateStatus identity.APIAction = "mpc.restore-status"
const BackupList identity.APIAction = "wallet.backup-list"
const HDHealth identity.APIAction = "wallet.backup-health"
const MPCHealth identity.APIAction = "mpc.backup-health"
const VerifyStored identity.APIAction = "wallet.verify-stored"
const MPCVerify identity.APIAction = "mpc.verify-stored"
const MPCBackup identity.APIAction = "mpc.backup"
const MPCRestore identity.APIAction = "mpc.restore"
const Restore identity.APIAction = "wallet.restore"
const VerifyBackup identity.APIAction = "wallet.verify-backup"
const ExportMnemonic identity.APIAction = "wallet.export-mnemonic"
const AdminList identity.APIAction = "wallet.admin.list"
const AdminRead identity.APIAction = "wallet.admin.read"

type Body struct {
	BackupProfile   string
	Action          identity.APIAction
	Environment     string
	Instance        core.InstanceID
	Wallet          core.WalletID
	Operation       core.OperationID
	Creation        core.OperationID
	InputID         string
	ExpectedVersion core.StateVersion
	DurationSeconds uint64
	Root            wallet.LocalHDRootIdentity
	PolicyHash      [32]byte
	ConfigID        [32]byte
	PackageHash     [32]byte
	AfterID         string
	Limit           uint32
	VerificationID  core.OperationID
}

func (b Body) Resource() identity.MessageResource {
	kind := identity.ResourceInstance
	if b.Wallet != "" {
		kind = identity.ResourceWallet
	}
	return identity.MessageResource{Kind: kind, InstanceID: b.Instance, WalletID: b.Wallet}
}
func (b Body) Ref() core.OperationRef {
	return core.OperationRef{Scope: core.OperationScope{InstanceID: b.Instance, WalletID: b.Wallet}, OperationID: b.Operation}
}
func (b Body) WalletRef() core.WalletRef {
	return core.WalletRef{InstanceID: b.Instance, WalletID: b.Wallet}
}
func (b Body) Validate() error {
	if b.BackupProfile != "" && (b.Action != Backup || !(core.BackupDestinations{Local: b.BackupProfile}).Valid()) {
		return core.ErrInvalidArgument
	}
	rule, ok := b.Action.Permission()
	if !ok || !rule.Local || !core.ValidToken(b.Environment, core.MaxEnvironmentBytes) || !b.Operation.Valid() || b.Resource().Validate() != nil || b.Resource().Kind != rule.ResourceKind || uint64(b.ExpectedVersion) > core.MaxVersion || b.DurationSeconds > 86400 {
		return core.ErrInvalidArgument
	}
	if b.Action == BackupList {
		if b.Limit == 0 || b.Limit > 100 {
			return core.ErrInvalidArgument
		}
		if b.AfterID != "" {
			raw, e := hex.DecodeString(b.AfterID)
			if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != b.AfterID {
				return core.ErrInvalidArgument
			}
		}
	} else if b.Action == "wallet.usage-detail" {
		if b.Limit < 1 || b.Limit > 100 || b.AfterID != "" && !core.ValidToken(b.AfterID, core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
	} else if b.Action == AdminList {
		if b.Limit < 1 || b.Limit > 100 || b.AfterID != "" && !core.WalletID(b.AfterID).Valid() {
			return core.ErrInvalidArgument
		}
	} else if b.AfterID != "" || b.Limit != 0 {
		return core.ErrInvalidArgument
	}
	zero := wallet.LocalHDRootIdentity{}
	secretInput := false
	version := false
	creation := false
	duration := false
	root := false
	policy := false
	pkg := false
	verify := false
	if (b.Action == MPCCandidateStatus || b.Action == MPCHealth || b.Action == MPCVerify || b.Action == MPCBackup || b.Action == MPCRestore) != (b.ConfigID != [32]byte{}) {
		return core.ErrInvalidArgument
	}
	switch b.Action {
	case CandidateStatus, MPCCandidateStatus:
		version = true
		pkg = true
		creation = true
	case HDHealth, MPCHealth:
		version = true
		pkg = true
	case MPCVerify, VerifyStored, MPCBackup, MPCRestore:
		secretInput = true
		version = true
		pkg = true
	case ChangeProtector:
		commitment, err := hex.DecodeString(b.InputID)
		if err != nil || len(commitment) != 32 || hex.EncodeToString(commitment) != b.InputID || uint64(b.ExpectedVersion) >= core.MaxVersion {
			return core.ErrInvalidArgument
		}
		secretInput, version = true, true
	case identity.ActionWalletCreate:
		secretInput = true
		creation = true
	case identity.ActionWalletImport:
		secretInput = true
		creation = true
		root = true
	case identity.ActionInstanceUnseal:
		secretInput = true
		duration = true
	case "wallet.endpoint-check":
		pkg = true
	case "wallet.recovery-progress":
		creation = b.Creation != ""
		verify = b.VerificationID != ""
		if verify && !creation {
			return core.ErrInvalidArgument
		}
	case "wallet.lease-receipt":
		creation = true
	case "wallet.usage-detail", "wallet.usage", "wallet.policy-head", "owner.command-progress", "wallet.protector-status", "wallet.readiness", BackupList, identity.ActionInstanceSeal, AdminList, AdminRead, identity.ActionWalletRead, identity.ActionPolicyRead:
	case identity.ActionWalletLock:
		version = true
	case identity.ActionWalletUnlock:
		secretInput = true
		version = true
		duration = true
	case Activate:
		version = true
		creation = true
		policy = true
		pkg = true
		verify = true
	case Backup:
		secretInput = true
		version = true
	case Restore:
		secretInput = true
		version = true
		pkg = true
	case VerifyBackup:
		secretInput = true
		version = true
		creation = true
		pkg = true
		verify = true
	case ExportMnemonic:
		secretInput = true
		version = true
	default:
		return core.ErrInvalidArgument
	}
	if secretInput && len(b.InputID) < 32 {
		return core.ErrInvalidArgument
	}
	if secretInput != core.ValidToken(b.InputID, core.MaxIdentifierBytes) || !secretInput && b.InputID != "" || version != (b.ExpectedVersion > 0) || creation != b.Creation.Valid() || !creation && b.Creation != "" || b.Creation != "" && b.Creation == b.Operation || !duration && b.DurationSeconds != 0 || root != (b.Root.Validate() == nil) || !root && b.Root != zero || policy != (b.PolicyHash != [32]byte{}) || pkg != (b.PackageHash != [32]byte{}) || verify != b.VerificationID.Valid() || !verify && b.VerificationID != "" {
		return core.ErrInvalidArgument
	}
	return nil
}

type Request struct {
	Body  Body
	Proof identity.SignedOwnerCommand
}
type Record struct {
	Request                          Request
	BodyHash, CommandHash, ProofHash identity.MessageDigest
	TargetVersion                    core.StateVersion
	CreatedAt                        time.Time
}
type Ack struct {
	OperationID   core.OperationID
	BodyHash      identity.MessageDigest
	WalletVersion core.StateVersion
}
type Artifact struct {
	Wallet    core.WalletRef
	ID        core.OperationID
	Request   core.OperationRef
	Package   wallet.LocalHDRecoveryPackage
	CreatedAt time.Time
}

// Input exists only in an Owner-controlled call. Copies share destruction.
type Input struct {
	Password, Mnemonic, Passphrase, RecoveryKey secret.SecretBytes
	Package                                     wallet.LocalHDRecoveryPackage
}

func (i Input) Destroy() {
	for _, v := range []secret.SecretBytes{i.Password, i.Mnemonic, i.Passphrase, i.RecoveryKey} {
		v.Destroy()
		<-v.Cleared()
	}
}
func (Input) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED OWNER INPUT]")) }
func (Input) LogValue() slog.Value         { return slog.StringValue("[REDACTED OWNER INPUT]") }
func (Input) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (Input) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }

type WalletView struct {
	WalletID     core.WalletID               `json:"wallet_id"`
	KeyRef       string                      `json:"key_ref,omitempty"`
	State        core.WalletState            `json:"state"`
	Version      core.StateVersion           `json:"version"`
	Root         *wallet.LocalHDRootIdentity `json:"root,omitempty"`
	CreationID   core.OperationID            `json:"creation_id,omitempty"`
	Capabilities []string                    `json:"capabilities"`
	Unlocked     bool                        `json:"unlocked"`
}
type BackupItem struct {
	Endpoint  json.RawMessage `json:"endpoint,omitempty"`
	Source    json.RawMessage `json:"source,omitempty"`
	Manifest  json.RawMessage `json:"manifest,omitempty"`
	PackageID string          `json:"package_id"`
	KeyRef    string          `json:"key_ref"`
	Role      core.NodeRole   `json:"role"`
	ConfigID  string          `json:"config_id,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}
type Result struct {
	LastBackgroundCheck   string            `json:"last_background_check,omitempty"`
	BackgroundState       string            `json:"background_state,omitempty"`
	Locations             map[string]string `json:"locations,omitempty"`
	Backups               []BackupItem      `json:"backups,omitempty"`
	PackageID             string            `json:"package_id,omitempty"`
	VerifiedAt            string            `json:"checked_at,omitempty"`
	VerificationOperation core.OperationID  `json:"verification_operation,omitempty"`
	NextCursor            string            `json:"next_cursor,omitempty"`
	OperationID           core.OperationID  `json:"operation_id"`
	Wallet                *WalletView       `json:"wallet,omitempty"`
	Wallets               []WalletView      `json:"wallets,omitempty"`
	State                 string            `json:"state,omitempty"`
	Policy                []byte            `json:"policy,omitempty"`
	Package               []byte            `json:"package,omitempty"`
}

// Validate rejects irrelevant secret fields instead of silently ignoring them.
func (i Input) Validate(a identity.APIAction) error {
	password, mnemonic, phrase, recovery, pkg := false, false, false, false, false
	switch a {
	case identity.ActionWalletCreate, identity.ActionInstanceUnseal, identity.ActionWalletUnlock, ExportMnemonic:
		password = true
	case identity.ActionWalletImport:
		password = true
		mnemonic = true
		phrase = true
	case Restore, Backup:
		password = true
		recovery = true
	case VerifyBackup:
		password = true
		recovery = true
		pkg = true
	default:
		return core.ErrInvalidArgument
	}
	if password && i.Password.Len() == 0 || mnemonic && i.Mnemonic.Len() == 0 || recovery && i.RecoveryKey.Len() != wallet.RecoveryKeyBytes || pkg && i.Package.Len() == 0 || !password && i.Password.Len() != 0 || !mnemonic && i.Mnemonic.Len() != 0 || !phrase && i.Passphrase.Len() != 0 || !recovery && i.RecoveryKey.Len() != 0 || !pkg && i.Package.Len() != 0 {
		return core.ErrInvalidArgument
	}
	return nil
}

// SealedAction is the remote Local HD allowlist. The plaintext admin surface
// and the remote endpoint require different Owner signatures.
func SealedAction(a identity.APIAction) identity.APIAction {
	switch a {
	case identity.ActionWalletCreate, Backup, VerifyBackup, identity.ActionWalletUnlock:
		return a + ".sealed"
	}
	return ""
}

type OperationReceipt struct {
	Version     int                `json:"version"`
	Environment string             `json:"environment"`
	Instance    core.InstanceID    `json:"instance_id"`
	Role        core.NodeRole      `json:"role"`
	Query       string             `json:"query_id"`
	Operation   core.OperationID   `json:"operation_id"`
	BodyHash    string             `json:"body_hash"`
	Phase       string             `json:"phase"`
	Result      map[string]any     `json:"result"`
	Progress    *OperationProgress `json:"progress,omitempty"`
}

type OperationProgress struct {
	ObservedAt   int64  `json:"observed_at_ms"`
	HeadSequence string `json:"head_sequence"`
	HeadHash     string `json:"head_hash"`
}
