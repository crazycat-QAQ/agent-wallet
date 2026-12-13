package signing

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type AuthorizationKind string

const AuthorizationAgent AuthorizationKind = "agent"
const AuthorizationOwnerRecovery AuthorizationKind = "owner_recovery"
const AuthorizationRepairAgent AuthorizationKind = "nonce_repair_agent"
const AuthorizationRepairOwner AuthorizationKind = "nonce_repair_owner"
const AlgorithmECDSASecp256k1 = "ecdsa/secp256k1"

const MaxChainIDBytes = 128

// These values are commitments, not approval claims or signatures. The trusted
// source must independently rebuild them from the final plan and signed evidence.
// This internal model is not a wire codec and cannot be accepted as an API body.
type ApprovedSigningInput struct {
	Root                     walletmodel.RootKeyBinding
	BackendID                string
	RequestID                string
	PlanHash                 [32]byte
	SigningDigest            [32]byte
	DerivationPath           walletmodel.DerivationPath
	ChainID                  string
	AuthorizationKind        AuthorizationKind
	RequestProofHash         [32]byte
	AuthorizationReceiptHash [32]byte
	ReservationID            string
	ActiveConfigID           string // Empty for Local HD. MPC uses a separate backend.
}

func (v ApprovedSigningInput) ValidateLocalHD() error {
	if v.BackendID != walletmodel.LocalHDBackendID || v.ActiveConfigID != "" {
		return domaincore.ErrInvalidArgument
	}
	return v.validate()
}
func (v ApprovedSigningInput) ValidateMPC() error {
	if len(v.ActiveConfigID) != 64 {
		return domaincore.ErrInvalidArgument
	}
	var id [32]byte
	n, e := hex.Decode(id[:], []byte(v.ActiveConfigID))
	if e != nil || n != 32 || id == ([32]byte{}) || hex.EncodeToString(id[:]) != v.ActiveConfigID || v.BackendID != walletmodel.MPCBackendID {
		return domaincore.ErrInvalidArgument
	}
	indices, e := v.DerivationPath.Indices()
	if e != nil {
		return e
	}
	for _, index := range indices {
		if index >= walletmodel.HardenedDerivationBit {
			return domaincore.ErrInvalidArgument
		}
	}
	return v.validate()
}
func (v ApprovedSigningInput) validate() error {
	if v.Root.Validate() != nil ||
		!domaincore.ValidToken(v.RequestID, domaincore.MaxIdentifierBytes) ||
		v.PlanHash == [32]byte{} || v.RequestProofHash == [32]byte{} || v.AuthorizationReceiptHash == [32]byte{} ||
		v.DerivationPath.Validate() != nil || v.DerivationPath.IsRoot() || !validEVMChainID(v.ChainID) ||
		(v.AuthorizationKind != AuthorizationAgent && v.AuthorizationKind != AuthorizationOwnerRecovery && v.AuthorizationKind != AuthorizationRepairAgent && v.AuthorizationKind != AuthorizationRepairOwner) ||
		!domaincore.ValidToken(v.ReservationID, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	// A 32-byte signing digest may mathematically be all zero. It is not a
	// private scalar; its actual value is checked against the rebuilt plan.
	return nil
}

// v1 targets EVM: a bounded canonical unsigned decimal string, no aliases or
// machine-integer truncation. The chain/policy source decides supported values
// and actual protocol bounds; this shape check does not authorize any chain.
func validEVMChainID(s string) bool {
	if len(s) == 0 || len(s) > MaxChainIDBytes || len(s) > 1 && s[0] == '0' {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

type SigningReference struct {
	Wallet    domaincore.WalletRef
	RequestID string
}

type LocalHDSigningRequest struct {
	Input            ApprovedSigningInput
	Lease            secretmodel.WalletUnlockLease
	SigningAttemptID string
}

func (r LocalHDSigningRequest) Validate() error {
	if r.Input.ValidateLocalHD() != nil || r.Lease.Validate() != nil || !domaincore.ValidToken(r.SigningAttemptID, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	if r.Lease.Ref != r.Input.Root.Ref {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

// This is a public fact snapshot supplied by a trusted source, NOT a capability
// or a persisted/API format. Shape validation alone does not verify any proof.
type ApprovedSigningState struct {
	Input                ApprovedSigningInput
	Instance             storagemodel.InstanceMetadata
	Wallet               storagemodel.WalletMetadata
	Root                 walletmodel.LocalHDRootRecord
	PolicyVersion        domaincore.StateVersion
	AuthorizationVersion domaincore.StateVersion
	ReservationVersion   domaincore.StateVersion
	ExpiresAt            time.Time
}

func (s ApprovedSigningState) Validate() error {
	if s.Input.ValidateLocalHD() != nil || s.Instance.Validate() != nil || s.Wallet.ValidateForInstance(s.Instance) != nil || s.Root.Validate() != nil ||
		s.Instance.ID != s.Input.Root.Ref.InstanceID || s.Instance.NodeRole != domaincore.RoleLocal || s.Instance.State != domaincore.InstanceInitialized ||
		s.Wallet.Ref != s.Input.Root.Ref || s.Wallet.Mode != domaincore.WalletLocalHD || (s.Wallet.State != domaincore.WalletActive && !(s.Input.AuthorizationKind == AuthorizationRepairOwner && s.Wallet.State == domaincore.WalletLocked)) ||
		s.Root.Creation.Binding != s.Input.Root || s.Root.BackendID != s.Input.BackendID ||
		!(validVersion(s.PolicyVersion) || s.PolicyVersion == 0 && (s.Input.AuthorizationKind == AuthorizationRepairOwner || s.Input.AuthorizationKind == AuthorizationRepairAgent)) || !validVersion(s.AuthorizationVersion) || !validVersion(s.ReservationVersion) || !domaincore.ValidTime(s.ExpiresAt) {
		return domaincore.ErrSigningInputMismatch
	}
	return nil
}

func validVersion(v domaincore.StateVersion) bool { return v > 0 && uint64(v) <= domaincore.MaxVersion }

// CanonicalTime removes monotonic/zone representation differences in internal
// snapshots. It changes neither instants nor any authorization commitment.
func (s ApprovedSigningState) CanonicalTime() ApprovedSigningState {
	s.Instance.CreatedAt, s.Instance.UpdatedAt = s.Instance.CreatedAt.UTC(), s.Instance.UpdatedAt.UTC()
	s.Wallet.CreatedAt, s.Wallet.UpdatedAt = s.Wallet.CreatedAt.UTC(), s.Wallet.UpdatedAt.UTC()
	s.Root.Creation.CreatedAt = s.Root.Creation.CreatedAt.UTC()
	s.ExpiresAt = s.ExpiresAt.UTC()
	return s
}

// A gate record is evidence returned AFTER a known commit, not a caller-provided
// "committed" flag. The gate must verify durable state before any private use.
// ExposureReceiptHash is deliberately absent from ApprovedSigningInput.
type SignatureGateCommit struct {
	Approved            ApprovedSigningState
	SigningAttemptID    string
	ExposureReceiptHash [32]byte
	JournalHeadHash     [32]byte
	Version             domaincore.StateVersion
	CommittedAt         time.Time
}

func (g SignatureGateCommit) ValidateFor(s ApprovedSigningState, attempt string, now time.Time) error {
	if s.Validate() != nil || !domaincore.ValidToken(attempt, domaincore.MaxIdentifierBytes) || g.Approved.CanonicalTime() != s.CanonicalTime() || g.SigningAttemptID != attempt ||
		g.ExposureReceiptHash == [32]byte{} || g.JournalHeadHash == [32]byte{} || !validVersion(g.Version) ||
		!domaincore.ValidTime(g.CommittedAt) || g.CommittedAt.After(now) || !g.CommittedAt.Before(s.ExpiresAt) {
		return domaincore.ErrSigningInputMismatch
	}
	return nil
}

// Execution is an opaque, synchronous invocation guard supplied by the signing
// use case. It is not deserializable and does not replace the trusted gate port.
type Execution interface {
	Input() ApprovedSigningInput
	GateCommit() SignatureGateCommit
	Context() context.Context
	Check(context.Context) error
	fmt.Formatter
	slog.LogValuer
	MarshalJSON() ([]byte, error)
	MarshalText() ([]byte, error)
	MarshalBinary() ([]byte, error)
	GobEncode() ([]byte, error)
}

// Public result only. Cryptographic Low-S/recovery/point verification belongs
// to the algorithm adapter; these checks establish shape and binding.
type SignatureResult struct {
	Input     ApprovedSigningInput
	Algorithm string
	PublicKey [33]byte
	Signature [65]byte
}

func (r SignatureResult) ValidateFor(input ApprovedSigningInput) error {
	if input.ValidateLocalHD() != nil {
		return domaincore.ErrSigningInputMismatch
	}
	return r.checkResult(input)
}
func (r SignatureResult) ValidateMPCFor(input ApprovedSigningInput) error {
	if input.ValidateMPC() != nil {
		return domaincore.ErrSigningInputMismatch
	}
	return r.checkResult(input)
}
func (r SignatureResult) checkResult(input ApprovedSigningInput) error {
	if r.Input != input || r.Algorithm != AlgorithmECDSASecp256k1 || (r.PublicKey[0] != 2 && r.PublicKey[0] != 3) || r.Signature == [65]byte{} || r.Signature[64] > 1 {
		return domaincore.ErrSigningInputMismatch
	}
	return nil
}
