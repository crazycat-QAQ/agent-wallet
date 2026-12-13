// Package recovery describes encrypted backup inventory, never activation grants.
package recovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"log/slog"
	"time"
)

type Kind string

const (
	LocalHD         Kind   = "local_hd"
	MPC             Kind   = "mpc_2of2"
	EnvelopeVersion uint32 = 1
)

// MPCIdentity is independently obtained from trusted local creation/config records.
// The packet's own metadata never supplies expected ownership.
type MPCIdentity struct {
	Protocol, Environment, KeyRef string
	Wallet                        core.WalletID
	LocalInstance, PolicyInstance core.InstanceID
	LocalParty, PolicyParty       string
	Role                          core.NodeRole
	Creation                      core.OperationID
	Session                       string
	CreatedAt                     identity.MessageTime
	Config, Chain                 identity.MessageDigest
	Root                          [33]byte
	Protection                    wallet.BackupProtection
	Encoding                      uint32
	Library                       string
}

func (m MPCIdentity) Validate() error {
	if m.Protocol != wallet.MPCBackendID || !core.ValidToken(m.Environment, core.MaxEnvironmentBytes) || !m.Wallet.Valid() || !core.ValidToken(m.KeyRef, core.MaxIdentifierBytes) || !m.LocalInstance.Valid() || !m.PolicyInstance.Valid() || m.LocalInstance == m.PolicyInstance || !core.ValidToken(m.LocalParty, core.MaxIdentifierBytes) || !core.ValidToken(m.PolicyParty, core.MaxIdentifierBytes) || m.LocalParty == m.PolicyParty || !m.Role.Valid() || !m.Creation.Valid() || len(m.Session) != 64 || m.CreatedAt == 0 || m.CreatedAt > identity.MaxMessageTime || m.Config == (identity.MessageDigest{}) || m.Chain == (identity.MessageDigest{}) || (m.Root[0] != 2 && m.Root[0] != 3) || !m.Protection.Valid() || m.Encoding == 0 || !core.ValidToken(m.Library, core.MaxIdentifierBytes) {
		return core.ErrRecoveryPackageInvalid
	}
	if _, e := hex.DecodeString(m.Session); e != nil {
		return core.ErrRecoveryPackageInvalid
	}
	return nil
}

type Identity struct {
	Kind Kind
	HD   wallet.LocalHDBackupIdentity
	MPC  MPCIdentity
}

func (i Identity) Validate() error {
	switch i.Kind {
	case LocalHD:
		if i.MPC != (MPCIdentity{}) {
			break
		}
		return i.HD.Validate()
	case MPC:
		if i.HD != (wallet.LocalHDBackupIdentity{}) {
			break
		}
		return i.MPC.Validate()
	}
	return core.ErrRecoveryPackageInvalid
}
func (i Identity) Wallet() core.WalletRef {
	if i.Kind == LocalHD {
		return i.HD.Binding.Ref
	}
	host := i.MPC.LocalInstance
	if i.MPC.Role == core.RolePolicy {
		host = i.MPC.PolicyInstance
	}
	return core.WalletRef{InstanceID: host, WalletID: i.MPC.Wallet}
}
func (i Identity) Environment() string {
	if i.Kind == LocalHD {
		return i.HD.Environment
	}
	return i.MPC.Environment
}

// Envelope wraps an existing encrypted format without changing its semantics.
// Validation establishes framing only. Health requires actual authenticated Verify.
type Envelope struct {
	Version    uint32
	Identity   Identity
	Ciphertext []byte
}

func (p Envelope) Validate() error {
	if p.Version != EnvelopeVersion || p.Identity.Validate() != nil {
		return core.ErrRecoveryPackageInvalid
	}
	switch p.Identity.Kind {
	case LocalHD:
		if len(p.Ciphertext) > wallet.MaxLocalHDRecoveryPackageBytes || len(p.Ciphertext) < 128 || !bytes.HasPrefix(p.Ciphertext, []byte("walletd/local-hd/recovery\x00\x00\x00\x00\x01")) {
			return core.ErrRecoveryPackageInvalid
		}
	case MPC:
		if _, e := wallet.NewConfigBackup(p.Ciphertext); e != nil {
			return e
		}
	}
	return nil
}
func (p Envelope) ID() string               { h := sha256.Sum256(p.Ciphertext); return hex.EncodeToString(h[:]) }
func (p Envelope) Clone() Envelope          { p.Ciphertext = bytes.Clone(p.Ciphertext); return p }
func (Envelope) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[ENCRYPTED RECOVERY ENVELOPE]")) }
func (Envelope) LogValue() slog.Value       { return slog.StringValue("[ENCRYPTED RECOVERY ENVELOPE]") }
func ValidID(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

type Metadata struct {
	Placement Placement `json:",omitzero"`
	ID        string
	Identity  Identity
	Location  string
	CreatedAt time.Time
}

func (m Metadata) Validate() error {
	if !m.Placement.Valid(m.ID, m.Identity) || !ValidID(m.ID) || m.Identity.Validate() != nil || m.Location != m.ID || !core.ValidTime(m.CreatedAt) {
		return core.ErrRecoveryPackageInvalid
	}
	return nil
}

// Verification records the outcome for the exact package and independently selected identity.
type Verification struct {
	PackageID string
	Operation core.OperationID
	BodyHash  identity.MessageDigest
	Identity  Identity
	State     string
	CheckedAt time.Time
}

func (v Verification) Validate() error {
	switch v.State {
	case "VERIFIED", "VERIFY_FAILED", "MISSING", "UNAVAILABLE":
	default:
		return core.ErrInvalidArgument
	}
	if !ValidID(v.PackageID) || !v.Operation.Valid() || v.BodyHash == (identity.MessageDigest{}) || v.Identity.Validate() != nil || !core.ValidTime(v.CheckedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}
