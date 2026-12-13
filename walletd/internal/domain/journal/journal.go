package journal

import (
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"time"
)

const Domain = "agent-wallet/critical-state-record/v1"
const SignedDomain = "agent-wallet/signed-critical-record/v1"

type Hash [32]byte
type Head struct {
	Chain    audit.Chain
	Sequence core.StateVersion
	Hash     Hash
}

func (h Head) Validate() error {
	if h.Chain.Validate() != nil || uint64(h.Sequence) > core.MaxVersion || (h.Sequence == 0) != (h.Hash == Hash{}) {
		return core.ErrInvalidArgument
	}
	return nil
}
func Critical(k audit.Kind) bool {
	switch k {
	case audit.ReservationReleased, audit.PolicyActivated, audit.Authorized, audit.ExposureLocked, audit.Settled, audit.DeviceRevoked, audit.RefreshCommitted, audit.WalletActivationPrepared, audit.WalletActivated, audit.WalletLocked, audit.WalletUnlocked, audit.WalletBackupVerified, audit.WalletMnemonicExported:
		return true
	}
	return false
}

type Authority struct {
	InstanceID  core.InstanceID
	Environment string
	Actor       core.NodeRole
	DeviceID    string
	KeyID       identity.SigningKeyID
	Version     core.StateVersion
}
type Record struct {
	Version      uint64
	Chain        audit.Chain
	EventID      string
	Sequence     core.StateVersion
	PreviousHash Hash
	AuditHash    audit.Hash
	Fact         audit.Fact
	DeviceID     string
	KeyID        identity.SigningKeyID
	KeyVersion   core.StateVersion
	CreatedAt    time.Time
}

func (r Record) Validate() error {
	if r.Version != 1 || r.Chain.Validate() != nil || !core.ValidToken(r.EventID, core.MaxIdentifierBytes) || r.Sequence == 0 || uint64(r.Sequence) > core.MaxVersion || (r.Sequence == 1) != (r.PreviousHash == Hash{}) || r.AuditHash == (audit.Hash{}) || r.Fact.Validate() != nil || !Critical(r.Fact.Kind) || !core.ValidToken(r.DeviceID, core.MaxIdentifierBytes) || r.KeyID == (identity.SigningKeyID{}) || r.KeyVersion == 0 || uint64(r.KeyVersion) > core.MaxVersion || !core.ValidTime(r.CreatedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}

type SignedRecord struct {
	Record    Record
	Signature identity.MessageSignature
}

func (r SignedRecord) Validate() error {
	if r.Record.Validate() != nil || r.Signature == (identity.MessageSignature{}) {
		return core.ErrInvalidArgument
	}
	return nil
}
