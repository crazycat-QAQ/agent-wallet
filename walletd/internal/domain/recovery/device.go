package recovery

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Freeze binds the old wallet binding and the exact replacement device. Raw
// shares, recovery keys and wallet passwords never enter this public record.
type Freeze struct {
	ID              core.OperationID
	Environment     string
	Policy          core.InstanceID
	Wallet          core.WalletID
	KeyRef, Pair    string
	BindingVersion  core.StateVersion
	Binding, Config identity.MessageDigest
	NewLocal        pairing.Device
}

func (f Freeze) Validate() error {
	if !f.ID.Valid() || !f.Policy.Valid() || !f.Wallet.Valid() || !core.ValidToken(f.KeyRef, core.MaxIdentifierBytes) || !core.ValidToken(f.Environment, core.MaxEnvironmentBytes) || !ValidID(f.Pair) || f.BindingVersion == 0 || f.Binding == (identity.MessageDigest{}) || f.Config == (identity.MessageDigest{}) || f.NewLocal.Validate() != nil || f.NewLocal.Role != core.RoleLocal || f.NewLocal.Instance == f.Policy {
		return core.ErrInvalidArgument
	}
	return nil
}

type DeviceRecovery struct {
	Freeze       Freeze
	Proof        identity.SignedRecoveryCommand
	OldLocal     pairing.Device
	AgentID      string
	AgentVersion core.StateVersion
}

// The signed transfer fixes both origin identities, the exact A package, and the
// new binding. Stable party IDs preserve the CMP sharing coordinates.
type Transfer struct {
	Destinations     core.BackupDestinations `json:",omitzero"`
	SourceProfile    string                  `cbor:",omitempty" json:",omitempty"`
	Freeze           Freeze
	Source           MPCIdentity
	Package          string
	Binding          pairing.WalletPeerBinding
	PolicyProtection wallet.BackupProtection
}

func (v Transfer) Validate() error {
	f, i, b := v.Freeze, v.Source, v.Binding
	if v.SourceProfile != "" && v.Destinations == (core.BackupDestinations{}) || !v.Destinations.Valid() || v.SourceProfile != "" && !ValidID(v.SourceProfile) || f.Validate() != nil || i.Validate() != nil || b.Validate() != nil || !ValidID(v.Package) || i.Role != core.RoleLocal || i.Environment != f.Environment || i.Wallet != f.Wallet || i.KeyRef != f.KeyRef || i.PolicyInstance != f.Policy || b.Environment != f.Environment || b.WalletID != f.Wallet || b.KeyRef != f.KeyRef || b.Devices.Local != f.NewLocal || b.Devices.Policy.Instance != f.Policy || b.LocalPartyID != i.LocalParty || b.PolicyPartyID != i.PolicyParty || b.Devices.Local.Instance == i.LocalInstance || b.Version != f.BindingVersion+1 || b.PreviousHash != f.Binding || !i.Protection.IndependentOf(v.PolicyProtection) {
		return core.ErrScopeMismatch
	}
	return nil
}
