// Package audit contains public, typed audit facts. No free-form payload,
// calldata, signed transaction, secret, Principal or signing permission.
package audit

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"time"
)

const Domain = "agent-wallet/audit-event/v1"
const SignedDomain = "agent-wallet/signed-audit-event/v1"
const Version = uint64(1)

type Hash [32]byte
type Chain struct {
	Environment string
	Wallet      core.WalletRef
	Actor       core.NodeRole
}

func (c Chain) Validate() error {
	if !core.ValidToken(c.Environment, core.MaxEnvironmentBytes) || c.Wallet.Validate() != nil || !c.Actor.Valid() {
		return core.ErrInvalidArgument
	}
	return nil
}

type Kind string

const ReservationReleased Kind = "RESERVATION_RELEASED"

const ExposureMirrored Kind = "EXPOSURE_MIRRORED"
const ChainObserved Kind = "CHAIN_OBSERVED"
const BroadcastReported Kind = "CLIENT_BROADCAST_REPORTED"

const (
	PolicyActivated          Kind = "POLICY_ACTIVATED"
	Prepared                 Kind = "PREPARED"
	Confirmed                Kind = "AGENT_CONFIRMED"
	Cancelled                Kind = "CANCELLED"
	Expired                  Kind = "EXPIRED"
	Authorized               Kind = "AUTHORIZED"
	ExposureLocked           Kind = "EXPOSURE_LOCKED"
	Signed                   Kind = "SIGNED"
	SignedPayloadStored      Kind = "SIGNED_PAYLOAD_STORED"
	SignatureUnknown         Kind = "SIGNATURE_UNKNOWN"
	Settled                  Kind = "SETTLED"
	DeviceRevoked            Kind = "DEVICE_REVOKED"
	RefreshCommitted         Kind = "REFRESH_COMMITTED"
	WalletStaged             Kind = "WALLET_STAGED"
	WalletActivationPrepared Kind = "WALLET_ACTIVATION_PREPARED"
	WalletActivated          Kind = "WALLET_ACTIVATED"
	WalletLocked             Kind = "WALLET_LOCKED"
	WalletUnlocked           Kind = "WALLET_UNLOCKED"
	WalletBackupCreated      Kind = "WALLET_BACKUP_CREATED"
	WalletBackupVerified     Kind = "WALLET_BACKUP_VERIFIED"
	WalletMnemonicExported   Kind = "WALLET_MNEMONIC_EXPORTED"
)

func (k Kind) Valid() bool {
	switch k {
	case ReservationReleased, ExposureMirrored, ChainObserved, BroadcastReported, SignedPayloadStored, PolicyActivated, Prepared, Confirmed, Cancelled, Expired, Authorized, ExposureLocked, Signed, SignatureUnknown, Settled, DeviceRevoked, RefreshCommitted, WalletStaged, WalletActivationPrepared, WalletActivated, WalletLocked, WalletUnlocked, WalletBackupCreated, WalletBackupVerified, WalletMnemonicExported:
		return true
	}
	return false
}

type Fact struct {
	Kind      Kind
	SubjectID string
	Version   core.StateVersion
	StateHash [32]byte
}

func (f Fact) Validate() error {
	if !f.Kind.Valid() || !core.ValidToken(f.SubjectID, core.MaxIdentifierBytes) || f.Version == 0 || uint64(f.Version) > core.MaxVersion || f.StateHash == [32]byte{} {
		return core.ErrInvalidArgument
	}
	return nil
}

type Head struct {
	Chain    Chain
	Sequence core.StateVersion
	Hash     Hash
}

func (h Head) Validate() error {
	if h.Chain.Validate() != nil || uint64(h.Sequence) > core.MaxVersion || (h.Sequence == 0) != (h.Hash == Hash{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

type Event struct {
	Version      uint64
	Chain        Chain
	EventID      string
	Sequence     core.StateVersion
	PreviousHash Hash
	RelatedHash  Hash
	Fact         Fact
	KeyID        identity.SigningKeyID
	KeyVersion   core.StateVersion
	CreatedAt    time.Time
}

func (e Event) Validate() error {
	if e.Version != Version || e.Chain.Validate() != nil || !core.ValidToken(e.EventID, core.MaxIdentifierBytes) || e.Sequence == 0 || uint64(e.Sequence) > core.MaxVersion || (e.Sequence == 1) != (e.PreviousHash == Hash{}) || e.Fact.Validate() != nil || e.KeyID == (identity.SigningKeyID{}) || e.KeyVersion != 1 || !core.ValidTime(e.CreatedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}

type SignedEvent struct {
	Event     Event
	Signature identity.MessageSignature
}

func (e SignedEvent) Validate() error {
	if e.Event.Validate() != nil || e.Signature == (identity.MessageSignature{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

type Request struct {
	Chain       Chain
	EventID     string
	Fact        Fact
	RelatedHash Hash
}

func (q Request) Validate() error {
	if q.Chain.Validate() != nil || !core.ValidToken(q.EventID, core.MaxIdentifierBytes) || q.Fact.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}
func (q Request) Matches(e Event) bool {
	return q.Chain == e.Chain && q.EventID == e.EventID && q.Fact == e.Fact && q.RelatedHash == e.RelatedHash
}
