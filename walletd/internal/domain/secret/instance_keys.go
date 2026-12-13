package secret

import (
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

// InstanceUnlockLease identifies a server-issued grant. Its shape is not proof
// of authorization. Only the KeyService's private access controller may resolve
// it to cached material, scope, permissions, expiry and credential version.
// The internal Locker issues tokens after password unwrap; external caller
// authorization is a separate application/API responsibility.
type InstanceUnlockLease struct {
	InstanceID domaincore.InstanceID
	Token      [32]byte
}

func (l InstanceUnlockLease) Validate() error {
	if !l.InstanceID.Valid() || l.Token == [32]byte{} {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (InstanceUnlockLease) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[REDACTED LEASE]")) }

func (InstanceUnlockLease) LogValue() slog.Value { return slog.StringValue("[REDACTED LEASE]") }

func (InstanceUnlockLease) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (InstanceUnlockLease) MarshalText() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (InstanceUnlockLease) MarshalBinary() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (InstanceUnlockLease) GobEncode() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

// The service builds wrap context from stored instance metadata. Callers may
// choose the implemented protector and supply its credential, not scope/AAD/key.
// Password remains caller-owned and must be Destroyed by the caller.
type InstanceKeyProtectionRequest struct {
	ProtectorID string
	Password    SecretBytes
}

type InstanceKeyHandle interface {
	DataKeyHandle
	InstanceID() domaincore.InstanceID
}
