package secret

import (
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

// WalletUnlockLease identifies a server-issued grant. Its shape is not proof
// of authorization. Only the KeyService's private access controller may resolve
// it to cached material, scope, permissions, expiry and credential version.
// The internal Locker issues tokens after password unwrap; external caller
// authorization is a separate application/API responsibility.
type WalletUnlockLease struct {
	Ref   domaincore.WalletRef
	Token [32]byte
}

func (l WalletUnlockLease) Validate() error {
	if l.Ref.Validate() != nil || l.Token == [32]byte{} {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (WalletUnlockLease) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[REDACTED LEASE]")) }

func (WalletUnlockLease) LogValue() slog.Value { return slog.StringValue("[REDACTED LEASE]") }

func (WalletUnlockLease) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (WalletUnlockLease) MarshalText() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (WalletUnlockLease) MarshalBinary() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (WalletUnlockLease) GobEncode() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

// The service builds wrap context from stored instance/wallet metadata. Callers may
// choose the implemented protector and supply its credential, not scope/AAD/key.
// Password remains caller-owned and must be Destroyed by the caller.
type WalletKeyProtectionRequest struct {
	ProtectorID string
	Password    SecretBytes
}

type WalletKeyHandle interface {
	DataKeyHandle
	Ref() domaincore.WalletRef
}
