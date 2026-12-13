package secret

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"time"
)

// Both credentials are mandatory, even with an unlocked key. Caller owns and
// must Destroy them. No lease/token, cached key, or client-produced wrapper is
// accepted. OperationID must be stable while resolving an uncertain result.
type PasswordChangeRequest struct {
	OperationID              domaincore.OperationID
	OldPassword, NewPassword SecretBytes
}

func (r PasswordChangeRequest) Validate() error {
	if !r.OperationID.Valid() || r.OldPassword.Len() == 0 || r.NewPassword.Len() == 0 || r.OldPassword.Len() > MaxPasswordBytes || r.NewPassword.Len() > MaxPasswordBytes {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Immutable success receipt, committed atomically with the new wrapper. The
// digest fingerprints ciphertext/public metadata, never either password or KEK.
type PasswordChangeRecord struct {
	Scope                              SecretScope
	OperationID                        domaincore.OperationID
	PreviousVersion, CredentialVersion domaincore.StateVersion
	DataKeyVersion                     DataKeyVersion
	WrapperHash                        [32]byte
	CreatedAt                          time.Time
}

func (r PasswordChangeRecord) Validate() error {
	if r.Scope.Validate() != nil || !r.OperationID.Valid() || r.PreviousVersion == 0 || uint64(r.PreviousVersion) >= domaincore.MaxVersion || r.CredentialVersion != r.PreviousVersion+1 || !r.DataKeyVersion.Valid() || r.WrapperHash == [32]byte{} || r.CreatedAt.IsZero() || r.CreatedAt.UTC().Year() < 1 || r.CreatedAt.UTC().Year() > 9999 {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type PasswordChangeResult struct {
	OperationID       domaincore.OperationID
	Applied           bool
	CredentialVersion domaincore.StateVersion
	DataKeyVersion    DataKeyVersion
}
