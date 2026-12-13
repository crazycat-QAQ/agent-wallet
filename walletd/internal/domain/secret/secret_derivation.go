package secret

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// DataKeyContext binds purpose-key derivation to stable data-key identity. It
// deliberately excludes password/protector, salt, lease and database CAS state:
// changing a wrapper must not change the keys protecting existing ciphertext.
// KeyService supplies this from trusted instance/wallet metadata.
type DataKeyContext struct {
	Scope          SecretScope
	Environment    string
	NodeRole       domaincore.NodeRole
	DataKeyVersion DataKeyVersion
}

func (c DataKeyContext) Validate() error {
	if err := c.Scope.Validate(); err != nil {
		return err
	}
	if !domaincore.ValidToken(c.Environment, domaincore.MaxEnvironmentBytes) || !c.NodeRole.IsInstanceRole() || !c.DataKeyVersion.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (c DataKeyContext) ValidatePurpose(purpose SecretPurpose) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if !purpose.Valid() {
		return domaincore.ErrInvalidArgument
	}
	if purpose.ScopeKind() != c.Scope.Kind {
		return domaincore.ErrScopeMismatch
	}
	return nil
}
