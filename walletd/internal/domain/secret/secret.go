package secret

import (
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

type DataKeyVersion uint64

type EnvelopeVersion uint32

const EnvelopeV1 EnvelopeVersion = 1

const DataKeyBytes = 32

type SecretScopeKind string

const ScopeInstance SecretScopeKind = "instance"

const ScopeWallet SecretScopeKind = "wallet"

type SecretScope struct {
	Kind       SecretScopeKind
	InstanceID domaincore.InstanceID
	WalletID   domaincore.WalletID // Empty only for instance secrets; never a wildcard.
}

func (s SecretScope) Validate() error {
	if !s.InstanceID.Valid() {
		return domaincore.ErrInvalidArgument
	}
	switch s.Kind {
	case ScopeInstance:
		if s.WalletID == "" {
			return nil
		}
	case ScopeWallet:
		if s.WalletID.Valid() {
			return nil
		}
	}
	return domaincore.ErrInvalidArgument
}

func (v DataKeyVersion) Valid() bool { return v > 0 && uint64(v) <= domaincore.MaxVersion }

type SecretType string

type SecretPurpose string

const SecretDeviceAudit SecretType = "device-audit"

const SecretMTLS SecretType = "mtls"

const SecretInstanceAuthentication SecretType = "instance-authentication"

const SecretSeed SecretType = "seed"

const SecretMnemonic SecretType = "mnemonic"

const SecretBIP39Passphrase SecretType = "bip39-passphrase"

const SecretMPCConfig SecretType = "mpc-config"

const SecretRawTransaction SecretType = "raw-transaction"

const PurposeDeviceAudit SecretPurpose = "instance/device-audit/v1"

const PurposeMTLS SecretPurpose = "instance/mtls/v1"

const PurposeInstanceAuthentication SecretPurpose = "instance/authentication/v1"

const PurposeSeed SecretPurpose = "wallet/seed/v1"

const PurposeMnemonic SecretPurpose = "wallet/mnemonic/v1"

const PurposeBIP39Passphrase SecretPurpose = "wallet/bip39-passphrase/v1"

const PurposeMPCConfig SecretPurpose = "wallet/mpc-config/v1"

const PurposeRawTransaction SecretPurpose = "wallet/raw-transaction/v1"

// Fixed domain-separation labels only; no arbitrary caller-provided HKDF label.
func (t SecretType) Purpose() SecretPurpose {
	switch t {
	case SecretDeviceAudit:
		return PurposeDeviceAudit
	case SecretMTLS:
		return PurposeMTLS
	case SecretInstanceAuthentication:
		return PurposeInstanceAuthentication
	case SecretSeed:
		return PurposeSeed
	case SecretMnemonic:
		return PurposeMnemonic
	case SecretBIP39Passphrase:
		return PurposeBIP39Passphrase
	case SecretMPCConfig:
		return PurposeMPCConfig
	case SecretRawTransaction:
		return PurposeRawTransaction
	}
	return ""
}

func (p SecretPurpose) ScopeKind() SecretScopeKind {
	switch p {
	case PurposeDeviceAudit, PurposeMTLS, PurposeInstanceAuthentication:
		return ScopeInstance
	case PurposeSeed, PurposeMnemonic, PurposeBIP39Passphrase, PurposeMPCConfig, PurposeRawTransaction:
		return ScopeWallet
	}
	return ""
}

func (p SecretPurpose) Valid() bool { return p.ScopeKind() != "" }

type SecretKey struct {
	Scope      SecretScope
	Type       SecretType
	LogicalKey string
}

func (k SecretKey) Validate() error {
	if err := k.Scope.Validate(); err != nil {
		return err
	}
	if !domaincore.ValidToken(k.LogicalKey, domaincore.MaxIdentifierBytes) || !k.Type.Purpose().Valid() {
		return domaincore.ErrInvalidArgument
	}
	if k.Type.Purpose().ScopeKind() != k.Scope.Kind {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

// SecretAAD is typed binding metadata, NOT encoded/authenticated AAD itself.
// The scoped builders produce canonical bytes; the cipher must recompute/check the binding,
// never trust a persisted AADHash or accept a manually concatenated string.
type SecretAAD struct {
	Secret          SecretKey
	Environment     string
	NodeRole        domaincore.NodeRole
	KeyRef          string // Wallet key identity; empty for an instance secret.
	ActiveConfigID  string // Required only for an MPC config.
	DataKeyVersion  DataKeyVersion
	EnvelopeVersion EnvelopeVersion
}

func (a SecretAAD) Validate() error {
	if err := a.Secret.Validate(); err != nil {
		return err
	}
	if !domaincore.ValidToken(a.Environment, domaincore.MaxEnvironmentBytes) || !a.NodeRole.IsInstanceRole() || !a.DataKeyVersion.Valid() {
		return domaincore.ErrInvalidArgument
	}
	if a.EnvelopeVersion != EnvelopeV1 {
		return domaincore.ErrUnsupportedEnvelope
	}
	if a.Secret.Scope.Kind == ScopeInstance {
		if a.KeyRef != "" || a.ActiveConfigID != "" {
			return domaincore.ErrScopeMismatch
		}
	} else if !domaincore.ValidToken(a.KeyRef, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	if a.Secret.Type == SecretMPCConfig {
		if !domaincore.ValidToken(a.ActiveConfigID, domaincore.MaxIdentifierBytes) {
			return domaincore.ErrInvalidArgument
		}
	} else if a.ActiveConfigID != "" {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// KeyWrapContext is distinct from secret AAD. Changing a protector wraps the
// same data-key generation; it does not change DataKeyVersion or secret AAD.
type KeyWrapContext struct {
	Scope          SecretScope
	Environment    string
	NodeRole       domaincore.NodeRole
	DataKeyVersion DataKeyVersion
	ProtectorID    string
}

func (c KeyWrapContext) Validate() error {
	if err := c.Scope.Validate(); err != nil {
		return err
	}
	if !domaincore.ValidToken(c.Environment, domaincore.MaxEnvironmentBytes) || !c.NodeRole.IsInstanceRole() || !c.DataKeyVersion.Valid() || !domaincore.ValidToken(c.ProtectorID, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// DataKeyHandle is a short-lived, scope-bound borrow issued by a KeyService.
// No raw IDK/WDK export or constructor is exposed. Concrete implementations in
// later steps must check scope/purpose, revocation and expiry on every Derive,
// redact formatting/logging, and Destroy only this borrow, not other leases.
// Generic encoders must return ErrSecretEncoding, including inside containers.
type DataKeyHandle interface {
	KeyVersion() DataKeyVersion
	Scope() SecretScope
	Derive(purpose SecretPurpose) (SecretBytes, error)
	Destroy()
	fmt.Formatter
	slog.LogValuer
	MarshalJSON() ([]byte, error)
	MarshalText() ([]byte, error)
	MarshalBinary() ([]byte, error)
	GobEncode() ([]byte, error)
}
