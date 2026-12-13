package chain

import domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

// These are trusted-provider public facts, not caller-provided authorization,
// proof of registration, key existence, unlock or cryptographic validity.
type SigningProfile struct {
	Algorithm         string
	Curve             string
	PublicKeyEncoding string
	SignatureEncoding string
	MessageEncoding   string
}

func (p SigningProfile) Validate() error {
	for _, id := range []string{p.Algorithm, p.Curve, p.PublicKeyEncoding, p.SignatureEncoding, p.MessageEncoding} {
		if !ValidProtocolID(id) {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

// Descriptor describes input/key compatibility ONLY. No CanSign/Ready flag
// exists: a profile can be available before a transaction adapter is enabled.
type Descriptor struct {
	Ref              ProfileRef
	Namespace        string
	Signing          SigningProfile
	DerivationScheme string
}

func (d Descriptor) Validate() error {
	if d.Ref.Validate() != nil || (Ref{Namespace: d.Namespace, Reference: "shape"}).Validate() != nil || d.Signing.Validate() != nil || !ValidProtocolID(d.DerivationScheme) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type KeyCapabilities struct {
	BackendID          string
	Signing            SigningProfile
	DerivationScheme   string
	DerivesHardened    bool
	DerivesNonHardened bool
}

func (c KeyCapabilities) Validate() error {
	if !ValidProtocolID(c.BackendID) || c.Signing.Validate() != nil || !ValidProtocolID(c.DerivationScheme) || c.DerivationScheme == "none" && (c.DerivesHardened || c.DerivesNonHardened) || c.DerivationScheme != "none" && !c.DerivesHardened && !c.DerivesNonHardened {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// The profile parses Path under its own scheme. No caller-supplied booleans
// can claim that a hardened path is non-hardened. No EVM/BIP-32 parser here.
type DerivationRequest struct {
	Scheme string
	Path   string
}

func (d DerivationRequest) Validate() error {
	if !ValidProtocolID(d.Scheme) || len(d.Path) == 0 || len(d.Path) > MaxKeyPathBytes {
		return domaincore.ErrInvalidArgument
	}
	for i := range len(d.Path) {
		if d.Path[i] < 0x21 || d.Path[i] > 0x7e {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}
