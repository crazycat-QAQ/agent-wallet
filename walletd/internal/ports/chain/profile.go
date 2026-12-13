package chain

import (
	"context"

	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
)

// Profile validates public input/key compatibility only. Its presence does not
// advertise signing readiness or authorize a chain, address, key or request.
// Implementations are fixed trusted DI, with an immutable Descriptor.
type Profile interface {
	Descriptor() domainchain.Descriptor
	ValidateChain(context.Context, domainchain.Ref) error
	CheckKeyCompatibility(context.Context, domainchain.KeyCapabilities, domainchain.DerivationRequest) error
}

type ProfileResolver interface {
	Resolve(context.Context, domainchain.Selection) (Profile, error)
}
