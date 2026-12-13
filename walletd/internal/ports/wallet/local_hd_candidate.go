package wallet

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Retains no private material; exposes no raw signing API.
type LocalHDRootDeriver interface {
	RootIdentity(context.Context, secretmodel.SecretBytes) (walletmodel.LocalHDRootIdentity, error)
}

// Trusted internal staging only; no transport, secret output or activation.
// Reusing CreationID resolves the original reservation; incomplete/unknown work
// must be inspected, never silently regenerated.
type LocalHDCandidateService interface {
	Create(context.Context, walletmodel.LocalHDCandidateRequest) (walletmodel.LocalHDCandidate, error)
	ImportMnemonic(context.Context, walletmodel.LocalHDCandidateRequest, secretmodel.SecretBytes, *secretmodel.SecretBytes) (walletmodel.LocalHDCandidate, error)
	Inspect(context.Context, domaincore.InstanceID, domaincore.OperationID) (walletmodel.LocalHDCandidate, error)
}
