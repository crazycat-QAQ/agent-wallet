package signing

import (
	"context"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Explicit denial, not an enabled KeyBackend/capability. There are no production
// approval/gate implementations yet and no allow-all mode or switch. The item-10
// crypto adapter does not change this fixed denial composition.
func NewUnavailableLocalHD(runtime Runtime) (*LocalHD, error) {
	return NewLocalHD(unavailableSource{}, unavailableGate{}, runtime, unavailableSigner{})
}

type unavailableSource struct{}

func (unavailableSource) Resolve(context.Context, signingmodel.SigningReference) (signingmodel.ApprovedSigningState, error) {
	return signingmodel.ApprovedSigningState{}, domaincore.ErrSigningUnavailable
}
func (unavailableSource) Current(context.Context, signingmodel.ApprovedSigningState) error {
	return domaincore.ErrSigningUnavailable
}

type unavailableGate struct{}

func (unavailableGate) Commit(context.Context, signingmodel.ApprovedSigningState, string) (signingmodel.SignatureGateCommit, error) {
	return signingmodel.SignatureGateCommit{}, domaincore.ErrSigningUnavailable
}
func (unavailableGate) Current(context.Context, signingmodel.ApprovedSigningState, signingmodel.SignatureGateCommit) error {
	return domaincore.ErrSigningUnavailable
}

type unavailableSigner struct{}

func (unavailableSigner) SignApprovedPlan(context.Context, walletmodel.RootKeyHandle, signingmodel.Execution) (signingmodel.SignatureResult, error) {
	return signingmodel.SignatureResult{}, domaincore.ErrSigningUnavailable
}
