package composition

import (
	"context"
	adapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	domain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

// Chain evidence sources shared by transaction checks and the background poller.
// No endpoint can enter through an Agent request; the owner of this pair closes
// the reader after draining its in-flight evidence queries.
func newEVMChainEvidence(ctx context.Context, s domain.RPCSettings) (ports.ChainEvidenceVerifier, func(), error) {
	reader, err := adapter.NewReadOnlyRPC(ctx, s)
	if err != nil {
		return nil, nil, err
	}
	verifier, err := adapter.NewEvidenceVerifier(reader, s)
	if err != nil {
		reader.Close()
		return nil, nil, err
	}
	return verifier, reader.Close, nil
}
