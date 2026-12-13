package transaction

import core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

type Query struct {
	Environment string
	Wallet      core.WalletRef
	Agent       AgentBinding
	AfterID     string
	Limit       uint32
}

func (q Query) Validate() error {
	if !core.ValidToken(q.Environment, core.MaxEnvironmentBytes) || q.Wallet.Validate() != nil || q.Agent.Validate() != nil || q.Agent.Credential.Wallet != q.Wallet || q.AfterID != "" && !core.ValidToken(q.AfterID, core.MaxIdentifierBytes) || q.Limit < 1 || q.Limit > 100 {
		return core.ErrInvalidArgument
	}
	return nil
}
