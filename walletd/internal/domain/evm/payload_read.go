package evm

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

const PayloadReadDomain = "agent-wallet/signed-payload-read-body/v1"

type PayloadReadBody struct {
	Ref         job.JobRef
	OperationID core.OperationID
	PlanHash    [32]byte
}

func (b PayloadReadBody) Validate() error {
	if b.Ref.Validate() != nil || !b.OperationID.Valid() || b.PlanHash == [32]byte{} {
		return core.ErrInvalidArgument
	}
	return nil
}
