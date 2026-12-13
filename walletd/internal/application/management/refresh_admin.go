package management

import (
	"context"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

func (s *Service) SubmitRefresh(c context.Context, q p.OwnerRequest, box []byte) (p.Result, error) {
	return s.TaskParticipant().SubmitRefresh(c, q, box)
}
