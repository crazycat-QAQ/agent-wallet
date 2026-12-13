package management

import (
	"context"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) ReportBroadcast(ctx context.Context, q evm.BroadcastRequest) (evm.BroadcastReceipt, error) {
	if s == nil || ctx == nil || q.Validate() != nil || q.Body.Ref.Environment != s.d.Environment || q.Body.Ref.Wallet.InstanceID != s.d.Instance {
		return evm.BroadcastReceipt{}, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return evm.BroadcastReceipt{}, e
	}
	defer s.leave()
	hash, e := s.d.BroadcastCodec.HashBroadcastReport(q.Body)
	if e != nil {
		return evm.BroadcastReceipt{}, e
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: q.Body.Ref.Wallet.InstanceID, WalletID: q.Body.Ref.Wallet.WalletID}
	if _, e = s.agent(ctx, q.Proof, identity.ActionTransactionReportBroadcast, resource, identity.MessageDigest(hash)); e != nil {
		return evm.BroadcastReceipt{}, e
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return evm.BroadcastReceipt{}, e
	}
	defer ss.close()
	out, e := s.d.Broadcast.ReportRecorded(ctx, q, broadcastRecorder{s, ss})
	if e != nil {
		return evm.BroadcastReceipt{}, e
	}
	hash, e = s.d.BroadcastCodec.HashBroadcastReport(q.Body)
	if e != nil {
		return evm.BroadcastReceipt{}, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		return transactionRecorder{s, ss}.check(tx.Context(), tx, q.Body.Ref, model.Event("agent-broadcast-", out.Operation.OperationID), audit.BroadcastReported, core.StateVersion(out.Sequence), hash)
	})
	if e != nil {
		return evm.BroadcastReceipt{}, e
	}
	return out, nil
}

type broadcastRecorder struct {
	s  *Service
	ss sessions
}

func (r broadcastRecorder) RecordBroadcast(ctx context.Context, tx storage.TxPorts, v evm.BroadcastObservation) error {
	return transactionRecorder{r.s, r.ss}.record(ctx, tx, v.Receipt.Ref, model.Event("agent-broadcast-", v.Receipt.Operation.OperationID), audit.BroadcastReported, core.StateVersion(v.Receipt.Sequence), v.Receipt.BodyHash)
}
