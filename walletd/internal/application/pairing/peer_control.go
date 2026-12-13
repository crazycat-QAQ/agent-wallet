package pairing

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

func (s *Sessions) OwnerControl(ctx context.Context, lease secret.InstanceUnlockLease, q peering.OwnerRequest) (peering.Result, error) {
	switch q.Body.Action {
	case peering.BindingRenewInspect, peering.BindingRenewPrepare, peering.BindingRenewCommit:
		return s.renewBinding(ctx, lease, q)
	case peering.AuditDeliveryList:
		return s.listDeliveries(ctx, q)
	case peering.AuditDeliveryRead:
		return s.readDelivery(ctx, q)
	case peering.CompleteRecovery, peering.CompletionReady:
		return NewTaskParticipant(s, func(context.Context) (secret.InstanceUnlockLease, error) { return lease, nil }).completeDevice(ctx, q)
	case peering.CancelReconcile, peering.CancelPayload, peering.CancelReport:
		return NewTaskParticipant(s, func(context.Context) (secret.InstanceUnlockLease, error) { return lease, nil }).cancellationDelivery(ctx, q)
	case peering.PrepareCancellations:
		return NewTaskParticipant(s, func(context.Context) (secret.InstanceUnlockLease, error) { return lease, nil }).PrepareCancellations(ctx, q)
	case peering.RecoveryRisks:
		return s.RecoveryRisks(ctx, q)
	case peering.RefreshInspect:
		return s.inspectRefresh(ctx, q)
	case peering.RecoveryUnlock, peering.MPCWalletUnlock:
		return s.unlockMPCWallet(ctx, lease, q)
	case peering.TaskRenew:
		return s.renewTask(ctx, lease, q)
	case peering.TaskReceipt, peering.TaskInspect, peering.TaskEvents:
		return s.readTask(ctx, lease, q)
	case peering.KeygenReauthorize:
		if q.Proof.Message.Header.BodyType == peering.TaskRetryBodyType {
			return s.reauthorizeTask(ctx, lease, q)
		}
		return s.reauthorizeKeygen(ctx, lease, q)
	case peering.KeygenInspect, peering.KeygenEvents:
		return s.readOwnerKeygen(ctx, lease, q)
	case peering.PolicyFence, peering.PolicyRelease:
		return s.cancelReservation(ctx, lease, q)
	case peering.PolicyReserve:
		return s.reservePolicy(ctx, lease, q)
	case peering.PolicyInstall:
		return s.InstallPolicy(ctx, lease, q)
	case peering.PolicySync:
		return s.SyncPolicy(ctx, lease, q)
	case peering.WalletRevoke, peering.DeviceRevoke:
		return s.Revoke(ctx, lease, q)
	case peering.WalletInspect:
		return s.InspectWallet(ctx, lease, q)
	case peering.WalletConnect:
		return s.ConnectWallet(ctx, lease, q)
	case peering.WalletApply:
		return s.ApplyWallet(ctx, lease, q)
	case peering.WalletPrepare:
		return s.PrepareWallet(ctx, lease, q)
	case peering.PairConnect:
		return s.Connect(ctx, lease, q)
	case peering.CertificateIssue:
		return s.IssueCertificate(ctx, lease, q)
	}
	return peering.Result{}, core.ErrAuthorizationDenied
}
