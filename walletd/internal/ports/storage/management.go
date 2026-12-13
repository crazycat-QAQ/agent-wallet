package storage

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
)

type ManagementRepository interface {
	SaveUnlockExpiry(context.Context, core.OperationRef, int64) error
	UnlockExpiry(context.Context, core.OperationRef) (int64, error)

	CompleteRemoteAction(context.Context, core.OperationRef) error
	RemoteActionCompleted(context.Context, core.OperationRef) (bool, error)
	BindingDraft(context.Context, core.InstanceID, string) (model.BindingDraft, error)
	InsertBindingDraft(context.Context, core.WalletRef, string, model.BindingDraft) error
	SetBindingProof(context.Context, core.InstanceID, string, identity.SignedAgentRequest) error
	Create(context.Context, model.Record) error
	Get(context.Context, core.OperationRef) (model.Record, error)
	SetActivation(context.Context, core.WalletRef, core.OperationRef) error
	Activation(context.Context, core.WalletRef) (model.Record, error)
	PutArtifact(context.Context, model.Artifact) error
	Artifact(context.Context, core.WalletRef, core.OperationID) (model.Artifact, error)
}
