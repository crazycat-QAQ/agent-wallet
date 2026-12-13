package storage

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

type CredentialRotationRepository interface {
	Create(context.Context, identitymodel.CredentialRotationRecord) error
	Get(context.Context, identitymodel.CredentialRotationRef) (identitymodel.CredentialRotationRecord, error)
	GetByCredential(context.Context, identitymodel.ReplaySubject) (identitymodel.CredentialRotationRecord, error)
}
