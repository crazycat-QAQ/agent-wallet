package protocol

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Narrow, fixed public-body codec; does not change existing signed envelopes.
type InstanceInitIntentCodec interface {
	EncodeInstanceInitIntent(identitymodel.InstanceInitIntent) ([]byte, error)
	HashInstanceInitIntent(identitymodel.InstanceInitIntent) (identitymodel.MessageDigest, error)
}
