package crypto

import (
	"context"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// KeyProtector wraps a random IDK/WDK, not Seed/Config payloads. Inputs are
// borrowed; caller must clear password/data-key buffers. Unwrapped output is
// separately owned by the caller and must be Destroyed. Failure returns zero
// output; wrong passwords and authentication failures share one safe error.
// Stored KDF parameters must be validated before expensive work, never clamped.
type KeyProtector interface {
	ProtectorID() string
	WrapKey(context.Context, secretmodel.SecretBytes, secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error)
	UnwrapKey(context.Context, secretmodel.WrappedKeyMaterial, secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error)
	Health(context.Context) error
}

type KeyProtectorRegistry interface {
	Get(protectorID string) (KeyProtector, error)
}
