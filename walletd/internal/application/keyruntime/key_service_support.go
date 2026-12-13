package keyruntime

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
)

func keyServiceError(err error) error {
	if err == nil {
		return nil
	}
	for _, e := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, e) {
			return e
		}
	}
	var business domaincore.ErrorCode
	if errors.As(err, &business) && business.Valid() {
		return business
	}
	var secret domaincore.SecretErrorCode
	if errors.As(err, &secret) && secret.Valid() {
		return secret
	}
	return domaincore.ErrStorageFailure
}

func selectKeyProtector(registry cryptoports.KeyProtectorRegistry, protectorID string, password secretmodel.SecretBytes) (cryptoports.KeyProtector, error) {
	// This version deliberately enables password only, even with a misconfigured
	// registry. Never silently reinterpret unknown providers as password.
	if protectorID != secretmodel.ProtectorPassword {
		return nil, domaincore.ErrUnsupportedEnvelope
	}
	if password.Len() == 0 || password.Len() > secretmodel.MaxPasswordBytes {
		return nil, domaincore.ErrInvalidArgument
	}
	p, err := registry.Get(protectorID)
	if err != nil {
		return nil, keyServiceError(err)
	}
	if p == nil || p.ProtectorID() != protectorID {
		return nil, domaincore.ErrStorageConfiguration
	}
	return p, nil
}
