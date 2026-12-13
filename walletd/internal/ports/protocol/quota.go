package protocol

import (
	"context"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type AuthorizationCodec interface {
	EncodeAuthorization(quota.AuthorizationReceipt) ([]byte, error)
	DecodeAuthorization([]byte) (quota.AuthorizationReceipt, error)
	HashAuthorization(quota.AuthorizationReceipt) (quota.Hash, error)
	EncodeSignedAuthorization(quota.SignedAuthorization) ([]byte, error)
	DecodeSignedAuthorization([]byte) (quota.SignedAuthorization, error)
	HashSignedAuthorization(quota.SignedAuthorization) (quota.Hash, error)
}
type AuthorizationSignatures interface {
	SignAuthorization(context.Context, secret.SecretBytes, quota.AuthorizationReceipt) (quota.SignedAuthorization, error)
	VerifyAuthorization(context.Context, identity.IdentityPublicKey, quota.SignedAuthorization) error
}

type ExposureCodec interface {
	EncodeExposure(quota.ExposureReceipt) ([]byte, error)
	DecodeExposure([]byte) (quota.ExposureReceipt, error)
	HashExposure(quota.ExposureReceipt) (quota.Hash, error)
	EncodeSignedExposure(quota.SignedExposure) ([]byte, error)
	DecodeSignedExposure([]byte) (quota.SignedExposure, error)
	HashSignedExposure(quota.SignedExposure) (quota.Hash, error)
}
type ExposureSignatures interface {
	SignExposure(context.Context, secret.SecretBytes, quota.ExposureReceipt) (quota.SignedExposure, error)
	VerifyExposure(context.Context, identity.IdentityPublicKey, quota.SignedExposure) error
}
type SettlementCodec interface {
	EncodeSettlement(quota.SettlementRecord) ([]byte, error)
	DecodeSettlement([]byte) (quota.SettlementRecord, error)
	HashSettlement(quota.SettlementRecord) (quota.Hash, error)
}
