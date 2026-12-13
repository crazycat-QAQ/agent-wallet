package evm

import (
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
)

type ReplacementCodec interface {
	EncodeGrant(model.Grant) ([]byte, error)
	DecodeGrant([]byte) (model.Grant, error)
	HashGrant(model.Grant) ([32]byte, error)
	EncodeReplacement(model.PrepareBody) ([]byte, error)
	DecodeReplacement([]byte) (model.PrepareBody, error)
	HashReplacement(model.PrepareBody) ([32]byte, error)
	EncodeReplacementRecord(model.Record) ([]byte, error)
	DecodeReplacementRecord([]byte) (model.Record, error)
	EncodeCertificateBody(model.CertificateBody) ([]byte, error)
	HashCertificateBody(model.CertificateBody) ([32]byte, error)
	EncodeCertificate(model.Certificate) ([]byte, error)
	DecodeCertificate([]byte) (model.Certificate, error)
	HashCertificate(model.Certificate) ([32]byte, error)
}
