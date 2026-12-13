package protocol

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

type PeeringCodec interface {
	EncodePeerCommand(peering.Command) ([]byte, error)
	DecodePeerCommand([]byte) (peering.Command, error)
	HashPeerCommand(peering.Command) (identity.MessageDigest, error)
	EncodePeerRecord(peering.Record) ([]byte, error)
	DecodePeerRecord([]byte) (peering.Record, error)
	HashPeerRecord(peering.Record) (identity.MessageDigest, error)
	EncodeCertificateStatement(peering.CertificateStatement) ([]byte, error)
	DecodeCertificateStatement([]byte) (peering.CertificateStatement, error)
	HashCertificateStatement(peering.CertificateStatement) (identity.MessageDigest, error)
}
