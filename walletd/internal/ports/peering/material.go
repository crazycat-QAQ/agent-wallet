package peering

import (
	"context"
	"crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// TLSIdentity is an internal revocable signer capability, never a Repository or
// API DTO. Only the TLS adapter gets it; it exposes no secret seed/private key.
type TLSIdentity interface {
	DER() []byte
	Signer() crypto.Signer
	Destroy()
}
type Materials interface {
	Inspect(context.Context, []byte) (model.CertificateStatement, error)
	Create(context.Context, secret.InstanceUnlockLease, pairing.Authorization, identity.DeviceIdentity, identity.SignedOwnerCommand, uint64) (model.Certificate, secret.EncryptedSecretEnvelope, error)
	Open(context.Context, secret.InstanceUnlockLease, model.Certificate) (TLSIdentity, error)
	Verify(context.Context, []byte, pairing.Authorization, identity.DeviceIdentity) (model.CertificateStatement, error)
}
type Provider interface {
	PeerTLSIdentity(context.Context, string) (TLSIdentity, error)
	VerifyPeerTLS(context.Context, []byte) (model.CertificateStatement, error)
	HandlePeer(context.Context, TransportIdentity, model.PeerRequest) (model.Result, error)
}
type Caller interface {
	Call(context.Context, string, string, model.PeerRequest) (model.Result, error)
}

// TransportIdentity is supplied by the fixed mTLS adapter after pinning. JSON
// claims cannot create one; every business request still checks current state.
type TransportIdentity interface {
	Statement() model.CertificateStatement
}

// Each channel owns one pinned WebSocket and one request. Control exchanges
// use Call; the final opening frame carries separately bounded original proofs.
type SigningChannel interface {
	Caller
	Reserve(context.Context, model.PeerRequest, []byte) (model.Result, error)
	Close()
}
type SigningDialer interface {
	DialSigning(context.Context, string, string, string) (SigningChannel, error)
}
type SigningReceiver interface {
	HandleSigning(context.Context, TransportIdentity, string, model.PeerRequest, []byte) (model.Result, error)
}

type ResultChannel interface {
	Caller
	Close()
}
type ResultDialer interface {
	DialResult(context.Context, string, string, string) (ResultChannel, error)
}
type ResultReceiver interface {
	HandleSignResult(context.Context, TransportIdentity, string, model.PeerRequest) (model.Result, error)
}
