package protocol

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// IdentitySignatures is a trusted internal cryptographic boundary. Verification
// receives a public key from a trusted credential lookup, never a self-asserted
// key in the request. Success proves a signature on the typed message only;
// credential version/revocation, subject/resource binding, time, replay, body
// commitment and permissions remain the Authenticator/Application's job.
//
// Only Device signing exists in walletd. Owner/Agent private keys are supplied
// by independent clients/fixture signers, never stored or generated here.
// Device seed is caller-owned SecretBytes, borrowed for one synchronous call;
// the caller must Destroy it. Calls do not cache keys or produce Principals.
// Every failed value-returning call returns a zero result and a stable error.
type IdentitySignatures interface {
	ParsePublicKey([]byte) (identitymodel.IdentityPublicKey, error)
	KeyID(identitymodel.IdentityPublicKey) (identitymodel.SigningKeyID, error)
	PublicKeyFromDeviceSeed(context.Context, secretmodel.SecretBytes) (identitymodel.IdentityPublicKey, error)
	SignPeerEnvelope(context.Context, secretmodel.SecretBytes, identitymodel.PeerEnvelope) (identitymodel.SignedPeerEnvelope, error)
	VerifyAgentRequest(context.Context, identitymodel.IdentityPublicKey, identitymodel.SignedAgentRequest) error
	VerifyOwnerCommand(context.Context, identitymodel.IdentityPublicKey, identitymodel.SignedOwnerCommand) error
	VerifyRecoveryCommand(context.Context, identitymodel.IdentityPublicKey, identitymodel.SignedRecoveryCommand) error
	VerifyPeerEnvelope(context.Context, identitymodel.IdentityPublicKey, identitymodel.SignedPeerEnvelope) error
}
