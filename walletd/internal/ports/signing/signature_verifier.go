package signing

import "context"

// SignatureVerifier checks public secp256k1 data only. Signatures use the fixed
// R[32] || S[32] || recoveryID[1] representation, with low-S and recoveryID 0/1.
// Verify includes recovery-ID/public-key agreement, not just the first 64 bytes.
// Neither operation grants authority or exposes an arbitrary-hash signing API.
type SignatureVerifier interface {
	Verify(context.Context, [32]byte, [33]byte, [65]byte) error
	RecoverPublic(context.Context, [32]byte, [65]byte) ([33]byte, error)
}
