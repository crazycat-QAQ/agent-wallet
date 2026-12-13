package evm

import (
	"context"

	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// PublicKeyAddressCodec maps canonical SEC1 secp256k1 public points to EVM
// addresses. Accepts exactly compressed (33 bytes, 02/03) or uncompressed
// (65 bytes, 04) input, never x-only, raw XY, hybrid, DER or a private key.
// Input is synchronously borrowed, not retained; callers must not mutate it
// concurrently. Implementations are concurrency-safe and return zero on error.
// No derivation, chain/wallet ownership, registration or signing authority is
// established. Trusted callers must separately match backend/curve capabilities.
type PublicKeyAddressCodec interface {
	FromPublicKey(context.Context, []byte) (domainevm.Address, error)
}
