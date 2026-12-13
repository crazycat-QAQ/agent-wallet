package localhd

import (
	"context"
	"math/big"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	signingports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/signing"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Secp256k1Signer has no configurable curve, nonce source or permissive mode.
// Signing requires an adapter-owned root and a live approved execution. The
// public helpers below cannot access private keys or confer signing authority.
type Secp256k1Signer struct{}

var _ signingports.SignatureVerifier = Secp256k1Signer{}

// ECDSA's message representative is the 256-bit digest modulo the group order.
// Passing this equivalent representative to Geth also makes RFC6979 nonce input
// consistent: the pinned CGO backend reduces it, while the no-CGO backend feeds
// the raw 32 bytes to its nonce function. Approval and verification always retain
// the ORIGINAL digest. This is not an additional hash or a transaction rewrite.
func signingRepresentative(digest [32]byte) (result [32]byte) {
	z := new(big.Int).SetBytes(digest[:])
	z.Mod(z, ethcrypto.S256().Params().N)
	z.FillBytes(result[:])
	return result
}

func validRecoverableSignature(sig [65]byte) bool {
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	return ethcrypto.ValidateSignatureValues(sig[64], r, s, true)
}

// RecoverPublic rejects high-S and transaction-encoded V (27/28 or EIP-155).
// It returns a detached compressed key, not an address or proof of identity.
func (Secp256k1Signer) RecoverPublic(ctx context.Context, digest [32]byte, sig [65]byte) (result [33]byte, err error) {
	if ctx == nil {
		return result, domaincore.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if !validRecoverableSignature(sig) {
		return result, domaincore.ErrSignatureInvalid
	}
	key, err := ethcrypto.SigToPub(digest[:], sig[:])
	if err != nil || key == nil {
		return result, domaincore.ErrSignatureInvalid
	}
	public := ethcrypto.CompressPubkey(key)
	if len(public) != len(result) || !ethcrypto.VerifySignature(public, digest[:], sig[:64]) {
		return result, domaincore.ErrSignatureInvalid
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	copy(result[:], public)
	return result, nil
}

// Verify checks the complete signature, including recovery-ID agreement with
// the expected compressed public key. It never normalizes untrusted signatures.
func (s Secp256k1Signer) Verify(ctx context.Context, digest [32]byte, public [33]byte, sig [65]byte) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if public[0] != 2 && public[0] != 3 {
		return domaincore.ErrSignatureInvalid
	}
	if _, err := ethcrypto.DecompressPubkey(public[:]); err != nil {
		return domaincore.ErrSignatureInvalid
	}
	recovered, err := s.RecoverPublic(ctx, digest, sig)
	if err != nil {
		return err
	}
	if recovered != public {
		return domaincore.ErrSignatureInvalid
	}
	return ctx.Err()
}
