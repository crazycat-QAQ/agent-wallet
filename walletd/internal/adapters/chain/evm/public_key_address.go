package evm

import (
	"bytes"
	"context"
	"crypto/ecdsa"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

// PublicKeyAddressCodec is stateless and has no private material or RPC.
// The fixed SDK owns point parsing, serialization and Keccak address rules.
type PublicKeyAddressCodec struct{}

func (PublicKeyAddressCodec) FromPublicKey(ctx context.Context, encoded []byte) (domainevm.Address, error) {
	if err := validContext(ctx); err != nil {
		return domainevm.Address{}, err
	}
	compressed := len(encoded) == 33
	if !(compressed && (encoded[0] == 2 || encoded[0] == 3) || len(encoded) == 65 && encoded[0] == 4) {
		return domainevm.Address{}, domaincore.ErrInvalidArgument
	}
	// Snapshot after checking the bound; no caller slice or SDK object escapes.
	var snapshot [65]byte
	copy(snapshot[:], encoded)
	input := snapshot[:len(encoded)]
	var public *ecdsa.PublicKey
	var err error
	if compressed {
		public, err = gethcrypto.DecompressPubkey(input)
	} else {
		public, err = gethcrypto.UnmarshalPubkey(input)
	}
	curve := gethcrypto.S256()
	if err != nil || public == nil || public.X == nil || public.Y == nil || public.Curve != curve || !curve.IsOnCurve(public.X, public.Y) {
		return domainevm.Address{}, domaincore.ErrInvalidArgument
	}
	// Reject noncanonical representations even if a future parser becomes more
	// permissive. Both input formats must serialize to precisely their input.
	var canonical []byte
	if compressed {
		canonical = gethcrypto.CompressPubkey(public)
	} else {
		canonical = gethcrypto.FromECDSAPub(public)
	}
	if !bytes.Equal(canonical, input) {
		return domainevm.Address{}, domaincore.ErrInvalidArgument
	}
	address := gethcrypto.PubkeyToAddress(*public)
	if err := validContext(ctx); err != nil {
		return domainevm.Address{}, err
	}
	return domainevm.NewAddress([20]byte(address)), nil
}

var _ evmports.PublicKeyAddressCodec = PublicKeyAddressCodec{}
