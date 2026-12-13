package localhd

import (
	"context"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	chaincfg "github.com/btcsuite/btcd/chaincfg/v2"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

type RootDeriver struct{}

var _ walletports.LocalHDRootDeriver = RootDeriver{}

func (RootDeriver) RootIdentity(ctx context.Context, seed secretmodel.SecretBytes) (result walletmodel.LocalHDRootIdentity, err error) {
	if ctx == nil {
		return result, domaincore.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	err = seed.Use(func(raw []byte) error {
		if len(raw) != walletmodel.BIP39SeedBytes {
			return domaincore.ErrInvalidArgument
		}
		// Params select serialization tags only. No extended-key string or
		// network/chain selection leaves this adapter.
		root, e := hdkeychain.NewMaster(raw, &chaincfg.MainNetParams)
		if root != nil {
			defer root.Zero()
		}
		if e != nil || root == nil {
			return domaincore.ErrKeyDerivation
		}
		public, e := root.ECPubKey()
		if e != nil || public == nil {
			return domaincore.ErrKeyDerivation
		}
		encoded := public.SerializeCompressed()
		if _, e = ethcrypto.DecompressPubkey(encoded); e != nil {
			return domaincore.ErrKeyDerivation
		}
		chain := root.ChainCode()
		if len(encoded) != 33 || len(chain) != 32 {
			return domaincore.ErrKeyDerivation
		}
		result.Curve = walletmodel.LocalHDCurve
		copy(result.PublicKey[:], encoded)
		copy(result.ChainCode[:], chain)
		return ctx.Err()
	})
	if err != nil {
		return walletmodel.LocalHDRootIdentity{}, err
	}
	return result, nil
}
