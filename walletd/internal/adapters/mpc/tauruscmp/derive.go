package tauruscmp

import (
	"bytes"
	"context"
	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	chaincfg "github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// One exact child below the trusted allocation prefix. Never skip an invalid
// index or accept a prefix supplied by the Agent instead of the local policy.
func approvedIndices(prefix, path wallet.DerivationPath) ([]uint32, error) {
	p, err := prefix.Indices()
	if err != nil {
		return nil, err
	}
	v, err := path.Indices()
	if err != nil || len(v) != len(p)+1 {
		return nil, core.ErrScopeMismatch
	}
	for i, j := range v {
		if j >= wallet.HardenedDerivationBit || i < len(p) && j != p[i] {
			return nil, core.ErrScopeMismatch
		}
	}
	return v, nil
}

// DerivePublic never creates a child private share or contacts a peer.
func DerivePublic(ctx context.Context, s mpc.ConfigScope, blob secret.SecretBytes, expected identity.MessageDigest, prefix, path wallet.DerivationPath) (out [33]byte, err error) {
	indices, err := approvedIndices(prefix, path)
	if err != nil {
		return out, err
	}
	_, err = withConfig(ctx, s, blob, func(c *cmp.Config, info mpc.ConfigInfo) error {
		if expected != info.ConfigID {
			return core.ErrScopeMismatch
		}
		key := hdkeychain.NewExtendedKey(chaincfg.MainNetParams.HDPublicKeyID[:], bytes.Clone(info.RootPublicKey[:]), bytes.Clone(c.ChainKey), make([]byte, 4), 0, 0, false)
		defer func() { key.Zero() }()
		for _, index := range indices {
			if e := ctx.Err(); e != nil {
				return e
			}
			next, e := key.Derive(index)
			if e != nil {
				return core.ErrKeyDerivation
			}
			key.Zero()
			key = next
		}
		pub, e := key.ECPubKey()
		if e != nil {
			return core.ErrKeyDerivation
		}
		copy(out[:], pub.SerializeCompressed())
		return ctx.Err()
	})
	if err != nil {
		return [33]byte{}, err
	}
	return out, nil
}
