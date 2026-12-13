package tauruscmp

import (
	"context"
	"crypto/sha256"
	"encoding/binary"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// Hash a common, unambiguous public representation after inspectNative has
// established shape and ownership. Both nodes hash the same two public rows.
func commonConfigID(c *cmp.Config, info mpc.ConfigInfo) (identity.MessageDigest, error) {
	h := sha256.New()
	h.Write([]byte("agent-wallet/cmp-common-config/v1\x00"))
	text := func(s string) { h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(s)))); h.Write([]byte(s)) }
	text(ProtocolID)
	text("secp256k1")
	h.Write([]byte{1, 2}) // threshold, party count
	h.Write(info.RootPublicKey[:])
	h.Write(info.ChainKeyHash[:])
	h.Write(c.RID)
	scope := info.Scope
	parties := [2]string{scope.LocalParty, scope.PolicyParty}
	if parties[0] > parties[1] {
		parties[0], parties[1] = parties[1], parties[0]
	}
	for _, id := range parties {
		role := core.RolePolicy
		if id == scope.LocalParty {
			role = core.RoleLocal
		}
		text(string(role))
		text(id)
		text(string(coordinate(id)))
		public := c.Public[coordinate(id)]
		ecdsa, e := compressed(public.ECDSA)
		if e != nil {
			return identity.MessageDigest{}, e
		}
		elgamal, e := compressed(public.ElGamal)
		if e != nil {
			return identity.MessageDigest{}, e
		}
		h.Write(ecdsa[:])
		h.Write(elgamal[:])
		h.Write(public.Paillier.N().Bytes())
		var sb, tb [256]byte
		h.Write(public.Pedersen.S().FillBytes(sb[:]))
		h.Write(public.Pedersen.T().FillBytes(tb[:]))
	}
	return identity.MessageDigest(h.Sum(nil)), nil
}

// expected must come from the caller's trusted current Config or recovery
// record. Inspection of an unknown candidate alone is never an activation.
func InspectActiveConfig(ctx context.Context, scope mpc.ConfigScope, blob secret.SecretBytes, expected identity.MessageDigest) (mpc.ConfigInfo, error) {
	if expected == (identity.MessageDigest{}) {
		return mpc.ConfigInfo{}, core.ErrScopeMismatch
	}
	info, e := InspectConfig(ctx, scope, blob)
	if e != nil {
		return mpc.ConfigInfo{}, e
	}
	if info.ConfigID != expected {
		return mpc.ConfigInfo{}, core.ErrScopeMismatch
	}
	return info, nil
}
