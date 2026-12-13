package tauruscmp

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/pool"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

func checkSignParameters(d m.Descriptor, p mpc.SignParameters) ([]uint32, error) {
	v, op := p.Input, d.Scope.Operation
	if v.ValidateMPC() != nil || op.Kind != m.Sign || v.Root.Ref != (core.WalletRef{InstanceID: d.Local.Device.Instance, WalletID: d.Scope.WalletID}) || v.Root.KeyRef != d.Scope.KeyRef ||
		v.ActiveConfigID != op.ActiveConfigID || v.RequestID != op.RequestID || v.PlanHash != op.PlanHash || v.RequestProofHash != op.RequestProofHash || v.AuthorizationReceiptHash != op.AuthorizationReceiptHash || v.AuthorizationKind != op.AuthorizationKind {
		return nil, core.ErrSigningInputMismatch
	}
	return approvedIndices(p.Prefix, v.DerivationPath)
}
func signBinding(p mpc.SignParameters) [32]byte {
	h := sha256.New()
	h.Write(p.Input.SigningDigest[:])
	h.Write(p.PublicKey[:])
	h.Write(p.RootIdentityHash[:])
	for _, v := range []string{p.Input.DerivationPath.String(), p.Input.ChainID, p.Input.ReservationID, p.Prefix.String()} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(v))))
		h.Write([]byte(v))
	}
	return [32]byte(h.Sum(nil))
}

// DeriveBIP32 creates fresh ECDSA shares and chain keys but aliases the root's
// Paillier/ElGamal/RID. Wipe only the new fields; the enclosing borrow owns root.
func signChild(c context.Context, root *cmp.Config, indices []uint32, use func(*cmp.Config) error) error {
	child := root
	wipe := func() {
		if child != root {
			child.ECDSA.Set(root.Group.NewScalar())
			clear(child.ChainKey)
		}
	}
	defer wipe()
	for _, index := range indices {
		if e := c.Err(); e != nil {
			return e
		}
		next, e := child.DeriveBIP32(index)
		if e != nil {
			return core.ErrKeyDerivation
		}
		wipe()
		child = next
	}
	return use(child)
}

func directSign(ctx context.Context, d m.Descriptor, role core.NodeRole, p mpc.SignParameters, source mpc.ConfigSource, wire mpc.MessageIO, gate mpc.BeforeSignatureCapable) (signing.SignatureResult, error) {
	var out signing.SignatureResult
	if role == core.RolePolicy && gate == nil {
		return out, core.ErrAuthorizationDenied
	}
	if wire == nil {
		return out, core.ErrInvalidArgument
	}
	indices, e := checkSignParameters(d, p)
	if e != nil {
		return out, e
	}
	e = withActive(ctx, d, role, p.Input.ActiveConfigID, source, func(c context.Context, s session, root *cmp.Config, info mpc.ConfigInfo) error {
		origin := wallet.CreationPublic{Root: info.RootPublicKey, Chain: info.ChainKeyHash}
		if origin.RootIdentityHash() != p.RootIdentityHash {
			return core.ErrSigningInputMismatch
		}
		return signChild(c, root, indices, func(child *cmp.Config) error {
			public, e := compressed(child.PublicPoint())
			if e != nil || public != p.PublicKey {
				return core.ErrSigningInputMismatch
			}
			s.signingBinding = signBinding(p)
			x, e := startExecution(c, s, func(pl *pool.Pool) protocol.StartFunc {
				return cmp.Sign(child, party.NewIDSlice([]party.ID{s.self, s.other}), p.Input.SigningDigest[:], pl)
			})
			if e != nil {
				return e
			}
			defer x.release()
			if role == core.RolePolicy {
				x.beforeFinalShare = func(call context.Context) error {
					receipt, e := gate(call, d, p.Input)
					if e != nil {
						return e
					}
					return receipt.Validate(d, p.Input, time.Now())
				}
			}
			result, e := x.drive(c, wire)
			if e != nil {
				return e
			}
			sig, ok := result.(*ecdsa.Signature)
			if !ok {
				return core.ErrSignatureInvalid
			}
			raw, e := signatureBytes(sig, public, p.Input.SigningDigest)
			if e != nil {
				return e
			}
			out = signing.SignatureResult{Input: p.Input, Algorithm: signing.AlgorithmECDSASecp256k1, PublicKey: public, Signature: raw}
			return c.Err()
		})
	})
	if e != nil {
		return signing.SignatureResult{}, e
	}
	return out, nil
}
