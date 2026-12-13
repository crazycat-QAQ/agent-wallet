package tauruscmp

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
)

func compressed(point curve.Point) (out [33]byte, err error) {
	p, ok := point.(*curve.Secp256k1Point)
	if !ok || p.IsIdentity() {
		return out, core.ErrInvalidMessageEncoding
	}
	raw, e := p.MarshalBinary()
	if e != nil || len(raw) != len(out) || (raw[0] != 2 && raw[0] != 3) {
		return out, core.ErrInvalidMessageEncoding
	}
	copy(out[:], raw)
	return out, nil
}

// Convert a verified signature without mutating the upstream R or S. EVM
// signatures permit only recovery parity 0/1; an x >= n needs a different
// recovery ID and cannot be represented in this wire format.
func signatureBytes(sig *ecdsa.Signature, public [33]byte, digest [32]byte) (out [65]byte, err error) {
	if sig == nil || (public[0] != 2 && public[0] != 3) {
		return out, core.ErrSignatureInvalid
	}
	s, ok := sig.S.(*curve.Secp256k1Scalar)
	if !ok || s == nil || s.IsZero() {
		return out, core.ErrSignatureInvalid
	}
	r, e := compressed(sig.R)
	if e != nil {
		return out, core.ErrSignatureInvalid
	}
	group := curve.Secp256k1{}
	x := group.NewScalar()
	if x.UnmarshalBinary(r[1:]) != nil || x.IsZero() {
		return out, core.ErrSignatureInvalid
	}
	pk := group.NewPoint()
	// Taurus point equality normalizes coordinates in place. Verify a copy.
	rp := group.NewPoint()
	canonical := group.NewScalar().Set(s)
	copySig := ecdsa.Signature{R: rp, S: canonical}
	if pk.UnmarshalBinary(public[:]) != nil || rp.UnmarshalBinary(r[:]) != nil || !copySig.Verify(pk, digest[:]) {
		return out, core.ErrSignatureInvalid
	}
	v := r[0] - 2
	if canonical.IsOverHalfOrder() {
		canonical.Negate()
		v ^= 1
	}
	sb, e := canonical.MarshalBinary()
	if e != nil || len(sb) != 32 {
		return out, core.ErrSignatureInvalid
	}
	copy(out[:32], r[1:])
	copy(out[32:64], sb)
	out[64] = v
	return out, nil
}
