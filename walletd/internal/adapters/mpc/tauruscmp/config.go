package tauruscmp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"math/big"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/paillier"
	"github.com/taurusgroup/multi-party-sig/pkg/pedersen"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

// Plaintext exists only inside a borrowed SecretBytes or the upstream object.
// The storage layer supplies authenticated WDK encryption and trusted scope.
const maxNativeConfig = 16 << 10

func configPrefix(s mpc.ConfigScope) []byte {
	b := []byte("agent-wallet/taurus-cmp-config\x00")
	b = binary.BigEndian.AppendUint32(b, ConfigEncodingVersion)
	for _, field := range []string{ProtocolID, LibraryCommit, s.Environment, string(s.WalletID), s.KeyRef, string(s.LocalInstance), string(s.PolicyInstance), s.LocalParty, s.PolicyParty, string(s.Role)} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(field)))
		b = append(b, field...)
	}
	return b
}

func inspectNative(s mpc.ConfigScope, c *cmp.Config) (mpc.ConfigInfo, error) {
	var zero mpc.ConfigInfo
	if s.Validate() != nil || c == nil || c.Group != (curve.Secp256k1{}) || c.Threshold != 1 || len(c.Public) != 2 ||
		c.RID.Validate() != nil || c.ChainKey.Validate() != nil {
		return zero, core.ErrScopeMismatch
	}
	alice, bob := coordinate(s.LocalParty), coordinate(s.PolicyParty)
	own := alice
	if s.Role == core.RolePolicy {
		own = bob
	}
	if alice == bob || c.ID != own || c.Public[alice] == nil || c.Public[bob] == nil {
		return zero, core.ErrScopeMismatch
	}
	x, xOK := c.ECDSA.(*curve.Secp256k1Scalar)
	y, yOK := c.ElGamal.(*curve.Secp256k1Scalar)
	if !xOK || !yOK || x == nil || y == nil || x.IsZero() || y.IsZero() || c.Paillier == nil || c.Paillier.PublicKey == nil {
		return zero, core.ErrInvalidMessageEncoding
	}
	for _, participant := range c.Public {
		if _, e := compressed(participant.ECDSA); e != nil {
			return zero, e
		}
		if _, e := compressed(participant.ElGamal); e != nil {
			return zero, e
		}
		if participant.Paillier == nil || participant.Pedersen == nil {
			return zero, core.ErrInvalidMessageEncoding
		}
		n := participant.Paillier.N()
		if paillier.ValidateN(n) != nil || !bytes.Equal(n.Bytes(), participant.Pedersen.N().Bytes()) ||
			pedersen.ValidateParameters(n, participant.Pedersen.S(), participant.Pedersen.T()) != nil {
			return zero, core.ErrInvalidMessageEncoding
		}
	}
	a, b := c.Public[alice].Paillier.N().Big(), c.Public[bob].Paillier.N().Big()
	if new(big.Int).GCD(nil, nil, a, b).Cmp(big.NewInt(1)) != 0 {
		return zero, core.ErrInvalidMessageEncoding
	}
	// Equal ECDSA shares would make this degree-one sharing a constant:
	// either node could sign by itself despite a threshold field of 1.
	if c.Public[alice].ECDSA.Equal(c.Public[bob].ECDSA) {
		return zero, core.ErrScopeMismatch
	}
	self := c.Public[own]
	if !x.ActOnBase().Equal(self.ECDSA) || !y.ActOnBase().Equal(self.ElGamal) || !bytes.Equal(c.Paillier.N().Bytes(), self.Paillier.N().Bytes()) {
		return zero, core.ErrScopeMismatch
	}
	root, e := compressed(c.PublicPoint())
	if e != nil {
		return zero, e
	}
	share, e := compressed(self.ECDSA)
	if e != nil {
		return zero, e
	}
	info := mpc.ConfigInfo{Scope: s, LibraryCommit: LibraryCommit, EncodingVersion: ConfigEncodingVersion, Threshold: 1, RootPublicKey: root, OwnPublicShare: share, ChainKeyHash: sha256.Sum256(c.ChainKey)}
	info.ConfigID, e = commonConfigID(c, info)
	if e != nil {
		return zero, e
	}
	return info, nil
}

// Upstream UnmarshalBinary reconstructs the owner's public row from the secret
// factors/scalars. Check the supplied row, lengths and exact encoding too.
type publicConfigWire struct {
	ID                      string
	ECDSA, ElGamal, N, S, T []byte
}
type nativeConfigWire struct {
	ID                                  string
	Threshold                           int
	ECDSA, ElGamal, P, Q, RID, ChainKey []byte
	Public                              []publicConfigWire
}

func preflightConfig(raw []byte) error {
	if len(raw) == 0 || len(raw) > maxNativeConfig {
		return core.ErrInvalidMessageEncoding
	}
	var w nativeConfigWire
	defer func() {
		clear(w.ECDSA)
		clear(w.ElGamal)
		clear(w.P)
		clear(w.Q)
		clear(w.ChainKey)
		clear(w.RID)
	}()
	if decoder.Unmarshal(raw, &w) != nil || w.Threshold != 1 || len(w.Public) != 2 || len(w.RID) != 32 || len(w.ChainKey) != 32 ||
		len(w.ECDSA) != 32 || len(w.ElGamal) != 32 || len(w.P) != 128 || len(w.Q) != 128 || bytes.Equal(w.P, w.Q) {
		return core.ErrInvalidMessageEncoding
	}
	for _, row := range w.Public {
		if len(row.ID) == 0 || len(row.ID) > 32 || len(row.N) != 256 || len(row.S) == 0 || len(row.S) > 256 || len(row.T) == 0 || len(row.T) > 256 {
			return core.ErrInvalidMessageEncoding
		}
		for _, point := range [][]byte{row.ECDSA, row.ElGamal} {
			if len(point) != 33 || (point[0] != 2 && point[0] != 3) {
				return core.ErrInvalidMessageEncoding
			}
		}
	}
	// ValidatePrime in the pinned decoder tests (p-1)/2; also test p and q
	// themselves before allowing the decoder to construct modular arithmetic.
	for _, rawPrime := range [][]byte{w.P, w.Q} {
		prime := new(big.Int).SetBytes(rawPrime)
		ok := prime.BitLen() == 1024 && prime.ProbablyPrime(32)
		clear(prime.Bits())
		if !ok {
			return core.ErrInvalidMessageEncoding
		}
	}
	return nil
}

func encodeConfig(ctx context.Context, s mpc.ConfigScope, c *cmp.Config) (blob secret.SecretBytes, info mpc.ConfigInfo, err error) {
	if ctx == nil {
		return blob, info, core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return blob, info, e
	}
	defer func() {
		if recover() != nil {
			blob.Destroy()
			blob = secret.SecretBytes{}
			info = mpc.ConfigInfo{}
			err = core.ErrInvalidMessageEncoding
		}
	}()
	info, err = inspectNative(s, c)
	if err != nil {
		return blob, mpc.ConfigInfo{}, err
	}
	native, e := c.MarshalBinary()
	defer clear(native)
	if e != nil || len(native) == 0 || len(native) > maxNativeConfig {
		return blob, mpc.ConfigInfo{}, core.ErrInvalidMessageEncoding
	}
	data := append(configPrefix(s), native...)
	defer clear(data)
	if e = ctx.Err(); e != nil {
		return blob, mpc.ConfigInfo{}, e
	}
	blob, err = secret.NewSecretBytes(data)
	if err != nil {
		return blob, mpc.ConfigInfo{}, err
	}
	restored, e := InspectActiveConfig(ctx, s, blob, info.ConfigID)
	if e != nil || restored != info {
		blob.Destroy()
		if e != nil {
			return secret.SecretBytes{}, mpc.ConfigInfo{}, e
		}
		return secret.SecretBytes{}, mpc.ConfigInfo{}, core.ErrScopeMismatch
	}
	return blob, info, nil
}

func InspectConfig(ctx context.Context, s mpc.ConfigScope, blob secret.SecretBytes) (mpc.ConfigInfo, error) {
	return withConfig(ctx, s, blob, nil)
}
func withConfig(ctx context.Context, s mpc.ConfigScope, blob secret.SecretBytes, use func(*cmp.Config, mpc.ConfigInfo) error) (out mpc.ConfigInfo, err error) {
	if ctx == nil || s.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	prefix := configPrefix(s)
	if blob.Len() <= len(prefix) || blob.Len() > len(prefix)+maxNativeConfig {
		return out, core.ErrInvalidMessageEncoding
	}
	defer func() {
		if recover() != nil {
			out = mpc.ConfigInfo{}
			err = core.ErrInvalidMessageEncoding
		}
	}()
	err = blob.Use(func(data []byte) error {
		raw, ok := bytes.CutPrefix(data, prefix)
		if !ok {
			return core.ErrScopeMismatch
		}
		if e := preflightConfig(raw); e != nil {
			return e
		}
		cfg := cmp.EmptyConfig(curve.Secp256k1{})
		defer clearConfig(cfg)
		if e := cfg.UnmarshalBinary(raw); e != nil {
			return core.ErrInvalidMessageEncoding
		}
		canonical, e := cfg.MarshalBinary()
		defer clear(canonical)
		if e != nil || subtle.ConstantTimeCompare(canonical, raw) != 1 {
			return core.ErrInvalidMessageEncoding
		}
		out, e = inspectNative(s, cfg)
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if use != nil {
			return use(cfg, out)
		}
		return nil
	})
	if err != nil {
		return mpc.ConfigInfo{}, err
	}
	return out, nil
}

// Clear exclusively owned scalar/byte material accessible through public APIs.
// Upstream arithmetic can retain other Go-managed allocations until GC.
func clearConfig(c *cmp.Config) {
	if c == nil {
		return
	}
	zero := (curve.Secp256k1{}).NewScalar()
	if x, ok := c.ECDSA.(*curve.Secp256k1Scalar); ok && x != nil {
		x.Set(zero)
	}
	if y, ok := c.ElGamal.(*curve.Secp256k1Scalar); ok && y != nil {
		y.Set(zero)
	}
	if c.Paillier != nil {
		var blank [256]byte
		if p := c.Paillier.P(); p != nil {
			p.SetBytes(blank[:128])
		}
		if q := c.Paillier.Q(); q != nil {
			q.SetBytes(blank[:128])
		}
		if phi := c.Paillier.Phi(); phi != nil {
			phi.SetBytes(blank[:])
		}
	}
	clear(c.RID)
	clear(c.ChainKey)
	*c = cmp.Config{}
}

// RebindReplacement decodes and re-encodes a verified native sharing for the
// Owner-committed replacement host. CMP coordinates and cryptographic identity
// are preserved; the old prefix can never be used as the new online ciphertext.
func RebindReplacement(c context.Context, old, next mpc.ConfigScope, id [32]byte, plain secret.SecretBytes) (out secret.SecretBytes, err error) {
	check := old
	check.LocalInstance = next.LocalInstance
	if check != next || next.Validate() != nil || old.LocalInstance == next.LocalInstance {
		return out, core.ErrScopeMismatch
	}
	_, err = withConfig(c, old, plain, func(cfg *cmp.Config, info mpc.ConfigInfo) error {
		if info.ConfigID != id {
			return core.ErrScopeMismatch
		}
		var fresh mpc.ConfigInfo
		var e error
		out, fresh, e = encodeConfig(c, next, cfg)
		if e == nil && (fresh.ConfigID != id || fresh.RootPublicKey != info.RootPublicKey || fresh.ChainKeyHash != info.ChainKeyHash) {
			return core.ErrScopeMismatch
		}
		return e
	})
	if err != nil {
		out.Destroy()
		return secret.SecretBytes{}, err
	}
	return
}
