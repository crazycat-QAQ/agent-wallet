// Package identity implements strict Ed25519 identity key parsing and typed
// message signatures. It does not create identities, persist keys or authorize.
package identity

import (
	"bytes"
	"sync"

	"filippo.io/edwards25519"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Only the mathematical property of the exact public point is reusable.
// Policy, credential generation, signatures and expiration are checked by their callers.
var checkedPoints struct {
	sync.RWMutex
	slots [64]identitymodel.IdentityPublicKey
}

func validatePublicKey(key identitymodel.IdentityPublicKey) error {
	if key == (identitymodel.IdentityPublicKey{}) {
		return domaincore.ErrInvalidIdentityPublicKey
	}
	index := key[0] % uint8(len(checkedPoints.slots))
	checkedPoints.RLock()
	hit := checkedPoints.slots[index] == key
	checkedPoints.RUnlock()
	if hit {
		return nil
	}
	if err := checkPoint(key); err != nil {
		return err
	}
	checkedPoints.Lock()
	checkedPoints.slots[index] = key
	checkedPoints.Unlock()
	return nil
}

// Public point arithmetic only; secret operations remain crypto/ed25519.
// SetBytes intentionally accepts noncanonical encodings, so require its Bytes
// round-trip to match. The projection [8^-1 mod L]([8]P) equals P precisely when
// P has no torsion component. Reject identity separately. Do not normalize a
// supplied alias into another credential's public key.
func checkPoint(key identitymodel.IdentityPublicKey) error {
	p, err := new(edwards25519.Point).SetBytes(key[:])
	if err != nil || !bytes.Equal(p.Bytes(), key[:]) {
		return domaincore.ErrInvalidIdentityPublicKey
	}
	identity := edwards25519.NewIdentityPoint()
	if p.Equal(identity) == 1 {
		return domaincore.ErrInvalidIdentityPublicKey
	}
	var eightBytes [32]byte
	eightBytes[0] = 8
	eight, err := new(edwards25519.Scalar).SetCanonicalBytes(eightBytes[:])
	if err != nil {
		return domaincore.ErrIdentityOperationFailed
	}
	inverseEight := new(edwards25519.Scalar).Invert(eight)
	cofactored := new(edwards25519.Point).MultByCofactor(p)
	projected := new(edwards25519.Point).ScalarMult(inverseEight, cofactored)
	if projected.Equal(p) != 1 {
		return domaincore.ErrInvalidIdentityPublicKey
	}
	return nil
}

func keyID(key identitymodel.IdentityPublicKey) identitymodel.SigningKeyID {
	return identitymodel.IdentityKeyID(key)
}
