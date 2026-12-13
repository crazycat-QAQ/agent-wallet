package keyruntime

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Public output of a trusted local provisioning operation.
type OwnerRecipientPin struct {
	Environment        string            `json:"environment"`
	Role               core.NodeRole     `json:"role"`
	Instance           core.InstanceID   `json:"instance_id"`
	DeviceID           string            `json:"device_id"`
	DevicePublicKey    string            `json:"device_public_key"`
	DeviceVersion      core.StateVersion `json:"device_version"`
	RecipientVersion   uint32            `json:"recipient_version"`
	RecipientPublicKey string            `json:"recipient_public_key"`
	RecipientID        string            `json:"recipient_id"`
}

func (r *KeyRuntime) ProvisionOwnerRecipient(ctx context.Context, l secret.InstanceUnlockLease, version uint32) (OwnerRecipientPin, error) {
	var pin OwnerRecipientPin
	e := r.useOwnerRecipient(ctx, l, version, true, func(c context.Context, d identity.DeviceIdentity, raw secret.SecretBytes) error {
		return raw.Use(func(v []byte) error {
			priv, e := ecdh.X25519().NewPrivateKey(v)
			if e != nil {
				return core.ErrInvalidEnvelope
			}
			pub := priv.PublicKey().Bytes()
			id := pairing.OwnerRecipientID([32]byte(pub))
			pin = OwnerRecipientPin{Environment: d.Environment, Role: d.NodeRole, Instance: d.InstanceID, DeviceID: d.DeviceID(), DevicePublicKey: base64.StdEncoding.EncodeToString(d.PublicKey[:]), DeviceVersion: d.CredentialVersion, RecipientVersion: version, RecipientPublicKey: base64.StdEncoding.EncodeToString(pub), RecipientID: hex.EncodeToString(id[:])}
			return nil
		})
	})
	if e != nil {
		return OwnerRecipientPin{}, e
	}
	return pin, nil
}

// Only local provisioning may create the key. A request opens an existing
// version under the live IDK lease and cannot cause generation or replacement.
func (r *KeyRuntime) useOwnerRecipient(ctx context.Context, l secret.InstanceUnlockLease, version uint32, create bool, use func(context.Context, identity.DeviceIdentity, secret.SecretBytes) error) error {
	if ctx == nil || r == nil || r.identity == nil || l.Validate() != nil || l.InstanceID != r.opts.InstanceID || version == 0 {
		return core.ErrInvalidArgument
	}
	c, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	b, e := r.cache.borrow(c, instanceScope(l.InstanceID), l.Token)
	if e != nil {
		return e
	}
	defer b.release()
	stop := context.AfterFunc(b.Context(), cancel)
	defer stop()
	status, e := r.InspectIdentity(c)
	if e != nil {
		return e
	}
	h, e := r.Instances().Open(c, l.InstanceID, l)
	if e != nil {
		return e
	}
	defer h.Destroy()
	aad := secret.SecretAAD{Secret: secret.SecretKey{Scope: instanceScope(l.InstanceID), Type: secret.SecretInstanceAuthentication, LogicalKey: "owner-x25519-" + strconv.FormatUint(uint64(version), 10)}, Environment: status.Device.Environment, NodeRole: status.Device.NodeRole, DataKeyVersion: h.KeyVersion(), EnvelopeVersion: secret.EnvelopeV1}
	var stored secret.EncryptedSecretEnvelope
	read := func(tx storage.TxPorts) error {
		v, n, e := tx.Secrets().Get(tx.Context(), aad.Secret)
		if e != nil {
			return e
		}
		if n != 1 {
			return core.ErrVersionConflict
		}
		stored = v
		return nil
	}
	e = r.identity.store.WithinTransaction(c, read)
	if create && errors.Is(e, core.ErrNotFound) {
		raw, e := generateDataKey(c, r.instances.entropy)
		if e != nil {
			return e
		}
		defer raw.Destroy()
		blob, e := r.identity.cipher.Encrypt(c, raw, aad, h)
		if e != nil {
			return e
		}
		e = r.identity.store.WithinTransaction(c, func(tx storage.TxPorts) error {
			e := read(tx)
			if e == nil {
				return nil
			}
			if !errors.Is(e, core.ErrNotFound) {
				return e
			}
			n, e := tx.Secrets().Put(tx.Context(), aad.Secret, nil, blob)
			if e != nil {
				return e
			}
			if n != 1 {
				return core.ErrVersionConflict
			}
			return read(tx)
		})
		if e != nil {
			return e
		}
	} else if e != nil {
		return e
	}
	key, e := r.identity.cipher.Decrypt(c, stored, aad, h)
	if e != nil {
		return e
	}
	defer key.Destroy()
	if key.Len() != 32 {
		return core.ErrInvalidEnvelope
	}
	if e = use(c, status.Device, key); e != nil {
		return e
	}
	if e = b.Context().Err(); e != nil {
		return e
	}
	if e = r.checkRoot(c); e != nil {
		return e
	}
	return b.Context().Err()
}
