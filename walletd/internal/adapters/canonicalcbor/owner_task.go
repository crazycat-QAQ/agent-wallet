package canonicalcbor

import (
	"bytes"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
)

type nodeDeliveryWire struct {
	_          struct{} `cbor:",toarray"`
	Version    uint32
	Recipient  []byte
	Provider   string
	KeyRef     string
	CipherHash []byte
}
type ownerTaskWire struct {
	Domain        string             `cbor:"1,keyasint"`
	ID            string             `cbor:"2,keyasint"`
	Kind          string             `cbor:"3,keyasint"`
	EstablishPair bool               `cbor:"4,keyasint"`
	RetryOpening  bool               `cbor:"5,keyasint"`
	Pair          []byte             `cbor:"6,keyasint"`
	Wallet        []byte             `cbor:"7,keyasint"`
	Issued        uint64             `cbor:"8,keyasint"`
	Expires       uint64             `cbor:"9,keyasint"`
	Protection    []byte             `cbor:"10,keyasint,omitempty"`
	Deliveries    []nodeDeliveryWire `cbor:"11,keyasint,omitempty"`
	Destinations  []string           `cbor:"12,keyasint,omitempty"`
}

func (c *PairingCodec) EncodeOwnerTask(t model.OwnerTask) ([]byte, error) {
	if t.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	ah, e := c.HashPairingAuthorization(t.Pair)
	if e != nil {
		return nil, e
	}
	bh, e := c.HashInstanceBinding(model.InstancePeerBinding{Environment: t.Pair.Environment, PairingID: t.Pair.PairingID, Devices: t.Pair.Devices, AuthorizationHash: ah, Version: 1})
	if e != nil || bh != t.Wallet.InstanceBindingHash {
		return nil, core.ErrScopeMismatch
	}
	pair, e := c.EncodePairingAuthorization(t.Pair)
	if e != nil {
		return nil, e
	}
	wallet, e := c.EncodeWalletBinding(t.Wallet)
	if e != nil {
		return nil, e
	}
	var protection []byte
	if t.Protection != (model.TaskProtection{}) {
		for _, v := range []model.ProtectionCommitment{t.Protection.Local, t.Protection.Policy} {
			protection = append(protection, v.RecoveryID[:]...)
			protection = append(protection, v.InputMAC[:]...)
		}
	}
	var deliveries []nodeDeliveryWire
	if t.Sealed() {
		for _, v := range []model.NodeDelivery{t.Deliveries.Local, t.Deliveries.Policy} {
			deliveries = append(deliveries, nodeDeliveryWire{Version: v.Recipient.Version, Recipient: v.Recipient.KeyID[:], Provider: v.Backup.Provider, KeyRef: v.Backup.KeyRef, CipherHash: v.CipherHash[:]})
		}
	}
	var dest []string
	if t.Destinations != (core.BackupDestinations{}) {
		dest = []string{t.Destinations.Local, t.Destinations.Policy}
	}
	return c.m.enc.Marshal(ownerTaskWire{t.Domain(), string(t.ID), string(t.Kind), t.EstablishPair, t.RetryOpening, pair, wallet, uint64(t.IssuedAt), uint64(t.ExpiresAt), protection, deliveries, dest})
}
func (c *PairingCodec) DecodeOwnerTask(raw []byte) (model.OwnerTask, error) {
	var d ownerTaskWire
	if c.m.validateBounded(raw, MaxPairingEncodedBytes) != nil || c.m.dec.Unmarshal(raw, &d) != nil || (d.Domain != model.TaskDomain && d.Domain != model.ProtectedTaskDomain && d.Domain != model.SealedTaskDomain) {
		return model.OwnerTask{}, core.ErrInvalidMessageEncoding
	}
	pair, e := c.DecodePairingAuthorization(d.Pair)
	if e != nil {
		return model.OwnerTask{}, e
	}
	wallet, e := c.DecodeWalletBinding(d.Wallet)
	if e != nil {
		return model.OwnerTask{}, e
	}
	t := model.OwnerTask{ID: core.OperationID(d.ID), Kind: model.TaskKind(d.Kind), EstablishPair: d.EstablishPair, RetryOpening: d.RetryOpening, Pair: pair, Wallet: wallet, IssuedAt: identity.MessageTime(d.Issued), ExpiresAt: identity.MessageTime(d.Expires)}
	if len(d.Destinations) != 0 {
		if len(d.Destinations) != 2 {
			return model.OwnerTask{}, core.ErrInvalidMessageEncoding
		}
		t.Destinations = core.BackupDestinations{Local: d.Destinations[0], Policy: d.Destinations[1]}
	}
	if d.Domain == model.ProtectedTaskDomain {
		if len(d.Protection) != 128 {
			return model.OwnerTask{}, core.ErrInvalidMessageEncoding
		}
		t.Protection = model.TaskProtection{Local: model.ProtectionCommitment{RecoveryID: identity.MessageDigest(d.Protection[:32]), InputMAC: identity.MessageDigest(d.Protection[32:64])}, Policy: model.ProtectionCommitment{RecoveryID: identity.MessageDigest(d.Protection[64:96]), InputMAC: identity.MessageDigest(d.Protection[96:])}}
	}
	if d.Domain == model.SealedTaskDomain {
		if len(d.Deliveries) != 2 {
			return model.OwnerTask{}, core.ErrInvalidMessageEncoding
		}
		for i, dest := range []*model.NodeDelivery{&t.Deliveries.Local, &t.Deliveries.Policy} {
			v := d.Deliveries[i]
			if len(v.Recipient) != 32 || len(v.CipherHash) != 32 {
				return model.OwnerTask{}, core.ErrInvalidMessageEncoding
			}
			*dest = model.NodeDelivery{Recipient: model.RecipientRef{Version: v.Version, KeyID: identity.MessageDigest(v.Recipient)}, Backup: model.BackupProtection{Provider: v.Provider, KeyRef: v.KeyRef}, CipherHash: identity.MessageDigest(v.CipherHash)}
		}
	}
	want, e := c.EncodeOwnerTask(t)
	if e != nil || !bytes.Equal(want, raw) {
		return model.OwnerTask{}, core.ErrInvalidMessageEncoding
	}
	return t, nil
}
func (c *PairingCodec) HashOwnerTask(t model.OwnerTask) (identity.MessageDigest, error) {
	b, e := c.EncodeOwnerTask(t)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	return identity.MessageDigest(auditDigest(t.Domain(), b)), nil
}
