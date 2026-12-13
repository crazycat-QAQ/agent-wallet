package pairing

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strconv"
)

// Sign one consistent view of the command chain, wallet binding and authoritative
// journals. The fresh Owner query prevents a copied receipt from standing in for
// the live device at a newly configured management address.
func (n *TaskParticipant) endpointCheck(ctx context.Context, q m.Request) (map[string]any, error) {
	d, b := n.s.d, q.Body
	digest, e := d.ManagementCodec.HashManagement(b)
	if e != nil {
		return nil, e
	}
	owner, e := n.managementOwner(ctx, b, q.Proof, string(b.Operation), digest, b.Action, true)
	if e != nil {
		return nil, e
	}
	pin := base.RecipientRef{KeyID: b.PackageHash, Version: d.RecipientVersion}
	l, e := n.lease(ctx)
	if e != nil {
		return nil, e
	}
	recipient, e := d.ResultRecipient(ctx, l, pin)
	if e != nil || base.OwnerRecipientID(recipient) != pin.KeyID {
		return nil, core.ErrScopeMismatch
	}
	h, e := n.device(ctx)
	if e != nil {
		return nil, e
	}
	defer h.Destroy()
	facts := map[string]any{"environment": b.Environment, "instance": b.Instance, "role": d.Role, "wallet": b.Wallet, "recipient": hexDigest(pin.KeyID), "recipient_version": pin.Version}
	var target core.InstanceID
	e = d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c, ref := tx.Context(), b.WalletRef()
		cred, err := d.Authenticate.CurrentOwner(c, tx, owner)
		if err != nil {
			return err
		}
		target = core.InstanceID("owner-" + hexDigest(identity.MessageDigest(cred.Key.KeyID)))
		chain, err := tx.Replay().GetOwnerHead(c, b.Instance)
		if err != nil {
			return err
		}
		if err = auth.ValidateOwnerChain(c, tx, chain, cred); err != nil {
			return err
		}
		if err = tx.AuthorityStateRecoveryGuard().CheckSigning(c, d.Role); err != nil {
			return err
		}
		facts["sequence"], facts["command_hash"] = strconv.FormatUint(uint64(chain.Sequence), 10), hexDigest(chain.CommandHash)
		facts["owner_version"] = strconv.FormatUint(uint64(cred.Ref.CredentialVersion), 10)
		w, err := tx.Wallets().Get(c, ref)
		if err != nil {
			return err
		}
		facts["mode"], facts["wallet_state"] = w.Mode, w.State
		auditHead, err := tx.Audits().Head(c, audit.Chain{Environment: b.Environment, Wallet: ref, Actor: d.Role})
		if err != nil {
			return err
		}
		facts["audit_sequence"], facts["audit_hash"] = strconv.FormatUint(uint64(auditHead.Sequence), 10), hexDigest(identity.MessageDigest(auditHead.Hash))
		if w.Mode == core.WalletMPC2of2 {
			binding, err := tx.Peering().Get(c, b.Instance, p.WalletBinding, string(b.Wallet))
			if err != nil {
				return err
			}
			bindingHash, err := d.PeerCodec.HashPeerRecord(binding.Body)
			if err != nil {
				return err
			}
			_, material, err := tx.MPCConfigs().ActiveSource(c, ref)
			if err != nil {
				return err
			}
			facts["binding"], facts["binding_version"], facts["pair"], facts["config"] = hexDigest(bindingHash), binding.Body.Version, binding.Body.PairingID, hexDigest(material.Config)
		}
		if d.Role == core.RolePolicy || w.Mode == core.WalletLocalHD {
			snapshot, err := verifiedQuota(c, tx, quota.Scope{Wallet: ref, Environment: b.Environment})
			if err != nil {
				return err
			}
			facts["ledger_version"] = strconv.FormatUint(uint64(snapshot.Head.Version), 10)
			entries, err := json.Marshal(snapshot.Entries)
			if err != nil {
				return err
			}
			facts["ledger_hash"] = hexDigest(sha256.Sum256(entries))
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	raw, e := json.Marshal(facts)
	if e != nil {
		return nil, e
	}
	i := h.Identity()
	now := identity.MessageTime(d.Now().UnixMilli())
	msg := identity.PeerEnvelope{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainPeerEnvelope, Environment: b.Environment, Resource: identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: target}, Algorithm: identity.AlgorithmEd25519, KeyID: i.KeyID, CredentialVersion: i.CredentialVersion, BodyType: "wallet.endpoint-check.receipt.v1", BodyHash: sha256.Sum256(append([]byte("agent-wallet/owner-endpoint/v1\x00"), raw...))}, SenderInstanceID: b.Instance, SenderDeviceID: i.DeviceID(), SenderRole: d.Role, Replay: identity.SessionReplay{MessageID: string(b.Operation), SessionID: "endpoint-check", Sequence: 1, IssuedAt: now, Expiry: now + 60000}, Request: identity.RequestBinding{RequestID: string(b.Operation), IdempotencyKey: hexDigest(digest)}}
	signature, e := h.SignPeerEnvelope(ctx, msg)
	if e != nil {
		return nil, e
	}
	wire, e := d.Identity.EncodeSignedPeerEnvelope(signature)
	if e != nil {
		return nil, e
	}
	return map[string]any{"facts": raw, "device_proof": wire}, nil
}
