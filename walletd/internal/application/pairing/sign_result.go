package pairing

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
)

type resultRecipient struct {
	Version uint32
	Public  [32]byte
}

func (r resultRecipient) matches(pin base.RecipientRef) bool {
	return pin.Version != 0 && pin.Version == r.Version && base.OwnerRecipientID(r.Public) == pin.KeyID
}
func sameRecipient(a, b *resultRecipient) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}
func (s *Sessions) signingPin(c context.Context, tx storage.TxPorts, d m.Descriptor) (base.RecipientRef, error) {
	ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: d.Scope.WalletID}
	x, e := tx.DeviceRecovery().Replacement(c, ref)
	if e == nil && x.Confirmed {
		r, e := tx.Peering().Get(c, s.d.Instance, p.RecoveryCompleted, string(x.Intent.Freeze.ID))
		if e != nil {
			return base.RecipientRef{}, e
		}
		var v completionEvidence
		if json.Unmarshal(r.Body.Payload, &v) != nil || v.Recovery != x.Intent.Freeze.ID || d.Local.Device != x.Intent.Binding.Devices.Local {
			return base.RecipientRef{}, core.ErrScopeMismatch
		}
		return v.Recipient, nil
	}
	if e != nil && !errors.Is(e, core.ErrNotFound) {
		return base.RecipientRef{}, e
	}
	id := core.OperationID(d.Scope.Operation.WalletCreationID)
	if d.Scope.Operation.Kind == m.Refresh {
		v, e := tx.Refresh().Get(c, d.Scope.SessionID)
		if e != nil {
			return base.RecipientRef{}, e
		}
		id = v.Creation
	}
	task, e := tx.OwnerTasks().Get(c, s.d.Instance, id)
	if e != nil {
		return base.RecipientRef{}, e
	}
	if task.Task.Wallet.WalletID != d.Scope.WalletID || task.Task.Pair.Devices.Local != d.Local.Device {
		return base.RecipientRef{}, core.ErrScopeMismatch
	}
	return task.Task.Deliveries.Local.Recipient, nil
}
func (n *TaskParticipant) localRecipient(c context.Context, ref job.JobRef) (*resultRecipient, error) {
	var pin base.RecipientRef
	e := n.s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
		d, _, err := tx.MPCConfigs().ActiveSource(tx.Context(), ref.Wallet)
		if err != nil {
			return err
		}
		pin, err = n.s.signingPin(tx.Context(), tx, d.Descriptor)
		return err
	})
	if errors.Is(e, core.ErrNotFound) || e == nil && pin.Version == 0 {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	l, e := n.lease(c)
	if e != nil {
		return nil, e
	}
	if pin.Version != n.s.d.RecipientVersion {
		return nil, core.ErrScopeMismatch
	}
	if n.s.d.ResultRecipient == nil {
		return nil, core.ErrAuthorizationUnavailable
	}
	pub, e := n.s.d.ResultRecipient(c, l, pin)
	if e != nil {
		return nil, e
	}
	return &resultRecipient{pin.Version, pub}, nil
}

type resultScope struct {
	Environment, Pair, Wallet, Key, Request, Session, Config string
	Binding                                                  core.StateVersion
	Plan, Authorization                                      identity.MessageDigest
}

func resultScopeFor(d m.Descriptor, pair string) resultScope {
	v := d.Scope
	o := v.Operation
	return resultScope{v.Environment, pair, string(v.WalletID), v.KeyRef, o.RequestID, v.SessionID, o.ActiveConfigID, v.WalletBindingVersion, o.PlanHash, o.AuthorizationReceiptHash}
}

type delivery struct {
	Scope                       resultScope
	Expected, BoxHash, Exposure identity.MessageDigest
	Box                         []byte `json:",omitempty"`
	Ack                         []byte `json:",omitempty"`
}

func (v delivery) info(r resultRecipient) []byte {
	v.Box = nil
	v.Ack = nil
	v.BoxHash = identity.MessageDigest{}
	b, _ := json.Marshal(struct {
		Record    delivery
		Recipient resultRecipient
	}{v, r})
	return append([]byte("agent-wallet/sign-result-hpke/v1\x00"), b...)
}
func encodeCheckpoint(c signing.SignatureCheckpoint) []byte {
	b := make([]byte, 0, 33+65+32)
	b = append(b, c.PublicKey[:]...)
	b = append(b, c.Signature[:]...)
	return append(b, c.SigningDigest[:]...)
}
func (n *TaskParticipant) keepDelivery(ctx context.Context, d m.Descriptor, c signing.SignatureCheckpoint) error {
	s := n.s
	if s.d.Assemble == nil {
		return core.ErrAuthorizationUnavailable
	}
	var v delivery
	var grant SignAuthorization
	err := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		call := tx.Context()
		plan, g, e := n.signPlan(call, tx, d)
		if e != nil {
			return e
		}
		grant = g
		payload, e := s.d.Assemble(call, plan, c)
		if e != nil {
			return e
		}
		hash, e := payload.ExpectedTxHash().Bytes32()
		if e != nil {
			return e
		}
		receipt, e := n.signReceipt(call, tx, c.RequestID)
		if e != nil {
			return e
		}
		gate, e := tx.Quota().Exposure(call, grant.Entry.Ref)
		if e != nil {
			return e
		}
		if gate.Exposure.Receipt.Request.MPC == nil || gate.Exposure.Receipt.Request.MPC.SessionID != c.SessionID {
			return core.ErrScopeMismatch
		}
		v = delivery{Scope: resultScopeFor(d, receipt.Body.PairingID), Expected: hash, Exposure: identity.MessageDigest(gate.ExposureHash)}
		return nil
	})
	if err != nil {
		return err
	}
	if grant.Recipient != nil {
		if s.d.SealResult == nil {
			return core.ErrAuthorizationUnavailable
		}
		plain := encodeCheckpoint(c)
		defer clear(plain)
		v.Box, err = s.d.SealResult(grant.Recipient.Public, v.info(*grant.Recipient), plain)
		if err != nil {
			return err
		}
		v.BoxHash = sha256.Sum256(v.Box)
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	h, err := n.device(ctx)
	if err != nil {
		return err
	}
	defer h.Destroy()
	head := p.Head{Instance: s.d.Instance, Kind: p.ResultDelivery, ID: c.RequestID}
	signed, err := s.signRecord(ctx, h, head, v.Scope.Pair, "RESULT", data, d.Scope.Operation.AuthorizationReceiptHash, c.RequestID)
	if err != nil {
		return err
	}
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		call := tx.Context()
		if e := s.CheckMPCBinding(call, tx, v.Scope.Pair, d); e != nil {
			return e
		}
		old, e := tx.Peering().Get(call, head.Instance, head.Kind, head.ID)
		if e == nil {
			var prior delivery
			if json.Unmarshal(old.Body.Payload, &prior) != nil || prior.Scope != v.Scope || prior.Expected != v.Expected || prior.Exposure != v.Exposure {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		return tx.Peering().Append(call, head, signed)
	})
}
func (n *TaskParticipant) resultBinding(c context.Context, tx storage.TxPorts, sc resultScope) (m.Descriptor, SignAuthorization, error) {
	s := n.s
	d, g, e := n.rebuiltSign(c, tx, sc.Request)
	if e != nil {
		return d, g, e
	}
	if resultScopeFor(d, sc.Pair) != sc {
		return d, g, core.ErrScopeMismatch
	}
	if e = s.CheckMPCBinding(c, tx, sc.Pair, d); e != nil {
		return d, g, e
	}
	return d, g, nil
}
func (n *TaskParticipant) resultAuthority(c context.Context, tx storage.TxPorts, sc resultScope) (m.Descriptor, SignAuthorization, error) {
	s := n.s
	d, g, e := n.resultBinding(c, tx, sc)
	if e != nil {
		return d, g, e
	}
	if d.Scope.Operation.AuthorizationKind == signing.AuthorizationOwnerRecovery {
		v, e := tx.DeviceRecovery().Cancellation(c, core.WalletRef{InstanceID: s.d.Instance, WalletID: d.Scope.WalletID}, g.Entry.ID)
		if e != nil {
			return d, g, e
		}
		return d, g, n.verifyCancellation(c, tx, v.Batch, v.Proof)
	}
	f, _, e := s.walletPolicy(c, tx, core.WalletRef{InstanceID: s.d.Instance, WalletID: d.Scope.WalletID})
	if e != nil {
		return d, g, e
	}
	if f.Agent.Key != g.Agent.Key || f.Agent.AgentID != g.Agent.AgentID || f.Agent.CredentialVersion != g.Agent.CredentialVersion || f.Agent.BindingVersion != g.Agent.BindingVersion || !slices.Contains(f.Agent.Scopes, string(identity.ActionTransactionSignedPayload)) {
		return d, g, core.ErrAuthorizationDenied
	}
	return d, g, nil
}

// Retain the exact peer attestation even after the transient transport ends.
// Retries use fresh Device challenges; only Scope, Expected and BoxHash
// determine whether two acknowledgements refer to the same delivery.
type signedDeliveryAck struct {
	resultQuery
	Command []byte `json:",omitempty"`
	Proof   []byte
}

type resultQuery struct {
	QuotaOnly         bool   `json:",omitempty"`
	Plan              string `json:",omitempty"`
	Start             uint64 `json:",omitempty"`
	EvidenceOnly      bool   `json:",omitempty"`
	Scope             resultScope
	Expected, BoxHash identity.MessageDigest
}
