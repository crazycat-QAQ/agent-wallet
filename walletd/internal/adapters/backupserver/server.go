//go:build linux || darwin

// Package backupserver implements the ciphertext-only HTTPS surface of walletd S.
package backupserver

import (
	"context"
	"encoding/json"
	"errors"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/http"
	"time"
)

type Server struct {
	Ready       func(context.Context) error
	ID          core.InstanceID
	Environment string
	Identity    identity.DeviceIdentity
	DB          sqlite.BackupTables
	Files       files.RecoveryStore
	Sign        func(context.Context, identity.PeerEnvelope) (identity.SignedPeerEnvelope, error)
	Verify      protocol.IdentitySignatures
}

func (s *Server) owner(c context.Context, tx storage.TxPorts, n r.Namespace, p identity.SignedOwnerCommand, typ string, digest identity.MessageDigest) error {
	m := p.Message
	if m.MessageID != m.Request.RequestID || m.MessageID != m.Request.IdempotencyKey || m.CommandSequence != 1 || m.PreviousCommandHash != (identity.MessageDigest{}) {
		return core.ErrScopeMismatch
	}
	now := identity.MessageTime(time.Now().UnixMilli())
	if !n.Valid() || n.Server != s.ID || n.Environment != s.Environment || p.Validate() != nil || m.Header.Domain != identity.DomainOwnerCommand || m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: s.ID, WalletID: n.Wallet}) || m.Header.Environment != s.Environment || m.Header.BodyType != identity.BodyType(typ) || m.Header.BodyHash != digest || m.IssuedAt > now || m.Expiry <= now || m.Expiry-m.IssuedAt > 300000 {
		return core.ErrAuthenticationFailed
	}
	owner, e := tx.Identity().GetActiveOwner(c, s.ID)
	if e != nil {
		return e
	}
	if owner.Key.KeyID != m.Header.KeyID || uint64(owner.Ref.CredentialVersion) != uint64(m.Header.CredentialVersion) {
		return core.ErrAuthorizationDenied
	}
	return s.Verify.VerifyOwnerCommand(c, owner.Key.PublicKey, p)
}
func (s *Server) register(c context.Context, g r.Register) error {
	if !g.Grant.Valid() || g.Grant.Device.InstanceID == s.ID {
		return core.ErrScopeMismatch
	}
	if _, e := s.Verify.ParsePublicKey(g.Grant.Device.PublicKey[:]); e != nil {
		return e
	}
	return s.DB.Tx(c, func(tx storage.TxPorts) error {
		if e := s.owner(tx.Context(), tx, g.Grant.Namespace, g.Proof, "backup.register.v1", g.Grant.Digest()); e != nil {
			return e
		}
		err := s.DB.Register(tx, g)
		if errors.Is(err, core.ErrIdempotencyConflict) {
			// A lost acknowledgement can outlive the Owner's short-lived proof.
			// A fresh proof can confirm the exact current grant, never rewrite it.
			current, readErr := s.DB.Writer(tx, g.Grant.Namespace)
			if readErr != nil {
				return readErr
			}
			if current == g.Grant {
				return nil
			}
		}
		return err
	})
}
func (s *Server) authorize(tx storage.TxPorts, q r.Request) (identity.DeviceIdentity, error) {
	var d identity.DeviceIdentity
	c := tx.Context()
	a := q.Access
	if !a.Valid() || a.Server != s.ID || a.Environment != s.Environment || q.Proof.Validate() != nil {
		return d, core.ErrScopeMismatch
	}
	if a.Action == "fetch" {
		p := q.Permit
		if p == nil || !p.Ticket.Valid() || p.Ticket.Object != a.Object || p.Ticket.Digest() != a.TicketHash {
			return d, core.ErrScopeMismatch
		}
		if e := s.owner(c, tx, a.Namespace, p.Proof, "backup.fetch.v1", a.TicketHash); e != nil {
			return d, e
		}
		d = p.Ticket.Recipient
	} else {
		if q.Permit != nil {
			return d, core.ErrInvalidArgument
		}
		reg, e := s.DB.Writer(tx, a.Namespace)
		if e != nil {
			return d, e
		}
		if reg.Revoked || reg.Version != a.GrantVersion {
			return d, core.ErrAuthorizationDenied
		}
		d = reg.Device
	}
	msg := q.Proof.Message
	want := r.Message(d, s.ID, a.Wallet, "backup.access.v1", a.Digest(), a.Nonce, msg.Replay.IssuedAt)
	now := identity.MessageTime(time.Now().UnixMilli())
	if msg != want || msg.Replay.IssuedAt > now || now >= msg.Replay.Expiry {
		return d, core.ErrAuthenticationFailed
	}
	return d, s.Verify.VerifyPeerEnvelope(c, d.PublicKey, q.Proof)
}
func (s *Server) access(c context.Context, q r.Request) (out r.Response, err error) {
	a := q.Access
	put := a.Action == "put"
	if put != (q.Package != nil) || put && !a.Object.Matches(*q.Package) {
		return out, core.ErrScopeMismatch
	}
	var writer identity.DeviceIdentity
	if e := s.DB.Tx(c, func(tx storage.TxPorts) error { var e error; writer, e = s.authorize(tx, q); return e }); e != nil {
		return out, e
	}
	var proposed *r.Receipt
	if put {
		// Resolve conflicts before publishing an orphan file for a reused operation.
		if e := s.DB.Tx(c, func(tx storage.TxPorts) error {
			_, x := s.DB.Object(tx, a.Object, nil)
			if errors.Is(x, core.ErrNotFound) {
				return nil
			}
			return x
		}); e != nil {
			return out, e
		}
		if e := s.Files.Put(c, *q.Package); e != nil {
			return out, e
		}
		receipt := r.Receipt{Object: a.Object, Writer: writer, GrantVersion: a.GrantVersion, StoredAt: identity.MessageTime(time.Now().UnixMilli())}
		var e error
		receipt.Proof, e = s.Sign(storage.PeerAdmission(c), receipt.Message(s.Identity))
		if e != nil {
			return out, e
		}
		proposed = &receipt
	} else {
		// Authenticate and resolve the exact registered object before reading its file.
		if e := s.DB.Tx(c, func(tx storage.TxPorts) error { _, e := s.DB.Object(tx, a.Object, nil); return e }); e != nil {
			return out, e
		}
		p, e := s.Files.Get(c, a.Package)
		if e != nil {
			return out, e
		}
		if !a.Object.Matches(p) {
			return out, core.ErrRecoveryPackageInvalid
		}
		out.Package = &p
	}
	e := s.DB.Tx(c, func(tx storage.TxPorts) error {
		d, e := s.authorize(tx, q)
		if e != nil {
			return e
		}
		out.Receipt, e = s.DB.Object(tx, a.Object, proposed)
		if e != nil {
			return e
		}
		rec := out.Receipt
		if rec.Proof.Message != rec.Message(s.Identity) || s.Verify.VerifyPeerEnvelope(tx.Context(), s.Identity.PublicKey, rec.Proof) != nil {
			return core.ErrStorageFailure
		}
		if !put {
			return s.DB.ReadAudit(tx, a, d.KeyID)
		}
		return nil
	})
	if e != nil {
		return r.Response{}, e
	}
	return out, nil
}
func (s *Server) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if s.Ready == nil || s.Ready(storage.PeerAdmission(q.Context())) != nil {
		http.Error(w, "backup sealed", http.StatusServiceUnavailable)
		return
	}
	if q.Method != "POST" || q.URL.RawQuery != "" || q.Header.Get("Origin") != "" {
		http.NotFound(w, q)
		return
	}
	var value any
	var e error
	switch q.URL.Path {
	case "/v1/backup/register":
		var g r.Register
		g, e = api.DecodeJSON[r.Register](w, q, 16<<10)
		if e == nil {
			e = s.register(q.Context(), g)
		}
		value = struct{ Version uint64 }{g.Grant.Version}
	case "/v1/backup/access":
		var v r.Request
		v, e = api.DecodeJSON[r.Request](w, q, 128<<10)
		if e == nil {
			value, e = s.access(q.Context(), v)
		}
	default:
		http.NotFound(w, q)
		return
	}
	if e != nil {
		status := http.StatusForbidden
		if errors.Is(e, core.ErrIdempotencyConflict) || errors.Is(e, core.ErrVersionConflict) {
			status = http.StatusConflict
		}
		http.Error(w, "backup request rejected", status)
		return
	}
	_ = json.NewEncoder(w).Encode(value)
}
