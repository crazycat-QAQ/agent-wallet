//go:build linux || darwin

package backupserver

import (
	"context"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"time"

	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
)

type Destinations struct {
	files.RecoveryStore
	Profiles []r.Endpoint
	Attest   func(context.Context, r.Placement) (r.Placement, error)
	Sign     SignAccess
	Verify   protocol.IdentitySignatures
}

func (d Destinations) Endpoint(id string) (r.Endpoint, bool) {
	for _, e := range d.Profiles {
		if e.ID() == id {
			return e, true
		}
	}
	return r.Endpoint{}, false
}

func (d Destinations) client(id string) (*Client, error) {
	for _, p := range d.Profiles {
		if p.ID() == id {
			return NewClient(p, d.Sign, d.Verify)
		}
	}
	return nil, core.ErrStorageConfiguration
}
func (d Destinations) Publish(ctx context.Context, profile, task string, p r.Envelope, verify func(r.Envelope) error) (place r.Placement, err error) {
	if p.Validate() != nil || verify == nil {
		return place, core.ErrRecoveryPackageInvalid
	}
	if profile == "" {
		return files.Publish(ctx, d.RecoveryStore, "", task, p, verify)
	}
	c, e := d.client(profile)
	if e != nil {
		return place, e
	}
	if c.endpoint.LocalAlso {
		if _, e = files.Publish(ctx, d.RecoveryStore, "", task, p, verify); e != nil {
			return place, e
		}
	}
	i := p.Identity
	ref := i.Wallet()
	o := r.Object{Namespace: r.Namespace{Server: c.endpoint.Service.InstanceID, Environment: i.Environment(), Wallet: ref.WalletID, Source: ref.InstanceID, Role: core.RoleLocal, KeyRef: i.HD.Binding.KeyRef}, Task: task, Package: p.ID(), Generation: "hd-v1"}
	if i.Kind == r.MPC {
		o.Role = i.MPC.Role
		o.KeyRef = i.MPC.KeyRef
		o.Generation = hex.EncodeToString(i.MPC.Config[:])
		o.Task = i.MPC.Session
	}
	up, e := c.Access(ctx, "put", o, &p, nil)
	if e != nil {
		return place, e
	}
	down, e := c.Access(ctx, "get", o, nil, nil)
	if e != nil {
		return place, e
	}
	if down.Receipt != up.Receipt || down.Package.Identity != i {
		return place, core.ErrScopeMismatch
	}
	if e = verify(*down.Package); e != nil {
		return place, e
	}
	if d.Attest == nil {
		return place, core.ErrAuthorizationUnavailable
	}
	return d.Attest(ctx, r.Placement{Profile: profile, Local: c.endpoint.LocalAlso, Receipt: up.Receipt, VerifiedAt: identity.MessageTime(time.Now().UnixMilli())})
}
func (d Destinations) Read(ctx context.Context, m r.Metadata) (r.Envelope, error) {
	if m.Validate() != nil {
		return r.Envelope{}, core.ErrScopeMismatch
	}
	p := m.Placement
	if p.Profile == "" {
		return d.Get(ctx, m.ID)
	}
	c, e := d.client(p.Profile)
	if e != nil {
		return r.Envelope{}, e
	}
	if d.Verify.VerifyPeerEnvelope(ctx, p.Verifier.PublicKey, p.Verification) != nil {
		return r.Envelope{}, core.ErrAuthenticationFailed
	}
	if p.Local != c.endpoint.LocalAlso {
		return r.Envelope{}, core.ErrScopeMismatch
	}
	if p.Local {
		l, x := d.Get(ctx, m.ID)
		if x != nil {
			return r.Envelope{}, x
		}
		if l.Identity != m.Identity {
			return r.Envelope{}, core.ErrScopeMismatch
		}
	}
	down, e := c.Access(ctx, "get", p.Receipt.Object, nil, nil)
	if e != nil {
		return r.Envelope{}, e
	}
	if down.Receipt != p.Receipt || down.Package.Identity != m.Identity {
		return r.Envelope{}, core.ErrScopeMismatch
	}
	return *down.Package, nil
}
func (d Destinations) Fetch(ctx context.Context, id string, t r.Permit) (r.Envelope, error) {
	c, e := d.client(id)
	if e != nil {
		return r.Envelope{}, e
	}
	res, e := c.Access(ctx, "fetch", t.Ticket.Object, nil, &t)
	if e != nil {
		return r.Envelope{}, e
	}
	return *res.Package, nil
}

func (d Destinations) InspectLocations(c context.Context, m r.Metadata) map[string]error {
	out := map[string]error{}
	place := m.Placement
	if place.Profile == "" || place.Local {
		disk, e := d.Get(c, m.ID)
		if e == nil && (disk.Validate() != nil || disk.ID() != m.ID || disk.Identity != m.Identity) {
			e = core.ErrRecoveryPackageInvalid
		}
		out["local"] = e
	}
	if place.Profile != "" {
		client, e := d.client(place.Profile)
		if e == nil {
			if place.Local != client.endpoint.LocalAlso || !place.Valid(m.ID, m.Identity) || d.Verify.VerifyPeerEnvelope(c, place.Verifier.PublicKey, place.Verification) != nil {
				e = core.ErrRecoveryPackageInvalid
			} else {
				var reply r.Response
				reply, e = client.Access(c, "get", place.Receipt.Object, nil, nil)
				if e == nil && (reply.Receipt != place.Receipt || reply.Package.Identity != m.Identity) {
					e = core.ErrRecoveryPackageInvalid
				}
			}
		}
		out[place.Profile] = e
	}
	return out
}
