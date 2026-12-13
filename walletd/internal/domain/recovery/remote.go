package recovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"net/url"
	"time"
)

// Namespace is the source, including on a replacement device downloading an old package.
type Namespace struct {
	Server      core.InstanceID
	Environment string
	Source      core.InstanceID
	Role        core.NodeRole
	Wallet      core.WalletID
	KeyRef      string
}

func (n Namespace) Valid() bool {
	return n.Server.Valid() && n.Source.Valid() && n.Server != n.Source && n.Role.Valid() && n.Wallet.Valid() && core.ValidToken(n.Environment, core.MaxEnvironmentBytes) && core.ValidToken(n.KeyRef, core.MaxIdentifierBytes)
}

type Object struct {
	Namespace                 `json:"Namespace"`
	Generation, Task, Package string
}

func (o Object) Valid() bool {
	return o.Namespace.Valid() && core.ValidToken(o.Generation, 128) && core.ValidToken(o.Task, 128) && ValidID(o.Package)
}
func (o Object) Matches(p Envelope) bool {
	if !o.Valid() || p.Validate() != nil || p.ID() != o.Package || p.Identity.Environment() != o.Environment || p.Identity.Wallet() != (core.WalletRef{InstanceID: o.Source, WalletID: o.Wallet}) {
		return false
	}
	if p.Identity.Kind == MPC {
		i := p.Identity.MPC
		return i.KeyRef == o.KeyRef && i.Role == o.Role && hex.EncodeToString(i.Config[:]) == o.Generation && i.Session == o.Task
	}
	return o.Role == core.RoleLocal && o.Generation == "hd-v1" && o.KeyRef == p.Identity.HD.Binding.KeyRef
}

type Registration struct {
	Namespace `json:"Namespace"`
	Device    identity.DeviceIdentity
	Version   uint64
	Revoked   bool
}

func DeviceValid(d identity.DeviceIdentity) bool {
	return d.InstanceID.Valid() && d.NodeRole.IsInstanceRole() && d.PublicKey != (identity.IdentityPublicKey{}) && d.KeyID == identity.IdentityKeyID(d.PublicKey) && core.ValidToken(d.DeviceID(), 128) && d.CredentialVersion > 0 && uint64(d.CredentialVersion) <= core.MaxVersion && core.ValidToken(d.Environment, core.MaxEnvironmentBytes)
}
func (g Registration) Valid() bool {
	return g.Namespace.Valid() && g.Version > 0 && g.Version <= core.MaxVersion && DeviceValid(g.Device) && g.Device.InstanceID == g.Source && g.Device.NodeRole == g.Role && g.Device.Environment == g.Environment
}

type Ticket struct {
	Object    `json:"Object"`
	Recipient identity.DeviceIdentity
	Recovery  core.OperationID
}

func (t Ticket) Valid() bool {
	return t.Object.Valid() && t.Recovery.Valid() && DeviceValid(t.Recipient) && t.Recipient.NodeRole == t.Role && t.Recipient.Environment == t.Environment && t.Recipient.InstanceID != t.Source && t.Recipient.InstanceID != t.Server
}

type Access struct {
	Object       `json:"Object"`
	Action       string
	GrantVersion uint64
	Nonce        string
	TicketHash   identity.MessageDigest
}

func (a Access) Valid() bool {
	return a.Object.Valid() && ValidID(a.Nonce) && ((a.Action == "fetch" && a.GrantVersion == 0 && a.TicketHash != (identity.MessageDigest{})) || ((a.Action == "get" || a.Action == "put") && a.GrantVersion > 0 && a.TicketHash == (identity.MessageDigest{})))
}

type Permit struct {
	Ticket Ticket
	Proof  identity.SignedOwnerCommand
}
type Register struct {
	Grant Registration
	Proof identity.SignedOwnerCommand
}
type Request struct {
	Access  Access
	Proof   identity.SignedPeerEnvelope
	Package *Envelope `json:",omitempty"`
	Permit  *Permit   `json:",omitempty"`
}
type Receipt struct {
	Object       Object
	GrantVersion uint64
	Writer       identity.DeviceIdentity
	StoredAt     identity.MessageTime
	Proof        identity.SignedPeerEnvelope
}
type Response struct {
	Receipt Receipt
	Package *Envelope `json:",omitempty"`
}

// The v1 wire digest covers fixed ordered structs of strings, integers, bools
// and fixed byte arrays. No maps, optional interfaces or application JSON enter it.
func wireDigest(domain string, v any) identity.MessageDigest {
	b, e := json.Marshal(v)
	if e != nil {
		panic("invalid backup wire type")
	}
	return sha256.Sum256(append([]byte("walletd/backup/"+domain+"/v1\x00"), b...))
}
func (g Registration) Digest() identity.MessageDigest { return wireDigest("registration", g) }
func (t Ticket) Digest() identity.MessageDigest       { return wireDigest("ticket", t) }
func (a Access) Digest() identity.MessageDigest       { return wireDigest("request", a) }
func (o Object) Slot() string {
	o.Package = ""
	d := wireDigest("slot", o)
	return hex.EncodeToString(d[:])
}
func (n Namespace) ID() string { d := wireDigest("namespace", n); return hex.EncodeToString(d[:]) }
func (r Receipt) Digest() identity.MessageDigest {
	r.Proof = identity.SignedPeerEnvelope{}
	return wireDigest("stored", r)
}
func Message(d identity.DeviceIdentity, target core.InstanceID, w core.WalletID, kind string, hash identity.MessageDigest, nonce string, at identity.MessageTime) identity.PeerEnvelope {
	return identity.PeerEnvelope{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainPeerEnvelope, Environment: d.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: target, WalletID: w}, Algorithm: identity.AlgorithmEd25519, KeyID: d.KeyID, CredentialVersion: d.CredentialVersion, BodyType: identity.BodyType(kind), BodyHash: hash}, SenderInstanceID: d.InstanceID, SenderDeviceID: d.DeviceID(), SenderRole: d.NodeRole, Replay: identity.SessionReplay{MessageID: nonce, SessionID: nonce, Sequence: 1, IssuedAt: at, Expiry: at + identity.MessageTime((2 * time.Minute).Milliseconds())}, Request: identity.RequestBinding{RequestID: nonce, IdempotencyKey: nonce}}
}
func (r Receipt) Message(server identity.DeviceIdentity) identity.PeerEnvelope {
	return Message(server, r.Object.Source, r.Object.Wallet, "backup.receipt.v1", r.Digest(), r.Object.Slot(), r.StoredAt)
}

// Endpoint is installer-supplied public trust material. Its digest is what
// the Owner signs in a wallet task, so remapping a URL, key or required local
// copy cannot silently change an existing task.
type Endpoint struct {
	URL               string
	CertificateSHA256 string
	Service           identity.DeviceIdentity
	GrantVersion      uint64
	LocalAlso         bool
}

func (e Endpoint) ID() string { h := wireDigest("endpoint", e); return hex.EncodeToString(h[:]) }

// Placement accompanies the package inventory. Receipt is issued by S;
// the caller records it only after actual restoration at each required destination.
type Placement struct {
	Profile      string
	Local        bool
	Receipt      Receipt
	Verifier     identity.DeviceIdentity
	VerifiedAt   identity.MessageTime
	Verification identity.SignedPeerEnvelope
}

func (p Placement) Valid(id string, i Identity) bool {
	if p == (Placement{}) {
		return true
	}
	o := p.Receipt.Object
	if i.Kind == MPC {
		if o.Role != i.MPC.Role || o.KeyRef != i.MPC.KeyRef || o.Task != i.MPC.Session || o.Generation != hex.EncodeToString(i.MPC.Config[:]) {
			return false
		}
	} else if o.Role != core.RoleLocal || o.KeyRef != i.HD.Binding.KeyRef || o.Generation != "hd-v1" {
		return false
	}
	return ValidID(p.Profile) && o.Valid() && o.Package == id && o.Source == i.Wallet().InstanceID && o.Wallet == i.Wallet().WalletID && o.Environment == i.Environment() && DeviceValid(p.Verifier) && p.Verifier.InstanceID == o.Source && p.Verifier.NodeRole == o.Role && p.Verifier.Environment == o.Environment && p.Receipt.Proof.Validate() == nil && p.Verification.Validate() == nil && p.Verification.Message == p.VerificationMessage()
}
func (p Placement) Commitment() identity.MessageDigest {
	if p == (Placement{}) {
		return identity.MessageDigest{}
	}
	return wireDigest("placement", p)
}

func (e Endpoint) Valid() bool {
	u, x := url.Parse(e.URL)
	return x == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" && u.RawQuery == "" && u.Path == "" && ValidID(e.CertificateSHA256) && DeviceValid(e.Service) && e.Service.NodeRole == core.RoleBackup && e.GrantVersion > 0
}

func (p Placement) VerificationMessage() identity.PeerEnvelope {
	unsigned := p
	unsigned.Verification = identity.SignedPeerEnvelope{}
	return Message(p.Verifier, p.Receipt.Object.Server, p.Receipt.Object.Wallet, "backup.readback.v1", wireDigest("verified-locations", unsigned), p.Receipt.Object.Slot(), p.VerifiedAt)
}
