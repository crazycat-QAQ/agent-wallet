// Package peertls implements private pinned TLS identities with standard Go
// X509/TLS. TLS seeds are independent of Device seeds and encrypted under IDK.
package peertls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"
	"log/slog"
	"math/big"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"
)

var attestationOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}

type extension struct{ Statement, Proof []byte }
type Dependencies struct {
	Store      storage.UnitOfWork
	Keys       keys.InstanceKeyService
	Devices    keys.DeviceKeyService
	Cipher     cryptoport.EnvelopeCipher
	Codec      protocol.PeeringCodec
	Pairs      protocol.PairingCodec
	Identity   protocol.CanonicalCodec
	Signatures protocol.IdentitySignatures
	Entropy    cryptoport.EntropySource
	Now        func() time.Time
}
type Materials struct{ d Dependencies }

var _ peerport.Materials = (*Materials)(nil)

func New(d Dependencies) (*Materials, error) {
	if d.Store == nil || d.Keys == nil || d.Devices == nil || d.Cipher == nil || d.Codec == nil || d.Pairs == nil || d.Identity == nil || d.Signatures == nil || d.Entropy == nil || d.Now == nil {
		return nil, core.ErrInvalidArgument
	}
	return &Materials{d}, nil
}
func (c *Materials) Create(ctx context.Context, lease secret.InstanceUnlockLease, a pairing.Authorization, own identity.DeviceIdentity, proof identity.SignedOwnerCommand, version uint64) (out model.Certificate, envelope secret.EncryptedSecretEnvelope, err error) {
	if c == nil || ctx == nil || a.Validate() != nil || version == 0 || version > core.MaxVersion {
		return out, envelope, core.ErrInvalidArgument
	}
	var seedBytes [32]byte
	n, e := c.d.Entropy.Read(seedBytes[:])
	if e != nil || n != 32 || seedBytes == [32]byte{} {
		clear(seedBytes[:])
		return out, envelope, core.ErrEntropyFailure
	}
	seed, e := secret.NewSecretBytes(seedBytes[:])
	clear(seedBytes[:])
	if e != nil {
		return out, envelope, e
	}
	defer func() { seed.Destroy(); <-seed.Cleared() }()
	var private ed25519.PrivateKey
	e = seed.Use(func(b []byte) error { private = ed25519.NewKeyFromSeed(b); return nil })
	if e != nil {
		return out, envelope, e
	}
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	spki, e := x509.MarshalPKIXPublicKey(public)
	if e != nil {
		return out, envelope, core.ErrIdentityOperationFailed
	}
	var serialRaw [16]byte
	n, e = c.d.Entropy.Read(serialRaw[:])
	if e != nil || n != 16 || serialRaw == [16]byte{} {
		return out, envelope, core.ErrEntropyFailure
	}
	serial := new(big.Int).SetBytes(serialRaw[:])
	now := c.d.Now().UTC().Truncate(time.Second)
	ah, e := c.d.Pairs.HashPairingAuthorization(a)
	if e != nil {
		return out, envelope, e
	}
	s := model.CertificateStatement{Environment: a.Environment, PairingID: a.PairingID, Devices: a.Devices, Issuer: own.InstanceID, AuthorizationHash: ah, SPKIHash: identity.MessageDigest(sha256.Sum256(spki)), Serial: serial.Text(16), Version: core.StateVersion(version), NotBefore: identity.MessageTime(now.UnixMilli()), NotAfter: identity.MessageTime(now.Add(24 * time.Hour).UnixMilli())}
	if s.Validate() != nil {
		return out, envelope, core.ErrInvalidArgument
	}
	h, e := c.d.Devices.Open(ctx, lease)
	if e != nil {
		return out, envelope, e
	}
	defer h.Destroy()
	i := h.Identity()
	if i.InstanceID != own.InstanceID || i.KeyID != own.KeyID || i.CredentialVersion != own.CredentialVersion {
		return out, envelope, core.ErrInvalidLease
	}
	target := a.Devices.Policy.Instance
	if own.NodeRole == core.RolePolicy {
		target = a.Devices.Local.Instance
	}
	bh, e := c.d.Codec.HashCertificateStatement(s)
	if e != nil {
		return out, envelope, e
	}
	msg := identity.PeerEnvelope{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainPeerEnvelope, Environment: a.Environment, Resource: identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: target}, Algorithm: identity.AlgorithmEd25519, KeyID: i.KeyID, CredentialVersion: i.CredentialVersion, BodyType: model.CertificateBodyType, BodyHash: bh}, SenderInstanceID: i.InstanceID, SenderDeviceID: i.DeviceID(), SenderRole: i.NodeRole, Replay: identity.SessionReplay{MessageID: "cert-" + s.Serial, SessionID: "certificate-" + a.PairingID, Sequence: version, IssuedAt: s.NotBefore, Expiry: s.NotBefore + 15*60*1000}, Request: identity.RequestBinding{RequestID: proof.Message.Request.RequestID, IdempotencyKey: "certificate-" + s.Serial}}
	dp, e := h.SignPeerEnvelope(ctx, msg)
	if e != nil {
		return out, envelope, e
	}
	statement, e := c.d.Codec.EncodeCertificateStatement(s)
	if e != nil {
		return out, envelope, e
	}
	proofRaw, e := c.d.Identity.EncodeSignedPeerEnvelope(dp)
	if e != nil {
		return out, envelope, e
	}
	ext, e := asn1.Marshal(extension{statement, proofRaw})
	if e != nil {
		return out, envelope, core.ErrInvalidMessageEncoding
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: string(own.InstanceID)}, NotBefore: now, NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, URIs: []*url.URL{{Scheme: "urn", Opaque: "agent-wallet:pairing:" + a.PairingID}}, ExtraExtensions: []pkix.Extension{{Id: attestationOID, Value: ext}}}
	der, e := x509.CreateCertificate(c.d.Entropy, template, template, public, private)
	if e != nil {
		return out, envelope, core.ErrIdentityOperationFailed
	}
	key := secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeInstance, InstanceID: own.InstanceID}, Type: secret.SecretMTLS, LogicalKey: "peer-tls-" + a.PairingID + "-" + strconv.FormatUint(version, 10)}
	instance, e := c.d.Keys.Open(ctx, own.InstanceID, lease)
	if e != nil {
		return out, envelope, e
	}
	defer instance.Destroy()
	aad := secret.SecretAAD{Secret: key, Environment: own.Environment, NodeRole: own.NodeRole, DataKeyVersion: instance.KeyVersion(), EnvelopeVersion: secret.EnvelopeV1}
	envelope, e = c.d.Cipher.Encrypt(ctx, seed, aad, instance)
	if e != nil {
		return out, secret.EncryptedSecretEnvelope{}, e
	}
	out = model.Certificate{Statement: s, DER: der, DeviceProof: dp, Secret: key, DataKeyVersion: instance.KeyVersion()}
	return out, envelope, nil
}
func (c *Materials) parse(ctx context.Context, der []byte) (model.CertificateStatement, *x509.Certificate, error) {
	bad := func() (model.CertificateStatement, *x509.Certificate, error) {
		return model.CertificateStatement{}, nil, core.ErrAuthenticationFailed
	}
	if ctx == nil || ctx.Err() != nil || len(der) < 64 || len(der) > 16384 {
		return bad()
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil || leaf.IsCA || leaf.PublicKeyAlgorithm != x509.Ed25519 || leaf.SignatureAlgorithm != x509.PureEd25519 || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.UnhandledCriticalExtensions) != 0 || !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return bad()
	}
	if leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return bad()
	}
	var ext extension
	found := false
	for _, v := range leaf.Extensions {
		if v.Id.Equal(attestationOID) {
			if found {
				return bad()
			}
			rest, e := asn1.Unmarshal(v.Value, &ext)
			if e != nil || len(rest) != 0 {
				return bad()
			}
			found = true
		}
	}
	if !found {
		return bad()
	}
	s, e := c.d.Codec.DecodeCertificateStatement(ext.Statement)
	if e != nil {
		return bad()
	}
	dp, e := c.d.Identity.DecodeSignedPeerEnvelope(ext.Proof)
	if e != nil {
		return bad()
	}
	issuer := s.Devices.Local
	target := s.Devices.Policy
	if s.Issuer == s.Devices.Policy.Instance {
		issuer, target = target, issuer
	}
	if s.SPKIHash != identity.MessageDigest(sha256.Sum256(leaf.RawSubjectPublicKeyInfo)) || s.Serial != leaf.SerialNumber.Text(16) || leaf.NotBefore.UnixMilli() != int64(s.NotBefore) || leaf.NotAfter.UnixMilli() != int64(s.NotAfter) || leaf.Subject.CommonName != string(s.Issuer) || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "urn:agent-wallet:pairing:"+s.PairingID {
		return bad()
	}
	client, server := false, false
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			client = true
		}
		if u == x509.ExtKeyUsageServerAuth {
			server = true
		}
	}
	if !client || !server {
		return bad()
	}
	h := dp.Message.Header
	bh, e := c.d.Codec.HashCertificateStatement(s)
	if e != nil || h.BodyType != model.CertificateBodyType || h.BodyHash != bh || h.Environment != s.Environment || h.Resource != (identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: target.Instance}) || h.KeyID != issuer.Key.KeyID || uint64(h.CredentialVersion) != uint64(issuer.CredentialVersion) || dp.Message.SenderInstanceID != s.Issuer || dp.Message.SenderDeviceID != issuer.DeviceID || dp.Message.SenderRole != issuer.Role || dp.Message.Replay.Sequence != uint64(s.Version) || dp.Message.Replay.IssuedAt != s.NotBefore {
		return bad()
	}
	if c.d.Signatures.VerifyPeerEnvelope(ctx, issuer.Key.PublicKey, dp) != nil {
		return bad()
	}
	now := c.d.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return bad()
	}
	return s, leaf, nil
}
func (c *Materials) Verify(ctx context.Context, der []byte, a pairing.Authorization, local identity.DeviceIdentity) (model.CertificateStatement, error) {
	s, _, e := c.parse(ctx, der)
	if e != nil {
		return model.CertificateStatement{}, e
	}
	remote := a.Devices.Policy
	if local.NodeRole == core.RolePolicy {
		remote = a.Devices.Local
	}
	h, e := c.d.Pairs.HashPairingAuthorization(a)
	if e != nil || s.Environment != a.Environment || s.PairingID != a.PairingID || s.Devices != a.Devices || s.AuthorizationHash != h || s.Issuer != remote.Instance {
		return model.CertificateStatement{}, core.ErrAuthenticationFailed
	}
	return s, nil
}
func (c *Materials) Inspect(ctx context.Context, der []byte) (model.CertificateStatement, error) {
	s, _, e := c.parse(ctx, der)
	return s, e
}

type tlsIdentity struct {
	d           *Materials
	ctx         context.Context
	lease       secret.InstanceUnlockLease
	certificate model.Certificate
	public      ed25519.PublicKey
	closed      atomic.Bool
}

func (c *Materials) Open(ctx context.Context, lease secret.InstanceUnlockLease, v model.Certificate) (peerport.TLSIdentity, error) {
	if c == nil || v.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	s, leaf, e := c.parse(ctx, v.DER)
	if e != nil || s != v.Statement {
		return nil, core.ErrAuthenticationFailed
	}
	if lease.InstanceID != s.Issuer {
		return nil, core.ErrScopeMismatch
	}
	h, e := c.d.Keys.Open(ctx, lease.InstanceID, lease)
	if e != nil {
		return nil, e
	}
	defer h.Destroy()
	probe, e := h.Derive(secret.PurposeMTLS)
	probe.Destroy()
	if e != nil {
		return nil, e
	}
	return &tlsIdentity{d: c, ctx: ctx, lease: lease, certificate: v.Clone(), public: append(ed25519.PublicKey(nil), leaf.PublicKey.(ed25519.PublicKey)...)}, nil
}
func (h *tlsIdentity) DER() []byte              { return append([]byte(nil), h.certificate.DER...) }
func (h *tlsIdentity) Signer() crypto.Signer    { return h }
func (h *tlsIdentity) Public() crypto.PublicKey { return append(ed25519.PublicKey(nil), h.public...) }
func (h *tlsIdentity) Destroy()                 { h.closed.Store(true) }
func (h *tlsIdentity) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if h.closed.Load() || h.ctx.Err() != nil || opts == nil || opts.HashFunc() != crypto.Hash(0) || len(message) > 65536 {
		return nil, core.ErrInvalidLease
	}
	ctx, cancel := context.WithTimeout(h.ctx, 10*time.Second)
	defer cancel()
	device, e := h.d.d.Devices.Open(ctx, h.lease)
	if e != nil {
		return nil, e
	}
	i := device.Identity()
	device.Destroy()
	expected := h.certificate.Statement.Devices.Local
	if i.NodeRole == core.RolePolicy {
		expected = h.certificate.Statement.Devices.Policy
	}
	if i.KeyID != expected.Key.KeyID || uint64(i.CredentialVersion) != uint64(expected.CredentialVersion) {
		return nil, core.ErrInvalidLease
	}
	key, e := h.d.d.Keys.Open(ctx, h.lease.InstanceID, h.lease)
	if e != nil {
		return nil, e
	}
	defer key.Destroy()
	var envelope secret.EncryptedSecretEnvelope
	e = h.d.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		envelope, _, e = tx.Secrets().Get(tx.Context(), h.certificate.Secret)
		return e
	})
	if e != nil {
		return nil, e
	}
	aad := secret.SecretAAD{Secret: h.certificate.Secret, Environment: i.Environment, NodeRole: i.NodeRole, DataKeyVersion: h.certificate.DataKeyVersion, EnvelopeVersion: secret.EnvelopeV1}
	seed, e := h.d.d.Cipher.Decrypt(ctx, envelope, aad, key)
	if e != nil {
		return nil, e
	}
	defer func() { seed.Destroy(); <-seed.Cleared() }()
	var signature []byte
	e = seed.Use(func(b []byte) error {
		if len(b) != ed25519.SeedSize {
			return core.ErrSecretCipher
		}
		private := ed25519.NewKeyFromSeed(b)
		defer clear(private)
		if !bytes.Equal(private.Public().(ed25519.PublicKey), h.public) {
			return core.ErrIdentityKeyMismatch
		}
		signature = ed25519.Sign(private, message)
		return nil
	})
	if e != nil {
		return nil, e
	}
	probe, e := key.Derive(secret.PurposeMTLS)
	probe.Destroy()
	if e != nil || h.closed.Load() || ctx.Err() != nil {
		clear(signature)
		return nil, core.ErrInvalidLease
	}
	return signature, nil
}
func (*tlsIdentity) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED TLS IDENTITY]")) }
func (*tlsIdentity) LogValue() slog.Value         { return slog.StringValue("[REDACTED TLS IDENTITY]") }
func (*tlsIdentity) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*tlsIdentity) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }

// Fingerprint is public diagnostic metadata, not a trust decision.
func Fingerprint(der []byte) string { h := sha256.Sum256(der); return hex.EncodeToString(h[:]) }
