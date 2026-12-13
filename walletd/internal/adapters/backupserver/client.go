//go:build linux || darwin

package backupserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"io"
	"net/http"
	"net/url"
	"time"
)

type SignAccess func(context.Context, r.Access) (identity.SignedPeerEnvelope, error)
type Client struct {
	endpoint r.Endpoint
	http     *http.Client
	sign     SignAccess
	verify   protocol.IdentitySignatures
}

func NewClient(ep r.Endpoint, sign SignAccess, verify protocol.IdentitySignatures) (*Client, error) {
	u, e := url.Parse(ep.URL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || !r.ValidID(ep.CertificateSHA256) || ep.Service.NodeRole != core.RoleBackup || !r.DeviceValid(ep.Service) || ep.GrantVersion == 0 || sign == nil || verify == nil {
		return nil, core.ErrInvalidArgument
	}
	transport := &http.Transport{DisableCompression: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, InsecureSkipVerify: true, // Explicit leaf pin and certificate validation below.
		VerifyConnection: func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) == 0 {
				return core.ErrAuthenticationFailed
			}
			leaf := c.PeerCertificates[0]
			h := sha256.Sum256(leaf.Raw)
			if hex.EncodeToString(h[:]) != ep.CertificateSHA256 {
				return core.ErrAuthenticationFailed
			}
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			_, e := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: u.Hostname()})
			return e
		}}}
	return &Client{ep, &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, sign, verify}, nil
}
func (c *Client) Access(ctx context.Context, action string, o r.Object, p *r.Envelope, permit *r.Permit) (out r.Response, err error) {
	if o.Server != c.endpoint.Service.InstanceID || o.Environment != c.endpoint.Service.Environment {
		return out, core.ErrScopeMismatch
	}
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return out, core.ErrEntropyFailure
	}
	a := r.Access{Object: o, Action: action, GrantVersion: c.endpoint.GrantVersion, Nonce: hex.EncodeToString(nonce[:])}
	if permit != nil {
		if !permit.Ticket.Valid() || permit.Ticket.Object != o {
			return out, core.ErrScopeMismatch
		}
		a.GrantVersion = 0
		a.TicketHash = permit.Ticket.Digest()
	}
	if !a.Valid() {
		return out, core.ErrInvalidArgument
	}
	proof, e := c.sign(ctx, a)
	if e != nil {
		return out, e
	}
	raw, e := json.Marshal(r.Request{Access: a, Proof: proof, Package: p, Permit: permit})
	if e != nil {
		return out, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", c.endpoint.URL+"/v1/backup/access", bytes.NewReader(raw))
	if e != nil {
		return out, core.ErrInvalidArgument
	}
	req.Header.Set("Content-Type", "application/json")
	resp, e := c.http.Do(req)
	if e != nil {
		return out, core.ErrStorageUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		if resp.StatusCode == 403 {
			return out, core.ErrAuthorizationDenied
		}
		if resp.StatusCode == 409 {
			return out, core.ErrIdempotencyConflict
		}
		return out, core.ErrStorageUnavailable
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 128<<10+1))
	if e != nil || len(data) > 128<<10 || json.Unmarshal(data, &out) != nil {
		return r.Response{}, core.ErrRecoveryPackageInvalid
	}
	stored := out.Receipt
	if stored.Object != o || stored.Proof.Message != stored.Message(c.endpoint.Service) || c.verify.VerifyPeerEnvelope(ctx, c.endpoint.Service.PublicKey, stored.Proof) != nil {
		return r.Response{}, core.ErrAuthenticationFailed
	}
	if action == "put" && out.Package != nil || action != "put" && (out.Package == nil || !o.Matches(*out.Package)) {
		return r.Response{}, core.ErrRecoveryPackageInvalid
	}
	return out, nil
}
