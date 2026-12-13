package peertls

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"
	"net/http"
	"net/url"
	"time"
)

type peerWire struct {
	Body  []byte `json:"body"`
	Proof []byte `json:"proof"`
}

// PinnedEndpoints only resolves operator-configured HTTPS profiles. Both peer
// control and MPC dial the same TLS 1.3, current-pin, no-redirect transport.
type PinnedEndpoints struct {
	profiles map[string]string
	provider peerport.Provider
}

func NewPinnedEndpoints(profiles map[string]string, p peerport.Provider) (*PinnedEndpoints, error) {
	if p == nil || len(profiles) > 64 {
		return nil, core.ErrInvalidArgument
	}
	copied := map[string]string{}
	for k, v := range profiles {
		u, err := url.Parse(v)
		if !core.ValidToken(k, 128) || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
			return nil, core.ErrInvalidArgument
		}
		copied[k] = u.Scheme + "://" + u.Host
	}
	return &PinnedEndpoints{copied, p}, nil
}
func (e *PinnedEndpoints) HTTP(ctx context.Context, pid, profile string) (string, *http.Client, error) {
	if e == nil || ctx == nil {
		return "", nil, core.ErrInvalidArgument
	}
	endpoint, ok := e.profiles[profile]
	if !ok {
		return "", nil, core.ErrAuthorizationDenied
	}
	if _, err := pairFromServerName(pairServerName(pid)); err != nil {
		return "", nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: pairServerName(pid), SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}, InsecureSkipVerify: true}
	// Private self-signed certificates are accepted ONLY through this mandatory
	// live Device-pinning callback. Hostname/CA trust cannot replace the binding.
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) != 1 {
			return core.ErrAuthenticationFailed
		}
		statement, err := e.provider.VerifyPeerTLS(storage.PeerAdmission(ctx), state.PeerCertificates[0].Raw)
		if err != nil || statement.PairingID != pid {
			return core.ErrAuthenticationFailed
		}
		return nil
	}
	config.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		peerCtx := storage.PeerAdmission(info.Context())
		identity, e := e.provider.PeerTLSIdentity(peerCtx, pid)
		if e != nil {
			return nil, e
		}
		context.AfterFunc(info.Context(), identity.Destroy)
		return &tls.Certificate{Certificate: [][]byte{identity.DER()}, PrivateKey: identity.Signer()}, nil
	}
	tr := &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: false, MaxConnsPerHost: 4, ResponseHeaderTimeout: 10 * time.Second, TLSHandshakeTimeout: 5 * time.Second, DisableKeepAlives: true}

	return endpoint, &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return core.ErrAuthorizationDenied }}, nil
}

type Client struct {
	endpoints *PinnedEndpoints
	c         protocol.PeeringCodec
	id        protocol.CanonicalCodec
}

func NewClient(profiles map[string]string, p peerport.Provider, c protocol.PeeringCodec, id protocol.CanonicalCodec) (*Client, error) {
	if c == nil || id == nil {
		return nil, core.ErrInvalidArgument
	}
	endpoints, e := NewPinnedEndpoints(profiles, p)
	if e != nil {
		return nil, e
	}
	return &Client{endpoints, c, id}, nil
}
func (c *Client) Call(ctx context.Context, pid, profile string, q model.PeerRequest) (model.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	endpoint, client, err := c.endpoints.HTTP(ctx, pid, profile)
	if err != nil {
		return model.Result{}, err
	}
	defer client.CloseIdleConnections()
	body, e := c.c.EncodePeerCommand(q.Body)
	if e != nil {
		return model.Result{}, e
	}
	proof, e := c.id.EncodeSignedPeerEnvelope(q.Proof)
	if e != nil {
		return model.Result{}, e
	}
	wire, e := json.Marshal(peerWire{body, proof})
	if e != nil {
		return model.Result{}, e
	}
	path := "/peer/v1/control"
	if q.Body.Action == model.PairClaim {
		path = "/peer/v1/pairing:claim"
	}
	if q.Body.Action == model.WalletClaim {
		path = "/peer/v1/wallet-bindings:apply"
	}
	method := "POST"
	if q.Body.Action == model.WalletState {
		method = "GET"
		path = "/peer/v1/wallets/" + string(q.Body.WalletID) + "/state"
	}
	r, e := http.NewRequestWithContext(ctx, method, endpoint+path, bytes.NewReader(wire))
	if e != nil {
		return model.Result{}, core.ErrInvalidArgument
	}
	r.Header.Set("Content-Type", "application/json")
	if method == "GET" {
		r.Body = nil
		r.ContentLength = 0
		r.GetBody = nil
		r.Header.Set("X-Wallet-Body", base64.StdEncoding.EncodeToString(body))
		r.Header.Set("X-Wallet-Proof", base64.StdEncoding.EncodeToString(proof))
	}

	res, e := client.Do(r)
	if e != nil {
		return model.Result{}, core.ErrAuthenticationUnavailable
	}
	defer res.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(res.Body, 131073))
	if e != nil || len(raw) > 131072 {
		return model.Result{}, core.ErrInvalidMessageEncoding
	}
	if res.StatusCode != 200 {
		return model.Result{}, core.ErrAuthorizationDenied
	}
	var out model.Result
	if json.Unmarshal(raw, &out) != nil {
		return model.Result{}, core.ErrInvalidMessageEncoding
	}
	return out, nil
}

func (c *Client) ProfileFor(remote string) string {
	profile := remote
	if c.endpoints.profiles[remote] == "" && len(c.endpoints.profiles) == 1 {
		for k := range c.endpoints.profiles {
			profile = k
		}
	}
	return profile
}

func (c *Client) PeerHTTP(ctx context.Context, pair, profile string) (string, *http.Client, error) {
	return c.endpoints.HTTP(ctx, pair, profile)
}
