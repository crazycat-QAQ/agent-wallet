package peertls

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	local "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type connectionIdentity struct{ s model.CertificateStatement }

func (i connectionIdentity) Statement() model.CertificateStatement { return i.s }

type Server struct {
	listener    net.Listener
	http        *http.Server
	cancel      context.CancelFunc
	done        chan struct{}
	errors      chan error
	once        sync.Once
	mpcHandlers sync.WaitGroup
}

type limitedListener struct {
	net.Listener
	active chan struct{}
}
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }
func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		select {
		case l.active <- struct{}{}:
			return &limitedConn{Conn: c, release: func() { <-l.active }}, nil
		default:
			c.Close()
		}
	}
}
func pairServerName(id string) string { return id + ".peer.agent-wallet" }
func pairFromServerName(name string) (string, error) {
	if !strings.HasSuffix(name, ".peer.agent-wallet") {
		return "", core.ErrAuthenticationFailed
	}
	id := strings.TrimSuffix(name, ".peer.agent-wallet")
	if len(id) != 64 {
		return "", core.ErrAuthenticationFailed
	}
	for _, v := range id {
		if !(v >= '0' && v <= '9' || v >= 'a' && v <= 'f') {
			return "", core.ErrAuthenticationFailed
		}
	}
	return id, nil
}
func Start(ctx context.Context, address string, p peerport.Provider, c protocol.PeeringCodec, id protocol.CanonicalCodec) (*Server, error) {
	return StartWithMPC(ctx, address, p, c, id, nil)
}

type MPCHandler interface {
	ServeMPC(context.Context, http.ResponseWriter, *http.Request, model.CertificateStatement)
}

// A nil handler leaves the MPC route unavailable. The normal production
// composition uses Start until real operation authority and protocol exist.
func StartWithMPC(ctx context.Context, address string, p peerport.Provider, c protocol.PeeringCodec, id protocol.CanonicalCodec, mpc MPCHandler) (*Server, error) {
	if ctx == nil || p == nil || c == nil || id == nil {
		return nil, core.ErrInvalidArgument
	}
	if _, _, e := net.SplitHostPort(address); e != nil {
		return nil, core.ErrInvalidArgument
	}
	l, e := net.Listen("tcp", address)
	if e != nil {
		return nil, core.ErrStorageUnavailable
	}
	life, cancel := context.WithCancel(ctx)
	s := &Server{listener: l, cancel: cancel, done: make(chan struct{}), errors: make(chan error, 1)}
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}}
	config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		pid, e := pairFromServerName(hello.ServerName)
		if e != nil {
			return nil, e
		}
		// Handshake callbacks belong to an independent peer socket even on
		// a control-only listener. Keep the original handshake deadline.
		peerCtx := storage.PeerAdmission(hello.Context())
		identity, e := p.PeerTLSIdentity(peerCtx, pid)
		if e != nil {
			return nil, e
		}
		context.AfterFunc(hello.Context(), identity.Destroy)
		return &tls.Certificate{Certificate: [][]byte{identity.DER()}, PrivateKey: identity.Signer()}, nil
	}
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) != 1 {
			return core.ErrAuthenticationFailed
		}
		pid, e := pairFromServerName(state.ServerName)
		if e != nil {
			return e
		}
		check, stop := context.WithTimeout(storage.PeerAdmission(life), 5*time.Second)
		defer stop()
		s, e := p.VerifyPeerTLS(check, state.PeerCertificates[0].Raw)
		if e != nil || s.PairingID != pid {
			return core.ErrAuthenticationFailed
		}
		return nil
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				local.WriteError(w, core.ErrAuthenticationFailed)
			}
		}()
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) != 1 {
			local.WriteError(w, core.ErrAuthenticationFailed)
			return
		}
		if mpc != nil && (strings.HasPrefix(r.URL.Path, "/peer/v1/mpc/sessions/") || strings.HasPrefix(r.URL.Path, "/peer/v1/tasks/")) {
			r = r.WithContext(storage.PeerAdmission(r.Context()))
			check, stop := context.WithTimeout(r.Context(), 5*time.Second)
			statement, err := p.VerifyPeerTLS(check, r.TLS.PeerCertificates[0].Raw)
			stop()
			expected, e := pairFromServerName(r.TLS.ServerName)
			if err != nil || e != nil || statement.PairingID != expected {
				http.Error(w, "peer session unavailable", http.StatusForbidden)
				return
			}
			s.mpcHandlers.Add(1)
			defer s.mpcHandlers.Done()
			mpc.ServeMPC(storage.PeerAdmission(life), w, r, statement)
			return
		}
		if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.Header.Get("Origin") != "" {
			local.WriteError(w, core.ErrInvalidArgument)
			return
		}
		read := r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/peer/v1/wallets/") && strings.HasSuffix(r.URL.Path, "/state")
		if !read && (r.Method != "POST" || r.URL.Path != "/peer/v1/pairing:claim" && r.URL.Path != "/peer/v1/control" && r.URL.Path != "/peer/v1/wallet-bindings:apply") {
			local.WriteError(w, core.ErrNotFound)
			return
		}

		// Control requests arrive over an independent authenticated connection.
		// Wait for SQLite admission just as the peer session endpoints do.
		call, stop := context.WithTimeout(storage.PeerAdmission(r.Context()), 15*time.Second)
		defer stop()
		statement, e := p.VerifyPeerTLS(call, r.TLS.PeerCertificates[0].Raw)
		if e != nil {
			local.WriteError(w, e)
			return
		}
		var d peerWire
		if read {
			if r.ContentLength != 0 || r.TransferEncoding != nil {
				local.WriteError(w, core.ErrInvalidArgument)
				return
			}
			values := r.Header.Values("X-Wallet-Body")
			proofs := r.Header.Values("X-Wallet-Proof")
			if len(values) != 1 || len(proofs) != 1 || len(values[0]) > 12000 || len(proofs[0]) > 12000 {
				local.WriteError(w, core.ErrInvalidMessageEncoding)
				return
			}
			d.Body, e = base64.StdEncoding.Strict().DecodeString(values[0])
			if e == nil {
				d.Proof, e = base64.StdEncoding.Strict().DecodeString(proofs[0])
			}
		} else {
			d, e = local.DecodeJSON[peerWire](w, r, 131072)
		}
		if e != nil {
			local.WriteError(w, e)
			return
		}

		b, e := c.DecodePeerCommand(d.Body)
		if e != nil {
			local.WriteError(w, e)
			return
		}
		if read {
			wid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/peer/v1/wallets/"), "/state")
			if b.Action != model.WalletState || string(b.WalletID) != wid {
				local.WriteError(w, core.ErrScopeMismatch)
				return
			}
		}
		proof, e := id.DecodeSignedPeerEnvelope(d.Proof)
		if e != nil {
			local.WriteError(w, e)
			return
		}
		if r.URL.Path == "/peer/v1/pairing:claim" && b.Action != model.PairClaim || r.URL.Path == "/peer/v1/wallet-bindings:apply" && b.Action != model.WalletClaim {
			local.WriteError(w, core.ErrScopeMismatch)
			return
		}
		out, e := p.HandlePeer(call, connectionIdentity{statement}, model.PeerRequest{Body: b, Proof: proof})
		if e != nil {
			local.WriteError(w, e)
			return
		}
		local.WriteJSON(w, 200, out)
	})
	s.http = &http.Server{Handler: local.RequestAdmission(h, op.From(ctx), true), TLSConfig: config, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return life }}
	go func() {
		defer close(s.done)
		e := s.http.Serve(tls.NewListener(&limitedListener{Listener: l, active: make(chan struct{}, 64)}, config))
		if e != nil && !errors.Is(e, http.ErrServerClosed) && !errors.Is(e, net.ErrClosed) {
			s.errors <- core.ErrStorageUnavailable
		}
	}()
	return s, nil
}
func (s *Server) Address() string      { return s.listener.Addr().String() }
func (s *Server) Errors() <-chan error { return s.errors }
func (s *Server) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.cancel()
	e := s.http.Shutdown(ctx)
	if e == nil {
		<-s.done
		drained := make(chan struct{})
		go func() { s.mpcHandlers.Wait(); close(drained) }()
		select {
		case <-drained:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return e
}

func (s *Server) Serving() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}
