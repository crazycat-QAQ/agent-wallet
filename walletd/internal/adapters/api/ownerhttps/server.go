//go:build linux || darwin

package ownerhttps

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/net/netutil"
)

type Server struct {
	http     *http.Server
	listener net.Listener
	cancel   context.CancelFunc
	done     chan struct{}
	errs     chan error
}

func Start(parent context.Context, address, certificate, key, clientCA string, handler http.Handler) (*Server, error) {
	if parent == nil || handler == nil || address == "" {
		return nil, core.ErrInvalidArgument
	}
	certPEM, e := localfs.ReadStartupFile(parent, certificate, 128<<10)
	if e != nil {
		return nil, e
	}
	keyPEM, e := localfs.ReadPrivateStartupFile(parent, key, 32<<10)
	if e != nil {
		return nil, e
	}
	defer clear(keyPEM)
	pair, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil {
		return nil, core.ErrInvalidArgument
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}}
	if clientCA != "" {
		pem, e := localfs.ReadStartupFile(parent, clientCA, 128<<10)
		if e != nil {
			return nil, e
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, core.ErrInvalidArgument
		}
		conf.ClientCAs = roots
		conf.ClientAuth = tls.RequireAndVerifyClientCert
	}
	ln, e := (&net.ListenConfig{}).Listen(parent, "tcp", address)
	if e != nil {
		return nil, core.ErrStorageUnavailable
	}
	life, cancel := context.WithCancel(parent)
	s := &Server{listener: ln, cancel: cancel, done: make(chan struct{}), errs: make(chan error, 1)}
	s.http = &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return life }}
	go func() {
		defer close(s.done)
		if e := s.http.Serve(tls.NewListener(netutil.LimitListener(ln, 64), conf)); e != nil && !errors.Is(e, http.ErrServerClosed) {
			s.errs <- core.ErrStorageUnavailable
		}
	}()
	return s, nil
}
func (s *Server) Address() string      { return s.listener.Addr().String() }
func (s *Server) Errors() <-chan error { return s.errs }
func (s *Server) Close(ctx context.Context) error {
	s.cancel()
	if e := s.http.Shutdown(ctx); e != nil {
		return e
	}
	<-s.done
	return nil
}
