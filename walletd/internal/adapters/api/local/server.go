//go:build linux || darwin

// Package local implements the local Unix Socket transport, not authorization
// or transaction state machines. Every future business route must use Auth/Replay.
package local

import (
	"context"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Options struct {
	Admission       op.Admission
	Operations      *Operations
	SocketPath      string
	DevelopmentMode bool
	AIUID, GroupID  *uint32
	RequestTimeout  time.Duration
	MaxConnections  int
}
type StatusSource func(context.Context) (bool, error)
type Routes struct{ Admin, Agent http.Handler }
type statusResponse struct {
	APIVersion      int    `json:"api_version"`
	NodeRole        string `json:"node_role"`
	State           string `json:"state"`
	IdentityReady   bool   `json:"identity_ready"`
	DevelopmentMode bool   `json:"development_mode"`
}
type Server struct {
	options   Options
	directory *socketDirectory
	listeners []*net.UnixListener
	nodes     []socketNode
	servers   []*http.Server
	cancel    context.CancelFunc
	errors    chan error
	serve     sync.WaitGroup
	stopping  atomic.Bool
	closeMu   sync.Mutex
	closed    bool
}

func validateOptions(o Options) error { return validateRoleOptions(o, core.RoleLocal) }
func validateRoleOptions(o Options, role core.NodeRole) error {
	if !role.Valid() || !filepath.IsAbs(o.SocketPath) || filepath.Clean(o.SocketPath) != o.SocketPath || len(o.SocketPath) > 100 || strings.ContainsRune(o.SocketPath, 0) || (role == core.RoleLocal) == (filepath.Base(o.SocketPath) == "admin.sock") || len(filepath.Join(filepath.Dir(o.SocketPath), "admin.sock")) > 100 || o.RequestTimeout < 50*time.Millisecond || o.RequestTimeout > 30*time.Second || o.MaxConnections < 1 || o.MaxConnections > 128 {
		return core.ErrInvalidArgument
	}
	if !o.DevelopmentMode && (os.Geteuid() == 0 || os.Geteuid() != os.Getuid() || o.AIUID == nil || *o.AIUID == 0 || *o.AIUID == uint32(os.Geteuid()) || role == core.RoleLocal && (o.GroupID == nil || *o.GroupID == 0)) {
		return core.ErrIsolationRequired
	}
	return nil
}

func Start(ctx context.Context, o Options, status StatusSource, routes ...Routes) (*Server, error) {
	return start(ctx, o, status, core.RoleLocal, routes...)
}

// StartPolicy creates one Owner-only Admin Socket, with no Agent listener.
func StartPolicy(ctx context.Context, o Options, status StatusSource, admin http.Handler) (*Server, error) {
	if admin == nil {
		return nil, core.ErrInvalidArgument
	}
	return start(ctx, o, status, core.RolePolicy, Routes{Admin: admin})
}
func start(ctx context.Context, o Options, status StatusSource, role core.NodeRole, routes ...Routes) (out *Server, err error) {
	if o.RequestTimeout == 0 {
		o.RequestTimeout = 15 * time.Second
	}
	if o.MaxConnections == 0 {
		o.MaxConnections = 64
	}
	if len(routes) > 1 {
		return nil, core.ErrInvalidArgument
	}
	if ctx == nil || status == nil {
		return nil, core.ErrInvalidArgument
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = validateRoleOptions(o, role); err != nil {
		return nil, err
	}
	// Copy optional settings so a caller cannot alter the live UID policy.
	if o.AIUID != nil {
		v := *o.AIUID
		o.AIUID = &v
	}
	if o.GroupID != nil {
		v := *o.GroupID
		o.GroupID = &v
	}
	life, cancel := context.WithCancel(ctx)
	s := &Server{options: o, cancel: cancel, errors: make(chan error, 2)}
	defer func() {
		if err != nil {
			cleanup, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			_ = s.Close(cleanup)
			out = nil
		}
	}()
	mode, gid := uint32(0700), uint32(os.Getegid())
	if !o.DevelopmentMode && role == core.RoleLocal {
		mode = 0710
		gid = *o.GroupID
	}
	if s.directory, err = openSocketDirectory(filepath.Dir(o.SocketPath), mode, gid); err != nil {
		return nil, err
	}
	var listeners []*guardedListener
	ends := []bool{false, true}
	if role == core.RolePolicy {
		ends = []bool{true}
	}
	for _, admin := range ends {
		name, nodeMode := filepath.Base(o.SocketPath), uint32(0660)
		if admin {
			name = "admin.sock"
			nodeMode = 0600
		}
		l, n, e := s.directory.listen(name, nodeMode)
		if e != nil {
			return nil, e
		}
		s.listeners = append(s.listeners, l)
		s.nodes = append(s.nodes, n)
		var business http.Handler
		if len(routes) == 1 {
			business = routes[0].Agent
			if admin {
				business = routes[0].Admin
			}
		}
		business = RequestAdmission(withRoutes(newRoleHandler(status, o.RequestTimeout, o.DevelopmentMode, role), business, o.RequestTimeout), o.Admission, admin)
		h := &http.Server{ConnContext: socketContext, Handler: operationRoutes(business, o.Operations, admin, status), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: o.RequestTimeout + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0), BaseContext: func(net.Listener) context.Context { return life }}
		g := &guardedListener{UnixListener: l, directory: s.directory, admin: admin, owner: uint32(os.Geteuid()), ai: o.AIUID, active: make(chan struct{}, o.MaxConnections)}
		s.servers = append(s.servers, h)
		listeners = append(listeners, g)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	// All sockets must be safely bound before any application route runs.
	for i, h := range s.servers {
		g := listeners[i]
		s.serve.Add(1)
		go func() {
			defer s.serve.Done()
			e := h.Serve(g)
			if e != nil && !errors.Is(e, http.ErrServerClosed) && !s.stopping.Load() {
				s.errors <- core.ErrStorageUnavailable
			}
		}()
	}
	return s, nil
}

func (s *Server) Errors() <-chan error { return s.errors }
func (s *Server) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		return core.ErrInvalidArgument
	}
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return nil
	}
	s.stopping.Store(true)
	s.cancel()
	for _, l := range s.listeners {
		_ = l.Close()
	}
	for _, h := range s.servers {
		// Accept was deliberately stopped above. A repeated listener close can
		// return net.ErrClosed after HTTP has drained; deadlines still fail and
		// retain the business resources until a later successful shutdown.
		if e := h.Shutdown(ctx); e != nil && !errors.Is(e, net.ErrClosed) {
			return e
		}
	}
	s.serve.Wait()
	var err error
	if s.directory != nil {
		for _, n := range s.nodes {
			if e := s.directory.remove(n); e != nil {
				err = e
			}
		}
		s.directory.close()
	}
	s.closed = true
	return err
}

type guardedListener struct {
	*net.UnixListener
	directory *socketDirectory
	admin     bool
	owner     uint32
	ai        *uint32
	active    chan struct{}
}
type socketUIDKey struct{}

func socketContext(ctx context.Context, c net.Conn) context.Context {
	if cc, ok := c.(*countedConn); ok {
		return context.WithValue(ctx, socketUIDKey{}, cc.uid)
	}
	return ctx
}

type countedConn struct {
	uid uint32
	net.Conn
	once    sync.Once
	release func()
}

func (c *countedConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }
func (l *guardedListener) Accept() (net.Conn, error) {
	for {
		c, e := l.AcceptUnix()
		if e != nil {
			return nil, e
		}
		if e = l.directory.verify(); e != nil {
			c.Close()
			return nil, e
		}
		uid, e := peerUID(c)
		if e != nil || !allowedUID(uid, l.owner, l.ai, l.admin) {
			c.Close()
			continue
		}
		select {
		case l.active <- struct{}{}:
			return &countedConn{uid: uid, Conn: c, release: func() { <-l.active }}, nil
		default:
			c.Close()
		}
	}
}
func allowedUID(uid, owner uint32, ai *uint32, admin bool) bool {
	return uid == owner || !admin && ai != nil && uid == *ai
}

func newHandler(status StatusSource, timeout time.Duration, development bool) http.Handler {
	return newRoleHandler(status, timeout, development, core.RoleLocal)
}
func newRoleHandler(status StatusSource, timeout time.Duration, development bool, role core.NodeRole) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				writeError(w, errors.New("internal failure"))
			}
		}()
		if r.URL.Path != "/v1/status" || r.URL.RawPath != "" {
			r.Close = true
			writeError(w, core.ErrNotFound)
			return
		}
		if r.Method != http.MethodGet {
			r.Close = true
			w.Header().Set("Allow", "GET")
			writeJSON(w, 405, struct {
				Error WalletError `json:"error"`
			}{WalletError{Code: "METHOD_NOT_ALLOWED", Message: "method not allowed", NextAction: "use_allowed_method"}})
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Origin") != "" {
			r.Close = true
			writeError(w, core.ErrInvalidArgument)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if e := ctx.Err(); e != nil {
			writeError(w, e)
			return
		}
		ready, e := status(ctx)
		if e == nil {
			e = ctx.Err()
		}
		if e != nil {
			writeError(w, e)
			return
		}
		state := "SEALED"
		if ready {
			state = "UNSEALED"
		}
		writeJSON(w, 200, statusResponse{APIVersion: 1, NodeRole: string(role), State: state, IdentityReady: ready, DevelopmentMode: development})
	})
}
