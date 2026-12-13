//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql/driver"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"sync"
)

// Preserve the pinned driver's context, pooling and transaction capabilities
// when tracking Close; embedding only driver.Conn would silently lose them.
type physicalConnection interface {
	driver.Conn
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.ConnBeginTx
	driver.Pinger
	driver.SessionResetter
	driver.Validator
}

type secureConnector struct {
	native      driver.Driver
	dsn         string
	directory   *localfs.Directory
	busyMS      int64
	ioMu        sync.Mutex // Serializes native open/close and sidecar initialization.
	mu          sync.Mutex
	closing     bool
	outstanding int // In-flight opens plus live native connections.
	failedClose bool
	drained     chan struct{}
	drainOnce   sync.Once
}

func (c *secureConnector) Driver() driver.Driver { return c.native }

func (c *secureConnector) Connect(ctx context.Context) (driver.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectionSetupTimeout)
	defer cancel()
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		return nil, domaincore.ErrStorageClosed
	}
	c.outstanding++ // Count BEFORE native.Open; shutdown cannot miss an opener.
	c.mu.Unlock()
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	var conn driver.Conn
	success := false
	defer func() {
		if !success {
			var closeErr error
			if conn != nil {
				closeErr = conn.Close()
			}
			c.finish(closeErr)
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.isClosing() {
		return nil, domaincore.ErrStorageClosed
	}
	if err := c.directory.Verify(ctx); err != nil {
		return nil, err
	}
	var err error
	conn, err = c.native.Open(c.dsn)
	if err != nil {
		return nil, storageError(ctx, err)
	}
	physical, ok := conn.(physicalConnection)
	if !ok {
		return nil, domaincore.ErrStorageConfiguration
	}
	if err := configureConnection(ctx, physical, c.busyMS); err != nil {
		return nil, storageError(ctx, err)
	}
	if err := c.directory.Verify(ctx); err != nil {
		return nil, err
	}
	if c.isClosing() {
		return nil, domaincore.ErrStorageClosed
	}
	success = true
	return &trackedConnection{physicalConnection: physical, owner: c}, nil
}

func (c *secureConnector) isClosing() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closing
}

func (c *secureConnector) beginClose() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closing = true
	c.signalDrained()
}

func (c *secureConnector) finish(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.outstanding--
	if err != nil {
		c.failedClose = true
	}
	c.signalDrained()
}

func (c *secureConnector) signalDrained() {
	if c.closing && c.outstanding == 0 {
		c.drainOnce.Do(func() { close(c.drained) })
	}
}

func (c *secureConnector) closeFailed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failedClose
}

type trackedConnection struct {
	physicalConnection
	owner    *secureConnector
	once     sync.Once
	closeErr error
}

func (c *trackedConnection) Close() error {
	c.once.Do(func() {
		c.owner.ioMu.Lock()
		defer c.owner.ioMu.Unlock()
		c.closeErr = c.physicalConnection.Close()
		c.owner.finish(c.closeErr)
	})
	return storageError(context.Background(), c.closeErr)
}

func (c *trackedConnection) ResetSession(ctx context.Context) error {
	if err := c.physicalConnection.ResetSession(ctx); err != nil {
		return err
	}
	if c.owner.isClosing() {
		return driver.ErrBadConn
	}
	if err := c.owner.verifyDirectory(ctx); err != nil {
		return driver.ErrBadConn
	}
	if err := verifySettings(ctx, c.physicalConnection, c.owner.busyMS); err != nil {
		// database/sql discards this connection BEFORE executing the next caller's
		// operation. A replacement still must pass full configuration/verification.
		return driver.ErrBadConn
	}
	return nil
}

var _ driver.Connector = (*secureConnector)(nil)

var _ physicalConnection = (*trackedConnection)(nil)

// Native open/close can initialize/remove SQLite sidecars. All independent
// directory snapshots share that barrier; security checks remain unchanged.
func (c *secureConnector) verifyDirectory(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	return c.directory.Verify(ctx)
}
