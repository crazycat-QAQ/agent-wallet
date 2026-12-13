//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"sync"
)

type transactionContextKey struct{}

type transactionScope struct {
	persistAuthorityBlock func(context.Context) error
	authorityBlocked      func() bool
	tx                    *sql.Tx
	ctx                   context.Context
	cancel                context.CancelFunc
	isStoreClosing        func() bool
	mu                    sync.Mutex
	closed                bool
	peerReads             *verifiedPeerReads
	busy                  bool
	done                  chan struct{}
	cause                 error
}

func newTransactionScope(parent context.Context, tx *sql.Tx, closing func() bool) *transactionScope {
	ctx, cancel := context.WithCancel(parent)
	s := &transactionScope{tx: tx, cancel: cancel, isStoreClosing: closing}
	s.ctx = context.WithValue(ctx, transactionContextKey{}, s)
	return s
}

func rejectNestedTransaction(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	parent, ok := ctx.Value(transactionContextKey{}).(*transactionScope)
	if !ok {
		return nil
	}
	parent.mu.Lock()
	defer parent.mu.Unlock()
	if parent.closed {
		return domaincore.ErrTransactionClosed
	}
	if parent.cause == nil {
		parent.cause = domaincore.ErrNestedTransaction
	}
	return domaincore.ErrNestedTransaction
}

// All repository operations use the guarded SQL transaction and honor both
// the transaction context and the individual call context.
func (s *transactionScope) use(ctx context.Context, action func(context.Context, *sql.Tx) error) error {
	return s.access(ctx, action, false)
}

// Only pure readers opt in. Any other call invalidates the evidence before
// its callback can run, including a write which rolls back to a savepoint.
func (s *transactionScope) read(ctx context.Context, action func(context.Context, *sql.Tx) error) error {
	return s.access(ctx, action, true)
}

func (s *transactionScope) access(ctx context.Context, action func(context.Context, *sql.Tx) error, readOnly bool) (err error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return domaincore.ErrTransactionClosed
	}
	if s.busy {
		if s.cause == nil {
			s.cause = domaincore.ErrTransactionInUse
		}
		s.mu.Unlock()
		return domaincore.ErrTransactionInUse
	}
	if s.cause != nil {
		err = s.cause
		s.mu.Unlock()
		return err
	}
	if ctx == nil || action == nil {
		s.cause = domaincore.ErrInvalidArgument
		s.mu.Unlock()
		return domaincore.ErrInvalidArgument
	}
	if caller, ok := ctx.Value(transactionContextKey{}).(*transactionScope); ok && caller != s {
		s.cause = domaincore.ErrScopeMismatch
		s.mu.Unlock()
		return domaincore.ErrScopeMismatch
	}
	if err = s.ctx.Err(); err == nil {
		err = ctx.Err()
	}
	if err == nil && s.isStoreClosing() {
		err = domaincore.ErrStorageClosed
	}
	if err != nil {
		s.cause = err
		s.mu.Unlock()
		return err
	}
	if !readOnly {
		s.peerReads = nil
	} else if s.peerReads == nil {
		s.peerReads = &verifiedPeerReads{}
	}
	reads := s.peerReads
	s.busy = true
	s.done = make(chan struct{})
	s.mu.Unlock()
	var opCtx context.Context
	var cancel context.CancelFunc
	// Preserve caller values while retaining the transaction scope/deadline.
	if deadline, ok := s.ctx.Deadline(); ok {
		opCtx, cancel = context.WithDeadline(ctx, deadline)
	} else {
		opCtx, cancel = context.WithCancel(ctx)
	}
	opCtx = context.WithValue(opCtx, transactionContextKey{}, s)
	opCtx = context.WithValue(opCtx, peerReadsKey{}, reads)
	stop := context.AfterFunc(s.ctx, cancel)
	finished := false
	defer func() {
		stop()
		cancel()
		s.mu.Lock()
		if !finished && s.cause == nil {
			s.cause = domaincore.ErrStorageFailure
		}
		if err != nil && poisonsTransaction(err) && s.cause == nil {
			s.cause = err
		}
		if err == nil && s.cause != nil {
			err = s.cause
		}
		s.busy = false
		close(s.done)
		s.mu.Unlock()
	}()
	err = storageError(opCtx, action(opCtx, s.tx))
	if txErr := s.ctx.Err(); txErr != nil {
		err = txErr
	} else if callErr := opCtx.Err(); callErr != nil {
		err = callErr
	}
	finished = true
	return err
}

// Expected business rejections can be handled inside the callback (e.g. Get
// returns NotFound, then Create). Infrastructure/context/lifecycle failures doom
// the transaction even when the callback accidentally ignores the error.
func poisonsTransaction(err error) bool {
	for _, expected := range []error{domaincore.ErrNotFound, domaincore.ErrAlreadyExists, domaincore.ErrVersionConflict, domaincore.ErrIdempotencyConflict, domaincore.ErrInvalidArgument, domaincore.ErrScopeMismatch, domaincore.ErrInvalidTransition, domaincore.ErrImmutableField, domaincore.ErrInvalidEnvelope, domaincore.ErrUnsupportedEnvelope} {
		if errors.Is(err, expected) {
			return false
		}
	}
	return true
}

// seal prevents new calls, cancels escaped operations, and waits for the current
// operation to unwind before commit/rollback. It does not cancel the sql.Tx's
// parent context: a normal callback exit must still be able to commit.
func (s *transactionScope) seal() error {
	s.mu.Lock()
	s.closed = true
	s.peerReads = nil
	if s.busy && s.cause == nil {
		s.cause = domaincore.ErrTransactionInUse
	}
	done := s.done
	busy := s.busy
	s.mu.Unlock()
	s.cancel()
	if busy {
		<-done
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cause
}
