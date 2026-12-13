//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

const transactionTimeout = 30 * time.Second

var _ storageports.UnitOfWork = (*Store)(nil)

// WithinTransaction invokes fn at most once. Callers normally fail fast on
// contention. Independent peer requests can opt into a bounded wait before
// admission. Nested calls carrying tx.Context are rejected across Stores.
func (s *Store) WithinTransaction(ctx context.Context, fn func(storageports.TxPorts) error) (err error) {
	if s == nil || s.db == nil || s.connector.isClosing() {
		return domaincore.ErrStorageClosed
	}
	if s.connector.closeFailed() {
		return domaincore.ErrStorageFailure
	}
	if ctx == nil || fn == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := rejectNestedTransaction(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.enterTransaction(ctx); err != nil {
		return err
	}
	defer s.leaveTransaction()
	txCtx, cancel := context.WithTimeout(ctx, transactionTimeout)
	defer cancel()
	if err := s.connector.verifyDirectory(txCtx); err != nil {
		return err
	}
	conn, err := s.db.Conn(txCtx)
	if err != nil {
		return storageError(txCtx, err)
	}
	discard := false
	committed := false
	defer func() {
		if discard {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
		if err == nil && s.connector.closeFailed() {
			if committed {
				// Do not turn a committed write into an ordinary failure that
				// could encourage a blind retry after cleanup failed.
				err = domaincore.ErrCommitUnknown
			} else {
				err = domaincore.ErrStorageFailure
			}
		}
	}()
	tx, err := conn.BeginTx(txCtx, nil) // BEGIN IMMEDIATE from the private connector.
	if err != nil {
		discard = true
		return storageError(txCtx, err)
	}
	scope := newTransactionScope(txCtx, tx, s.connector.isClosing)
	scope.persistAuthorityBlock = s.persistAuthorityBlock
	scope.authorityBlocked = s.authorityBlocked.Load
	bound := newTransactionPorts(scope)
	defer func() {
		// Runs on errors, panics and runtime.Goexit. Never swallow a panic.
		_ = scope.seal()
		if !committed {
			discard = true
			if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) && err == nil {
				err = storageError(context.Background(), rollbackErr)
			}
		}
	}()
	if err := txCtx.Err(); err != nil {
		return err
	}
	callbackErr := fn(bound)
	scopeErr := scope.seal() // Invalidate all repositories BEFORE committing.
	if callbackErr != nil {
		return callbackErr
	}
	if scopeErr != nil {
		return scopeErr
	}
	if err := txCtx.Err(); err != nil {
		return err
	}
	if s.connector.isClosing() {
		return domaincore.ErrStorageClosed
	}
	if s.connector.closeFailed() {
		return domaincore.ErrStorageFailure
	}
	if err := s.connector.verifyDirectory(txCtx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		discard = true
		return domaincore.ErrCommitUnknown // Reconcile by the original operation ID.
	}
	committed = true
	return nil
}

// Only admission waits. A detached reentrant business request still fails fast
// against a foreground holder; no callback or unknown commit is retried.
func (s *Store) enterTransaction(ctx context.Context) error {
	var timeout <-chan time.Time
	var timer *time.Timer
	for {
		s.admissionMu.Lock()
		if s.cleaning {
			s.admissionMu.Unlock()
			return domaincore.ErrTransactionInUse
		}
		busy := s.transactionDone
		if busy == nil {
			s.transactionDone = make(chan struct{})
			s.backgroundWriter = storageports.IsWorker(ctx)
			s.admissionMu.Unlock()
			return nil
		}
		wait := s.backgroundWriter || storageports.MayWaitForPeerAdmission(ctx)
		s.admissionMu.Unlock()
		if !wait {
			return domaincore.ErrTransactionInUse
		}
		if timer == nil {
			timer = time.NewTimer(2 * time.Second)
			timeout = timer.C
			defer timer.Stop()
		}
		select {
		case <-busy:
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return context.DeadlineExceeded
		}
	}
}
func (s *Store) leaveTransaction() {
	s.admissionMu.Lock()
	close(s.transactionDone)
	s.transactionDone = nil
	s.backgroundWriter = false
	s.admissionMu.Unlock()
}
