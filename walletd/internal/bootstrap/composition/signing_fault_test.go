//go:build linux || darwin

package composition

import (
	"context"
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"sync/atomic"
	"time"
)

type signingFaultStore struct {
	base        storage.UnitOfWork
	mode        string
	injected    atomic.Bool
	armed       atomic.Bool
	gates, puts atomic.Int64
	lastRef     atomic.Value
}
type signingFaultTx struct {
	storage.TxPorts
	owner                    *signingFaultStore
	gate, raw, authorization *bool
}

func (s *signingFaultStore) WithinTransaction(ctx context.Context, f func(storage.TxPorts) error) error {
	gate, raw, authorization := false, false, false
	e := s.base.WithinTransaction(ctx, func(tx storage.TxPorts) error { return f(signingFaultTx{tx, s, &gate, &raw, &authorization}) })
	if e == nil && authorization && s.mode == "mpc-process-kill" {
		policyCrashPoint("reserve-committed")
	}
	if e == nil && gate && s.mode == "mpc-process-kill" {
		policyCrashPoint("commit-returned")
	}
	if e == nil && s.armed.Load() && ((s.mode == "variant-gate-kill" && gate) || (s.mode == "variant-save-kill" && raw)) {
		ref, _ := s.lastRef.Load().(job.JobRef)
		encoded, _ := json.Marshal(ref)
		ready := os.Getenv("AW_CH8_CRASH_READY")
		if ready == "" {
			panic("missing crash marker")
		}
		if e := os.WriteFile(ready, encoded, 0600); e != nil {
			panic(e)
		}
		for {
			time.Sleep(time.Second)
		}
	}
	if e == nil && (((s.mode == "gate-unknown" || s.mode == "mpc-gate-unknown" || s.mode == "variant-gate-unknown" && s.armed.Load()) && gate) || ((s.mode == "save-unknown" || s.mode == "variant-save-unknown" && s.armed.Load()) && raw) || (s.mode == "variant-owner-reserve-unknown" && s.armed.Load() && authorization)) && s.injected.CompareAndSwap(false, true) {
		return core.ErrCommitUnknown
	}
	return e
}
func (tx signingFaultTx) Quota() storage.QuotaRepository {
	return signingFaultQuota{tx.TxPorts.Quota(), tx.owner, tx.gate, tx.authorization}
}
func (tx signingFaultTx) Outbox() storage.OutboxRepository {
	if tx.owner.mode == "mpc-process-kill" {
		return crashGateOutbox{tx.TxPorts.Outbox()}
	}
	return tx.TxPorts.Outbox()
}
func (tx signingFaultTx) Secrets() storage.SecretBlobStore {
	return signingFaultSecrets{tx.TxPorts.Secrets(), tx.owner, tx.raw}
}

type signingFaultQuota struct {
	storage.QuotaRepository
	owner    *signingFaultStore
	gate     *bool
	reserved *bool
}

func (q signingFaultQuota) ReserveMPC(ctx context.Context, h quota.Head, entry quota.Entry) error {
	*q.reserved = true
	return q.QuotaRepository.ReserveMPC(ctx, h, entry)
}

func (q signingFaultQuota) LockExposure(ctx context.Context, h quota.Head, v quota.SignedExposure) (quota.GateRecord, error) {
	q.owner.gates.Add(1)
	*q.gate = true
	return q.QuotaRepository.LockExposure(ctx, h, v)
}

// LockMPC can roll the gate transaction back after its writes, or report an
// unknown commit only after the underlying transaction has committed.
func (q signingFaultQuota) LockMPC(ctx context.Context, h quota.Head, v quota.SignedExposure) (quota.GateRecord, error) {
	if q.owner.mode == "mpc-incomplete-gate" {
		// Simulate inconsistent restored storage: signed facts survive but the
		// materialized Gate row is missing. No usable gate token is returned.
		return quota.GateRecord{}, nil
	}
	if q.owner.mode == "mpc-process-kill" {
		policyCrashPoint("journal-written")
	}
	rollback := q.owner.mode == "mpc-gate-rollback" || q.owner.mode == "speedup-rollback" && q.owner.gates.Load() == 1
	if rollback && q.owner.injected.CompareAndSwap(false, true) {
		if _, e := q.QuotaRepository.LockMPC(ctx, h, v); e != nil {
			return quota.GateRecord{}, e
		}
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	rec, e := q.QuotaRepository.LockMPC(ctx, h, v)
	if e == nil && q.owner.mode == "mpc-process-kill" {
		policyCrashPoint("ledger-written")
		policyCrashPoint("commit-racing")
	}
	if e == nil {
		q.owner.gates.Add(1)
		*q.gate = true
	}
	return rec, e
}

type signingFaultSecrets struct {
	storage.SecretBlobStore
	owner *signingFaultStore
	raw   *bool
}

func (s signingFaultSecrets) Put(ctx context.Context, k secret.SecretKey, expected *core.StateVersion, v secret.EncryptedSecretEnvelope) (core.StateVersion, error) {
	if k.Type == secret.SecretRawTransaction {
		s.owner.puts.Add(1)
		*s.raw = true
		if s.owner.mode == "save-fail" || s.owner.mode == "variant-save-fail" && s.owner.armed.Load() {
			return 0, core.ErrStorageFailure
		}
	}
	return s.SecretBlobStore.Put(ctx, k, expected, v)
}

func (tx signingFaultTx) Replacements() storage.ReplacementRepository {
	return variantFaults{tx.TxPorts.Replacements(), tx.owner, tx.gate, tx.authorization}
}

type variantFaults struct {
	storage.ReplacementRepository
	owner               *signingFaultStore
	gate, authorization *bool
}

func (s variantFaults) Authorize(ctx context.Context, h quota.Head, c variant.Certificate) error {
	if s.owner.mode == "variant-owner-reserve-fail" && s.owner.armed.Load() && s.owner.injected.CompareAndSwap(false, true) {
		return quota.Insufficient
	}
	*s.authorization = true
	return s.ReplacementRepository.Authorize(ctx, h, c)
}

func (s variantFaults) Lock(ctx context.Context, h quota.Head, c variant.Certificate) error {
	s.owner.gates.Add(1)
	s.owner.lastRef.Store(c.Body.Ref)
	*s.gate = true
	return s.ReplacementRepository.Lock(ctx, h, c)
}

// Fault injection decorates business transactions. Preserve the underlying
// file adapter and its actual owner/isolation settings for the backup workflow.
func (s *signingFaultStore) RecoveryFiles() files.RecoveryStore {
	return s.base.(interface{ RecoveryFiles() files.RecoveryStore }).RecoveryFiles()
}
