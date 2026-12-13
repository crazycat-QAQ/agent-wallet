//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	quotaapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"sync"
	"testing"
	"time"
)

// Public test keys only. Production resolves encrypted Device/Audit keys through
// real runtime sessions; no test signer or boolean enters bootstrap.
type quotaFixture struct {
	h       *engineFixture
	d       quotaapp.Dependencies
	service *quotaapp.Service
	keys    *quotaTestKeys
	lease   secret.InstanceUnlockLease
}
type quotaTestKeys struct {
	auditKey, device ed25519.PrivateKey
	authority        quota.Authority
	a                *canonical.AuditCodec
	j                *canonical.CriticalCodec
	q                *canonical.AuthorizationCodec
}

func (k *quotaTestKeys) BeginAudit(context.Context, secret.InstanceUnlockLease) (auditapp.Session, error) {
	return quotaAuditSession{k}, nil
}
func (k *quotaTestKeys) BeginJournal(context.Context, secret.InstanceUnlockLease) (journalapp.Session, error) {
	return quotaJournalSession{k}, nil
}
func (k *quotaTestKeys) BeginQuota(context.Context, secret.InstanceUnlockLease) (quotaapp.Session, error) {
	return quotaReceiptSession{k}, nil
}

type quotaAuditSession struct{ k *quotaTestKeys }

func (s quotaAuditSession) Identity() auditapp.SigningIdentity {
	a := s.k.authority
	return auditapp.SigningIdentity{InstanceID: a.InstanceID, Environment: a.Environment, Actor: a.Actor, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(s.k.auditKey[32:])), Version: 1}
}
func (s quotaAuditSession) Close() {}
func (s quotaAuditSession) SignAudit(_ context.Context, _ storage.TxPorts, r audit.Event) (audit.SignedEvent, error) {
	h, e := s.k.a.HashAudit(r)
	if e != nil {
		return audit.SignedEvent{}, e
	}
	return audit.SignedEvent{Event: r, Signature: identity.MessageSignature(ed25519.Sign(s.k.auditKey, h[:]))}, nil
}

type quotaJournalSession struct{ k *quotaTestKeys }

func (s quotaJournalSession) Identity() journal.Authority {
	a := s.k.authority
	return journal.Authority{InstanceID: a.InstanceID, Environment: a.Environment, Actor: a.Actor, DeviceID: a.DeviceID, KeyID: a.KeyID, Version: a.Version}
}
func (s quotaJournalSession) Close() {}
func (s quotaJournalSession) SignCritical(_ context.Context, _ storage.TxPorts, r journal.Record) (journal.SignedRecord, error) {
	h, e := s.k.j.HashCritical(r)
	if e != nil {
		return journal.SignedRecord{}, e
	}
	return journal.SignedRecord{Record: r, Signature: identity.MessageSignature(ed25519.Sign(s.k.device, h[:]))}, nil
}

type quotaReceiptSession struct{ k *quotaTestKeys }

func (s quotaReceiptSession) Identity() quota.Authority { return s.k.authority }
func (s quotaReceiptSession) Close()                    {}
func (s quotaReceiptSession) SignAuthorization(_ context.Context, _ storage.TxPorts, r quota.AuthorizationReceipt) (quota.SignedAuthorization, error) {
	h, e := s.k.q.HashAuthorization(r)
	if e != nil {
		return quota.SignedAuthorization{}, e
	}
	return quota.SignedAuthorization{Receipt: r, Signature: identity.MessageSignature(ed25519.Sign(s.k.device, h[:]))}, nil
}
func newQuotaFixture(t *testing.T, extra ...string) *quotaFixture {
	t.Helper()
	h := newEngineFixture(t, extra...)
	k := &quotaTestKeys{auditKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{89}, 32)), device: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, 32))}
	t.Cleanup(func() { clear(k.auditKey); clear(k.device) })
	ap := identity.IdentityPublicKey(k.auditKey[32:])
	aid := identity.IdentityKeyID(ap)
	dp := identity.IdentityPublicKey(k.device[32:])
	did := identity.IdentityKeyID(dp)
	deviceID := hex.EncodeToString(did[:])
	k.authority = quota.Authority{InstanceID: h.f.source.Ref.Wallet.InstanceID, Environment: "test", Actor: core.RoleLocal, DeviceID: deviceID, KeyID: did, Version: 1}
	_, e := h.f.s.db.Exec("UPDATE instance_initial_identities SET audit_public_key=?,audit_key_id=?,device_public_key=?,device_key_id=?", ap[:], aid[:], dp[:], did[:])
	checkError(t, e, nil)
	ref := (identity.InstanceIdentityRecord{InstanceID: k.authority.InstanceID}).DeviceSecret()
	_, _, _, encrypted := secretFixtures(t)
	encrypted.Purpose = secret.PurposeDeviceAudit
	checkError(t, h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		if _, e := tx.Secrets().Put(tx.Context(), ref, nil, encrypted); e != nil {
			return e
		}
		return tx.Identity().CreateDevice(tx.Context(), identity.DeviceCredential{Ref: identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: k.authority.InstanceID, DeviceID: deviceID}, CredentialVersion: 1}, SubjectInstanceID: k.authority.InstanceID, NodeRole: core.RoleLocal, Key: identity.CredentialKey{PublicKey: dp, KeyID: did}, Status: identity.CredentialActive, SecretRef: ref, SecretVersion: 1, RecordVersion: repoVersion()})
	}), nil)
	k.a, e = canonical.NewAuditCodec()
	checkError(t, e, nil)
	k.j, e = canonical.NewCriticalCodec()
	checkError(t, e, nil)
	k.q, e = canonical.NewAuthorizationCodec()
	checkError(t, e, nil)
	as, e := auditapp.New(k.a, h.f.deps.Now)
	checkError(t, e, nil)
	js, e := journalapp.New(k.j, k.a, h.f.deps.Now)
	checkError(t, e, nil)
	xc, e := canonical.NewExposureCodec()
	checkError(t, e, nil)
	sc, e := canonical.NewSettlementCodec()
	checkError(t, e, nil)
	d := quotaapp.Dependencies{Exposures: xc, Settlements: sc, ExposureRuntime: k, Unsigned: chainadapter.EIP1559UnsignedCodec{}, Store: h.f.s, Policy: h.engine, Runtime: k, Codec: k.q, IdentityCodec: h.f.codec, Audit: as, AuditRuntime: k, Journal: js, JournalRuntime: k, Destinations: []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, Lifetime: 5 * time.Minute, Now: h.f.deps.Now}
	service, e := quotaapp.New(d)
	checkError(t, e, nil)
	return &quotaFixture{h, d, service, k, secret.InstanceUnlockLease{InstanceID: k.authority.InstanceID, Token: [32]byte{1}}}
}
func quotaCounts(t *testing.T, s *Store) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, table := range []string{"quota_heads", "quota_entries", "authorization_receipts", "quota_releases", "audit_heads", "signed_audit_events", "event_outbox", "critical_journal_heads", "signed_critical_records", "exposure_receipts", "signing_gate_records", "quota_settlements"} {
		var n int
		checkError(t, s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&n), nil)
		out[table] = n
	}
	return out
}
func TestQuotaReserveRealPolicyReceiptAtomicRetryAndRestart(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	ctx := context.Background()
	p := q.h.confirmed(t, evm.TrustedContractCall, "reserved")
	signed, e := q.service.Reserve(ctx, q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if signed.Receipt.Reservation.EVM.Token != nil || signed.Receipt.Kind != "agent" {
		t.Fatal("lost accounting")
	}
	before := quotaCounts(t, q.h.f.s)
	same, e := q.service.Reserve(ctx, q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if !reflect.DeepEqual(signed, same) || !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
		t.Fatal("retry duplicated")
	}
	checkError(t, q.h.f.s.Close(ctx), nil)
	q.h.f.s = openStore(t, q.h.f.opts)
	checkError(t, q.h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		old, e := tx.Quota().Authorization(tx.Context(), p.Job.Ref)
		if e == nil && !reflect.DeepEqual(old, signed) {
			t.Fatal("receipt changed")
		}
		return e
	}), nil)
}
func TestQuotaReserveConcurrentIncludesOtherReservations(t *testing.T) {
	q := newQuotaFixture(t)
	rules := q.h.fields.Rules.EVM[0]
	rules.NativeValue.PerTransaction = quotaNumber("150")
	rules.NativeValue.PerWindow = quotaNumber("150")
	q.h.fields.Rules.EVM[0] = rules
	q.h.activate(t, q.h.fields)
	a := q.h.confirmed(t, evm.NativeTransfer, "a")
	b := q.h.confirmed(t, evm.NativeTransfer, "b")
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, p := range []evm.PreparedRecord{a, b} {
		wg.Add(1)
		go func(p evm.PreparedRecord) {
			defer wg.Done()
			_, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
			results <- e
		}(p)
	}
	wg.Wait()
	close(results)
	ok, denied := 0, 0
	for e := range results {
		if e == nil {
			ok++
		} else if errors.Is(e, quota.Insufficient) {
			denied++
		} else {
			t.Fatal(e)
		}
	}
	if ok != 1 || denied != 1 {
		t.Fatalf("ok=%d denied=%d", ok, denied)
	}
}
func TestQuotaReserveEveryWriteFaultRollsBack(t *testing.T) {
	for _, table := range []string{"quota_heads", "quota_entries", "authorization_receipts", "audit_heads", "signed_audit_events", "event_outbox", "critical_journal_heads", "signed_critical_records"} {
		t.Run(table, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p := q.h.confirmed(t, evm.ERC20Transfer, "fault")
			before := quotaCounts(t, q.h.f.s)
			_, e := q.h.f.s.db.Exec("CREATE TRIGGER fail_quota BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT,'test'); END")
			checkError(t, e, nil)
			out, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
			if e == nil || out.Signature != (identity.MessageSignature{}) {
				t.Fatal("published partial result")
			}
			if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
				t.Fatal("partial commit")
			}
		})
	}
}
func TestQuotaCancelReleasesReservationWithNonceAndAudit(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	p := q.h.confirmed(t, evm.NativeTransfer, "cancel-quota")
	_, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
	checkError(t, e, nil)
	p.Job.Version = 3
	request := abortRequest(t, q.h.f, p, evm.AbortCancel, "abort-cancel-quota")
	aborter := abortService(t, q.h.f, nil)
	_, e = aborter.Abort(context.Background(), request)
	checkError(t, e, core.ErrAuthorizationUnavailable)
	_, e = q.service.Abort(context.Background(), q.lease, aborter, request)
	checkError(t, e, nil)
	checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		v, e := tx.Quota().Get(tx.Context(), p.Job.Ref)
		if e != nil {
			return e
		}
		if v.State != quota.Released {
			t.Fatal("not released")
		}
		_, e = tx.Quota().Authorization(tx.Context(), p.Job.Ref)
		return e
	}), nil)
	before := quotaCounts(t, q.h.f.s)
	_, e = q.service.Abort(context.Background(), q.lease, aborter, request)
	checkError(t, e, nil)
	if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
		t.Fatal("repeated cancellation")
	}
	_, e = q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
	if e == nil {
		t.Fatal("revived reservation")
	}
	c := q.h.confirmed(t, evm.NativeTransfer, "reused")
	n, _ := c.Plan.Parameters().Nonce.Uint64()
	old, _ := p.Plan.Parameters().Nonce.Uint64()
	if n != old || c.NonceGeneration != p.NonceGeneration+1 {
		t.Fatal("lost hole")
	}
}
func TestQuotaExpireBeforePlanDeadlineAndGateIsBlocked(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	p := q.h.confirmed(t, evm.NativeTransfer, "expire-quota")
	a, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
	checkError(t, e, nil)
	now := a.Receipt.Reservation.ValidUntil.Add(time.Second)
	q.d.Now = func() time.Time { return now }
	q.d.Audit, e = auditapp.New(q.keys.a, q.d.Now)
	checkError(t, e, nil)
	s, e := quotaapp.New(q.d)
	checkError(t, e, nil)
	p.Job.Version = 3
	request := abortRequest(t, q.h.f, p, evm.AbortExpire, "abort-expire-quota")
	_, e = s.Abort(context.Background(), q.lease, abortService(t, q.h.f, &now), request)
	checkError(t, e, nil)
	checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { _, e := tx.Quota().Authorization(tx.Context(), p.Job.Ref); return e }), nil)
}

func TestQuotaReserveCommitUnknownKeepsOriginalIdentity(t *testing.T) {
	for _, mode := range []string{"commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p := q.h.confirmed(t, evm.NativeTransfer, "unknown-quota")
			native := q.h.f.s.connector.native
			q.h.f.s.db.SetMaxIdleConns(0)
			if mode == "commit" {
				q.h.f.s.connector.native = commitAckDriver{native}
			} else {
				q.h.f.s.connector.native = beforeCommitFailureDriver{native}
			}
			out, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
			checkError(t, e, core.ErrCommitUnknown)
			if out.Signature != (identity.MessageSignature{}) {
				t.Fatal("published unknown commit")
			}
			q.h.f.s.connector.native = native
			var saved quota.SignedAuthorization
			e = q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				var e error
				saved, e = tx.Quota().Authorization(tx.Context(), p.Job.Ref)
				return e
			})
			if mode == "commit" {
				checkError(t, e, nil)
			} else {
				checkError(t, e, core.ErrNotFound)
			}
			restored, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
			checkError(t, e, nil)
			if mode == "commit" && !reflect.DeepEqual(saved, restored) {
				t.Fatal("duplicate authorization")
			}
			if quotaCounts(t, q.h.f.s)["quota_entries"] != 1 {
				t.Fatal("duplicate quota")
			}
		})
	}
}
func TestQuotaCancelEveryNewWriteFaultRollsBack(t *testing.T) {
	for _, table := range []string{"quota_heads", "quota_entries", "quota_releases", "signed_audit_events", "event_outbox"} {
		t.Run(table, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p := q.h.confirmed(t, evm.NativeTransfer, "abort-fault")
			_, e := q.service.Reserve(context.Background(), q.lease, p.Job.Ref)
			checkError(t, e, nil)
			before := quotaCounts(t, q.h.f.s)
			event := "INSERT"
			if table == "quota_heads" || table == "quota_entries" {
				event = "UPDATE"
			}
			_, e = q.h.f.s.db.Exec("CREATE TRIGGER fail_quota_release BEFORE " + event + " ON " + table + " BEGIN SELECT RAISE(ABORT,'test'); END")
			checkError(t, e, nil)
			p.Job.Version = 3
			request := abortRequest(t, q.h.f, p, evm.AbortCancel, "abort-fault-request")
			_, e = q.service.Abort(context.Background(), q.lease, abortService(t, q.h.f, nil), request)
			if e == nil {
				t.Fatal("fault accepted")
			}
			if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
				t.Fatal("partial release")
			}
			checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				v, e := tx.Transactions().GetJob(tx.Context(), p.Job.Ref)
				if e == nil && (string(v.State) != "AGENT_CONFIRMED" || v.Version != 3) {
					t.Fatal("job changed")
				}
				return e
			}), nil)
		})
	}
}
func TestQuotaReceiptAndUsageTamperingFailClosed(t *testing.T) {
	for _, kind := range []string{"receipt", "entry"} {
		t.Run(kind, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			a := q.h.confirmed(t, evm.NativeTransfer, "tampered")
			b := q.h.confirmed(t, evm.NativeTransfer, "following")
			_, e := q.service.Reserve(context.Background(), q.lease, a.Job.Ref)
			checkError(t, e, nil)
			table := "authorization_receipts"
			if kind == "entry" {
				table = "quota_entries"
			}
			_, e = q.h.f.s.db.Exec("UPDATE " + table + " SET encoded=x'01'")
			checkError(t, e, nil)
			out, e := q.service.Reserve(context.Background(), q.lease, b.Job.Ref)
			if e == nil || out.Signature != (identity.MessageSignature{}) {
				t.Fatal("tampered ledger allowed")
			}
		})
	}
}

func (k *quotaTestKeys) BeginExposure(context.Context, secret.InstanceUnlockLease) (quotaapp.ExposureSession, error) {
	return quotaExposureSession{k}, nil
}

type quotaExposureSession struct{ k *quotaTestKeys }

func (s quotaExposureSession) Identity() quota.Authority { return s.k.authority }
func (s quotaExposureSession) Close()                    {}
func (s quotaExposureSession) SignExposure(_ context.Context, _ storage.TxPorts, r quota.ExposureReceipt) (quota.SignedExposure, error) {
	c, _ := canonical.NewExposureCodec()
	h, e := c.HashExposure(r)
	if e != nil {
		return quota.SignedExposure{}, e
	}
	return quota.SignedExposure{Receipt: r, Signature: identity.MessageSignature(ed25519.Sign(s.k.device, h[:]))}, nil
}
