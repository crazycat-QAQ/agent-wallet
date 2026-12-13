//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	rm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type commitDrop struct {
	*protectedKeygen
	drop *atomic.Bool
}

func (g commitDrop) Activate(c context.Context, tx storage.TxPorts, r m.Record, v wm.CreationMaterial) error {
	e := g.protectedKeygen.Activate(c, tx, r, v)
	if e == nil {
		g.drop.Store(true)
	}
	return e
}
func nodesFor(f *peerPairFixture) (*protectedKeygen, *protectedKeygen) {
	return f.a.provider.(taskHost).TaskParticipant().Keygen().(*protectedKeygen), f.b.provider.(taskHost).TaskParticipant().Keygen().(*protectedKeygen)
}
func TestRealCMPRecoversPolicyCommitAfterLostReceipt(t *testing.T) {
	f, q := protectedTask(t)
	a, b := nodesFor(f)
	drop := new(atomic.Bool)
	client := creationEndpoint(t, f, a, commitDrop{b, drop}, func(h *transport.TaskTransport) peertls.MPCHandler { return &taskCommitFault{handler: h, drop: drop} })
	if e := client.Run(context.Background(), q.ID); e == nil {
		t.Fatal("lost receipt reported success")
	}
	v, as, r := storedCandidate(t, f.a, q)
	w, bs, _ := storedCandidate(t, f.b, q)
	if as != core.WalletCommitting || bs != core.WalletActive || w.ConfigID != v.ConfigID {
		t.Fatal("commit gap", as, bs)
	}
	freshA, e := newProtectedKeygen(f.a.s, f.a.f.keys, core.RoleLocal, recoveryInventory(f.a.s, f.a.f.cfg).Files)
	if e != nil {
		t.Fatal(e)
	}
	freshB, e := newProtectedKeygen(f.b.s, f.b.f.keys, core.RolePolicy, recoveryInventory(f.b.s, f.b.f.cfg).Files)
	if e != nil {
		t.Fatal(e)
	}
	recover := creationEndpoint(t, f, freshA, freshB, nil)
	for i := 0; i < 2; i++ {
		if e = recover.Run(context.Background(), q.ID); e != nil {
			t.Fatal("resume", e)
		}
	}
	v2, state, r2 := storedCandidate(t, f.a, q)
	if state != core.WalletActive || v2 != v || r != r2 {
		t.Fatal("changed original root or session")
	}
}

type stageFault struct {
	*protectedKeygen
	algorithm mpc.Protocol
}

func (g stageFault) Execute(c context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
	return g.algorithm.Execute(c, d, io)
}
func TestRealCMPAsymmetricCandidateAndLostResult(t *testing.T) {
	for _, both := range []bool{false, true} {
		name := "only-policy"
		if both {
			name = "both-stored"
		}
		t.Run(name, func(t *testing.T) {
			f, q := protectedTask(t)
			a, b := nodesFor(f)
			saved := make(chan struct{})
			aa, _ := tauruscmp.NewKeygen(core.RoleLocal, func(c context.Context, d m.Descriptor, i mpc.ConfigInfo, plain secret.SecretBytes) error {
				if both {
					if e := a.Stage(c, d, i, plain); e != nil {
						return e
					}
				}
				select {
				case <-saved:
				case <-c.Done():
					return c.Err()
				}
				return core.ErrWalletCreationUncertain
			})
			bb, _ := tauruscmp.NewKeygen(core.RolePolicy, func(c context.Context, d m.Descriptor, i mpc.ConfigInfo, plain secret.SecretBytes) error {
				e := b.Stage(c, d, i, plain)
				close(saved)
				return e
			})
			client := creationEndpoint(t, f, stageFault{a, aa}, stageFault{b, bb}, nil)
			ctx := storage.PeerAdmission(context.Background())
			if e := client.Run(ctx, q.ID); e == nil {
				t.Fatal("fault should leave A uncertain")
			}
			bv, bs, br := storedCandidate(t, f.b, q)
			if bs != core.WalletBackupReady {
				t.Fatal(bs)
			}
			if both {
				if e := client.Run(ctx, q.ID); e != nil {
					t.Fatal("same attempt recovery", e)
				}
				av, as, ar := storedCandidate(t, f.a, q)
				if as != core.WalletActive || av.ConfigID != bv.ConfigID || ar.State != m.Unknown || ar.Descriptor != br.Descriptor {
					t.Fatal("lost-result evidence did not reconcile")
				}
			} else {
				if e := client.Run(ctx, q.ID); e == nil {
					t.Fatal("single candidate promoted")
				}
				for _, h := range []*pairingHTTP{f.a, f.b} {
					e := h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
						c := tx.Context()
						row, e := tx.OwnerTasks().Get(c, h.f.cfg.InstanceID, q.ID)
						if e != nil {
							return e
						}
						if row.SessionID != br.Descriptor.Scope.SessionID {
							return core.ErrScopeMismatch
						}
						ev, e := tx.MPCSessions().LatestKeygen(c, storage.KeygenReportScope{WalletID: q.Wallet.WalletID, BindingHash: br.Descriptor.Scope.WalletBindingHash}, string(q.ID))
						if e != nil {
							return e
						}
						if ev.Kind == "OWNER_REAUTH_REQUIRED" {
							return core.ErrInvalidTransition
						}
						if h == f.a {
							if _, err := tx.MPCConfigs().Candidate(c, row.SessionID); !errors.Is(err, core.ErrNotFound) {
								return core.ErrInvalidTransition
							}
						}
						return nil
					})
					if e != nil {
						t.Fatal(e)
					}
				}
			}
		})
	}
}

type brokenRound struct{ mpc.MessageIO }

func (brokenRound) Send(context.Context, m.Round, []byte) error {
	return core.ErrAuthenticationUnavailable
}

type failFirstRound struct{ *protectedKeygen }

func (g failFirstRound) Execute(c context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
	return g.Protocol.Execute(c, d, brokenRound{io})
}

type observedRetryKeygen struct {
	mpc.Protocol
	outcome chan<- bool
}

func (p observedRetryKeygen) Execute(ctx context.Context, d m.Descriptor, wire mpc.MessageIO) (mpc.Result, error) {
	ctx, stop := context.WithDeadline(ctx, time.UnixMilli(int64(d.ExpiresAt)))
	defer stop()
	r, err := p.Protocol.Execute(ctx, d, wire)
	p.outcome <- err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded))
	return r, err
}

func TestRealCMPSpentGrantPublishesBilateralOwnerAction(t *testing.T) {
	f, q := protectedTask(t)
	a, b := nodesFor(f)
	client := creationEndpoint(t, f, failFirstRound{a}, failFirstRound{b}, nil)
	ctx := storage.PeerAdmission(context.Background())
	if e := client.Run(ctx, q.ID); e == nil {
		t.Fatal("broken wire succeeded")
	}
	var retryErr error
	for i := 0; i < 10; i++ {
		retryErr = client.Run(ctx, q.ID)
		if retryErr == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if retryErr != nil {
		t.Fatal("no bilateral disposition", retryErr)
	}
	var next string
	var original m.Record
	for _, h := range []*pairingHTTP{f.a, f.b} {
		e := h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			c := tx.Context()
			row, e := tx.OwnerTasks().Get(c, h.f.cfg.InstanceID, q.ID)
			if e != nil {
				return e
			}
			r, e := tx.MPCSessions().Get(c, row.SessionID)
			if e != nil {
				return e
			}
			original = r.Record
			ev, e := tx.MPCSessions().LatestKeygen(c, storage.KeygenReportScope{WalletID: q.Wallet.WalletID, BindingHash: r.Record.Descriptor.Scope.WalletBindingHash}, string(q.ID))
			if e != nil {
				return e
			}
			if !ev.StartAllocated || ev.Kind != "OWNER_REAUTH_REQUIRED" || !m.ValidSessionID(ev.SuccessorID) || next != "" && next != ev.SuccessorID {
				return core.ErrInvalidTransition
			}
			next = ev.SuccessorID
			_, e = tx.MPCSessions().Get(c, next)
			if !errors.Is(e, core.ErrNotFound) {
				return core.ErrInvalidTransition
			}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
	}

	inspect := peer.Command{Action: peer.TaskInspect, Instance: f.a.f.cfg.InstanceID, Environment: q.Pair.Environment, PairingID: f.pair, WalletID: q.Wallet.WalletID, Version: 1, OperationID: "observe-real-retirement", Payload: []byte(q.ID)}
	code, view, out := peerOwnerCall(t, f.a, inspect, identity.ActionOwnerTaskRead)
	if code != 200 || !bytes.Contains(view.Payload, []byte("OWNER_REAUTH_REQUIRED")) {
		t.Fatal("Owner status", code, string(out))
	}
	cmd, intent := retryCommand(t, f.a, f.pair, original, next, core.OperationID(next))
	proof := sharedTaskRetryProof(t, q, cmd, intent)
	codec, _ := canonical.NewPeeringCodec()
	raw, _ := codec.EncodePeerCommand(cmd)
	deadlines := make(chan bool, 2)
	good := creationEndpoint(t, f, &protectedKeygen{Protocol: observedRetryKeygen{a.Protocol, deadlines}, MPCCreation: a.MPCCreation},
		&protectedKeygen{Protocol: observedRetryKeygen{b.Protocol, deadlines}, MPCCreation: b.MPCCreation}, nil)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		code, out := h.call(t, h.client, "POST", "/v1/admin/peer-control", raw, proof, "")
		if code != 200 {
			t.Fatal("Owner retry", code, string(out))
		}
		if h == f.a {
			if e := good.Run(ctx, q.ID); e == nil {
				t.Fatal("B had no renewed grant")
			}
		}
	}
	if err := good.Run(ctx, q.ID); err != nil {
		if !errors.Is(err, core.ErrInvalidTransition) || time.Now().UnixMilli() < int64(intent.ValidUntil) {
			t.Fatal("authorized S2", err)
		}
		hitDeadline := false
		for range 2 {
			select {
			case expired := <-deadlines:
				hitDeadline = hitDeadline || expired
			case <-t.Context().Done():
				t.Fatal("missing S2 protocol outcome")
			}
		}
		if !hitDeadline {
			t.Fatal("failure without the signed S2 deadline", err)
		}
		for _, h := range []*pairingHTTP{f.a, f.b} {
			err := h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				c := tx.Context()
				task, e := tx.OwnerTasks().Get(c, h.f.cfg.InstanceID, q.ID)
				if e != nil {
					return e
				}
				record, e := tx.MPCSessions().Get(c, next)
				if e != nil {
					return e
				}
				w, e := tx.Wallets().Get(c, core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID})
				if e != nil {
					return e
				}
				if task.SessionID != next || record.Record.State != m.Unknown || w.State == core.WalletActive ||
					record.Record.Descriptor.ExpiresAt != intent.ValidUntil || record.Record.OutcomeHash != (identity.MessageDigest{}) {
					return core.ErrInvalidTransition
				}
				_, e = tx.MPCConfigs().Candidate(c, next)
				if !errors.Is(e, core.ErrNotFound) {
					return core.ErrInvalidTransition
				}
				return nil
			})
			if err != nil {
				t.Fatal("inconsistent expired S2", h.f.cfg.InstanceID, err)
			}
		}
		t.Log("the signed 60-second S2 grant expired during CMP; both nodes retained the same UNKNOWN session without a candidate")
		return
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		_, ws, r := storedCandidate(t, h, q)
		if ws != core.WalletActive || r.Descriptor.Scope.SessionID != next || r.Descriptor.Scope.Operation.OwnerCommandHash == original.Descriptor.Scope.Operation.OwnerCommandHash {
			t.Fatal("wrong active retry")
		}
	}
}

type backupWriteFault struct {
	storage.UnitOfWork
	mode       string
	files      files.RecoveryStore
	otherSaved chan struct{}
	fail       atomic.Bool
}
type backupFaultTx struct {
	storage.TxPorts
	gate *backupWriteFault
}
type backupFaultRepo struct {
	storage.MPCConfigStore
	gate *backupWriteFault
}

func (f *backupWriteFault) WithinTransaction(ctx context.Context, fn func(storage.TxPorts) error) error {
	return f.UnitOfWork.WithinTransaction(ctx, func(tx storage.TxPorts) error { return fn(backupFaultTx{tx, f}) })
}
func (t backupFaultTx) MPCConfigs() storage.MPCConfigStore {
	return backupFaultRepo{t.TxPorts.MPCConfigs(), t.gate}
}
func (r backupFaultRepo) StoreBackup(ctx context.Context, sid string, p wm.ConfigBackup) error {
	if r.gate.fail.Load() && r.gate.mode == "" {
		select {
		case <-r.gate.otherSaved:
		case <-ctx.Done():
			return ctx.Err()
		}
		return core.ErrStorageFailure
	}
	return r.MPCConfigStore.StoreBackup(ctx, sid, p)
}

type faultFiles struct{ *backupWriteFault }

func (f *backupWriteFault) RecoveryFiles() files.RecoveryStore { return faultFiles{f} }
func (f faultFiles) Put(c context.Context, p rm.Envelope) error {
	if f.mode == "write" && f.fail.Load() {
		return f.failAfterPeer(c)
	}
	return f.files.Put(c, p)
}
func (f faultFiles) Get(c context.Context, id string) (rm.Envelope, error) {
	p, e := f.files.Get(c, id)
	if e == nil && f.mode == "read" && f.fail.Load() {
		if e = f.failAfterPeer(c); !errors.Is(e, core.ErrStorageFailure) {
			return rm.Envelope{}, e
		}
		p.Ciphertext[len(p.Ciphertext)-1] ^= 1
	}
	return p, e
}
func (f *backupWriteFault) failAfterPeer(c context.Context) error {
	select {
	case <-f.otherSaved:
		return core.ErrStorageFailure
	case <-c.Done():
		return c.Err()
	}
}

type faultIndex struct {
	storage.RecoveryRepository
	gate *backupWriteFault
}

func (t backupFaultTx) Recovery() storage.RecoveryRepository {
	return faultIndex{t.TxPorts.Recovery(), t.gate}
}
func (i faultIndex) PutPackage(c context.Context, v rm.Metadata) error {
	if e := i.RecoveryRepository.PutPackage(c, v); e != nil {
		return e
	}
	if i.gate.mode == "index" && i.gate.fail.Load() {
		return i.gate.failAfterPeer(c)
	}
	return nil
}
func TestCreateReadyRequiresRecoveryFile(t *testing.T) {
	for _, mode := range []string{"write", "read", "index"} {
		t.Run(mode, func(t *testing.T) { exerciseCreationBackupRetry(t, mode) })
	}
}
func TestRealCMPRestoresUnverifiedCandidateAfterSeal(t *testing.T) {
	exerciseCreationBackupRetry(t, "")
}
func exerciseCreationBackupRetry(t *testing.T, mode string) {
	a, af := namedNodeFixture(t, core.RoleLocal, "restore-a")
	b, bf := namedNodeFixture(t, core.RolePolicy, "restore-b")
	faulty := &backupWriteFault{UnitOfWork: a, mode: mode, files: a.RecoveryFiles(), otherSaved: make(chan struct{})}
	faulty.fail.Store(true)
	ah, bh := startPairingHTTP(t, faulty, af), startPairingHTTP(t, b, bf)
	ah.unseal(t)
	bh.unseal(t)
	f := &peerPairFixture{a: ah, b: bh}
	q := deliverProtected(t, f, taskDeclaration(t, af, bf))
	ac, bc := nodesFor(f)
	bb, _ := tauruscmp.NewKeygen(core.RolePolicy, func(c context.Context, d m.Descriptor, i mpc.ConfigInfo, v secret.SecretBytes) error {
		e := bc.Stage(c, d, i, v)
		close(faulty.otherSaved)
		return e
	})
	client := creationEndpoint(t, f, ac, stageFault{bc, bb}, nil)
	c := storage.PeerAdmission(context.Background())
	if e := client.Run(c, q.ID); e == nil {
		t.Fatal("missing backup accepted")
	}
	original, state, r := storedCandidate(t, ah, q)
	if state != core.WalletMaterialStaged || r.State != m.Unknown {
		t.Fatal("did not preserve candidate")
	}
	var digest [32]byte
	if mode != "" {
		e := a.WithinTransaction(c, func(tx storage.TxPorts) error {
			v, e := tx.MPCConfigs().Backup(tx.Context(), r.Descriptor.Scope.SessionID)
			if e != nil {
				return e
			}
			digest = v.Package.Hash()
			if v.Verified || v.FileVerifiedAt != 0 {
				return core.ErrInvalidTransition
			}
			ref := core.WalletRef{InstanceID: af.cfg.InstanceID, WalletID: q.Wallet.WalletID}
			if _, e = tx.Recovery().Package(tx.Context(), ref, hex.EncodeToString(digest[:])); !errors.Is(e, core.ErrNotFound) {
				return core.ErrInvalidTransition
			}
			_, e = tx.Peering().GetVersion(tx.Context(), ref.InstanceID, peer.CreationRecord, string(q.ID), 1)
			if !errors.Is(e, core.ErrNotFound) {
				return core.ErrInvalidTransition
			}
			return nil
		})
		if e != nil {
			t.Fatal("failed backup advanced", e)
		}
	}
	faulty.fail.Store(false)
	if e := af.keys.InstanceLocker().Seal(c, af.cfg.InstanceID); e != nil {
		t.Fatal(e)
	}
	ah.unsealOperation(t, "unseal-for-backup")
	if e := client.Run(c, q.ID); e == nil {
		t.Fatal("reconstructed secret without local input")
	}
	// The scheduler persists the failed attempt across a container restart.
	claim := storage.WorkClaim{Instance: af.cfg.InstanceID, Worker: "wallet-task", Job: string(q.ID), Resource: "wallet:" + string(q.Wallet.WalletID), Token: "failed"}
	now := time.Now().UTC().Truncate(time.Millisecond)
	checkLease := func(backoff bool) {
		t.Helper()
		if err := a.WithinTransaction(c, func(tx storage.TxPorts) error {
			lease, held, err := tx.Work().Acquire(tx.Context(), claim, now, now.Add(time.Minute))
			if err != nil {
				return err
			}
			if !held {
				return core.ErrInvalidTransition
			}
			var next time.Time
			if backoff {
				next = now.Add(5 * time.Minute)
			}
			return tx.Work().Finish(tx.Context(), lease, now, next)
		}); err != nil {
			t.Fatalf("claim original task (backoff=%t): %v", backoff, err)
		}
	}
	checkLease(true)
	body, proof := signOwnerTask(t, q)
	if status, raw := ah.taskPost(t, "submit", body, proof, ah.boxes[q.ID], nil); status != 200 {
		t.Fatal(status, string(raw))
	}
	claim.Token = "resumed"
	checkLease(false)
	if e := client.Run(c, q.ID); e != nil {
		t.Fatal("resume after redelivery", e)
	}
	after, state, rec := storedCandidate(t, ah, q)
	if mode != "" {
		e := a.WithinTransaction(c, func(tx storage.TxPorts) error {
			v, e := tx.MPCConfigs().Backup(tx.Context(), rec.Descriptor.Scope.SessionID)
			if e != nil {
				return e
			}
			if v.Package.Hash() != digest || v.FileVerifiedAt == 0 {
				return core.ErrScopeMismatch
			}
			return nil
		})
		if e != nil {
			t.Fatal("new packet or missing verification", e)
		}
	}
	if after != original || rec != r || state != core.WalletActive {
		t.Fatal("replaced original material")
	}
	for _, side := range []struct {
		h        *pairingHTTP
		password string
	}{{ah, "test wallet A"}, {bh, "test wallet B"}} {
		inspectOnlineConfig(t, side.h, q, side.password)
	}
}
func inspectOnlineConfig(t *testing.T, h *pairingHTTP, q p.OwnerTask, password string) {
	t.Helper()
	c := storage.PeerAdmission(context.Background())
	ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	pwd := managementTestSecret(t, password)
	l, e := h.f.keys.WalletLocker().Unlock(c, ref, secret.UnlockRequest{Password: pwd, Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeMPCConfig}}})
	if e != nil {
		t.Fatal(e)
	}
	handle, e := h.f.keys.Wallets().Open(c, ref, l)
	if e != nil {
		t.Fatal(e)
	}
	defer handle.Destroy()
	inspectOpenedConfig(t, h, q, password, handle)
}
func inspectOpenedConfig(t *testing.T, h *pairingHTTP, q p.OwnerTask, password string, handle secret.WalletKeyHandle) {
	t.Helper()
	c := storage.PeerAdmission(context.Background())
	v, _, r := storedCandidate(t, h, q)
	ref := handle.Ref()
	id := hex.EncodeToString(v.ConfigID[:])
	aad := secret.SecretAAD{Secret: secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID}, Type: secret.SecretMPCConfig, LogicalKey: id}, Environment: q.Wallet.Environment, NodeRole: h.f.cfg.NodeRole, KeyRef: q.Wallet.KeyRef, ActiveConfigID: id, DataKeyVersion: 1, EnvelopeVersion: 1}
	var online secret.EncryptedSecretEnvelope
	e := h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		active, e := tx.MPCConfigs().Active(tx.Context(), ref)
		if e != nil || active.Config != v.ConfigID {
			return core.ErrWalletCreationUncertain
		}
		online, _, e = tx.Secrets().Get(tx.Context(), aad.Secret)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	plain, e := newEnvelopeCipher().Decrypt(c, online, aad, handle)
	if e != nil {
		t.Fatal(e)
	}
	defer plain.Destroy()
	scope, e := mpc.ConfigScopeFor(r.Descriptor, h.f.cfg.NodeRole)
	if e != nil {
		t.Fatal(e)
	}
	info, e := tauruscmp.InspectActiveConfig(c, scope, plain, v.ConfigID)
	if e != nil || info.RootPublicKey != v.RootPublic {
		t.Fatal("active Config cannot reopen", e)
	}
	// Look for pieces of the complete plaintext as well as local input canaries
	// in both SQLite and its journal; never print any of those bytes.
	keyByte := byte(18)
	if h.f.cfg.NodeRole == core.RolePolicy {
		keyByte = 87
	}
	base := filepath.Join(h.f.cfg.DataDirectory, localfs.DatabaseFileName)
	for _, path := range []string{base, base + "-wal"} {
		data, e := os.ReadFile(path)
		if errors.Is(e, os.ErrNotExist) && path != base {
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(data, []byte(password)) || bytes.Contains(data, bytes.Repeat([]byte{keyByte}, 32)) {
			t.Fatal("local secret in database or journal")
		}
		if e = plain.Use(func(raw []byte) error {
			if bytes.Contains(data, raw) {
				return core.ErrSecretEncoding
			}
			for i := len(raw) / 3; i+64 < len(raw); i += 512 {
				if bytes.Contains(data, raw[i:i+64]) {
					return core.ErrSecretEncoding
				}
			}
			return nil
		}); e != nil {
			t.Fatal("unencrypted native Config in database or journal")
		}
		clear(data)
	}
}
