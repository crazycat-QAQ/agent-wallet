//go:build linux || darwin

package composition

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupkey"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	cmp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestW1AuthorityRestartLossAndOldSnapshot(t *testing.T) { runMPCSign(t, true, "authority-drill") }

// Observe the real authenticated mTLS reservation call without substituting
// its decision. HTTP may deliberately report uncertainty to the Agent.
type observingPolicy struct {
	taskHost
	results chan error
}

func (h *observingPolicy) HandleSigning(c context.Context, from p.TransportIdentity, id string, q peer.PeerRequest, raw []byte) (peer.Result, error) {
	out, e := h.taskHost.(p.SigningReceiver).HandleSigning(c, from, id, q, raw)
	h.results <- e
	return out, e
}
func exerciseAuthorityRestart(t *testing.T, f *peerPairFixture, q pairing.OwnerTask, ref job.JobRef, raw []byte, server *peertls.Server, snapshot, reservedSnapshot string, sim *apiChain, rpc string, unlock func(*pairingHTTP, string), prepare func(string) (string, string, []byte, []byte), post func(string, []byte, []byte) (int, []byte), auditFault *auditAckFault) {
	t.Helper()
	c := storage.PeerAdmission(context.Background())
	ref.Wallet.InstanceID = f.b.f.cfg.InstanceID
	cfg := f.b.f.cfg
	pid := server.Address()
	chainScope := audit.Chain{Wallet: ref.Wallet, Environment: ref.Environment, Actor: core.RolePolicy}
	var head journal.Head
	if e := f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		var e error
		head, e = tx.Journal().Head(tx.Context(), chainScope)
		return e
	}); e != nil || head.Sequence == 0 {
		t.Fatal("missing independent journal reference", e)
	}
	anchor := recovery.TrustedJournalHead{Wallet: ref.Wallet.WalletID, Sequence: head.Sequence, Hash: hex.EncodeToString(head.Hash[:])}
	before := readPolicySignLedger(t, f.b.s, ref)
	if !before.Gate || before.State != quota.Exposed {
		t.Fatal("missing original committed gate")
	}
	stop := func() {
		if e := server.Close(c); e != nil {
			t.Fatal(e)
		}
		f.b.policyNode.Close()
		if e := f.b.f.keys.Close(c); e != nil {
			t.Fatal(e)
		}
		if e := f.b.s.(*sqlite.Store).Close(c); e != nil {
			t.Fatal(e)
		}
	}
	stop()
	opts := sqlite.Options{Directory: localfs.Options{Path: cfg.DataDirectory, ExistingOnly: true, DevelopmentMode: true}}
	boot := func(label string, opt sqlite.Options, anchors []recovery.TrustedJournalHead, blocked bool) *observingPolicy {
		db, e := sqlite.Open(c, opt)
		if e != nil {
			t.Fatal(label, e)
		}
		if e = db.VerifyAuthorityState(c, cfg.InstanceID, cfg.NodeRole, cfg.Environment, anchors); e != nil {
			t.Fatal(label, e)
		}
		if got := db.AuthorityStatus(core.RolePolicy); (got == core.ErrPolicyStateRecoveryBlocked.Error()) != blocked {
			t.Fatal(label, got)
		}
		next := *f.b.f
		next.cfg = cfg
		next.keys, e = NewKeyRuntime(db, cfg.InstanceID, cfg)
		if e != nil {
			t.Fatal(e)
		}
		// The normal run command interrupts orphaned math sessions before listening.
		if e = db.WithinTransaction(c, func(tx storage.TxPorts) error {
			return tx.MPCSessions().Interrupt(tx.Context(), identity.MessageTime(time.Now().UnixMilli()))
		}); e != nil {
			t.Fatal(e)
		}
		oldPin := f.b.pin
		f.b = startPairingHTTP(t, db, &next)
		f.b.pin = oldPin
		f.b.unsealOperation(t, "boot-"+label)
		if label != "event-delivery" {
			f.b.policyNode.quotaWorker.Close()
		}
		unlock(f.b, "lease-"+label)
		obs := &observingPolicy{f.b.provider.(taskHost), make(chan error, 4)}
		tr, e := newWalletTaskTransport(db, obs, cfg, obs.TaskParticipant().Keygen())
		if e != nil {
			t.Fatal(e)
		}
		protocol, e := newMPCSignProtocol(next.keys, obs.TaskParticipant(), cfg.NodeRole)
		if e != nil {
			t.Fatal(e)
		}
		tr.UseSignProtocol(protocol)
		pc, _ := cc.NewPeeringCodec()
		ic, _ := cc.New()
		server, e = peertls.StartWithMPC(c, pid, obs, pc, ic, tr)
		if e != nil {
			t.Fatal(e)
		}
		return obs
	}
	watch := boot("normal", opts, []recovery.TrustedJournalHead{anchor}, false)
	if after := readPolicySignLedger(t, f.b.s, ref); after != before {
		t.Fatal("restart changed the original request or exposure")
	}
	reader, closeReader, e := newEVMChainEvidence(c, cfg.EVMRPCProfiles[0])
	if e != nil {
		t.Fatal(e)
	}
	defer closeReader()
	verifiers := map[chain.Selection]ports.ChainEvidenceVerifier{cfg.EVMRPCProfiles[0].Selection: reader}
	clientBroadcastRaw(t, rpc, "0x"+hex.EncodeToString(raw))
	var winner types.Transaction
	if e = winner.UnmarshalBinary(raw); e != nil || winner.Nonce() != 9 || winner.Value().String() != "50000000000000000" {
		t.Fatal("W1 transaction", e)
	}
	sim.set(&winner, 3)
	for range 2 {
		if e = f.b.provider.(taskHost).TaskParticipant().ReconcilePolicyQuota(c, ref, verifiers); e != nil {
			t.Fatal("resume original task", e)
		}
	}
	settled := readPolicySignLedger(t, f.b.s, ref)
	if settled.State != quota.Settled || settled.JournalSeq != before.JournalSeq+1 {
		t.Fatal("expected exactly one settlement", settled)
	}
	if auditFault != nil {
		id := quota.EventID(ref, "mpc-settle")
		assertOutboxPending(t, f, chainScope, id)
		stop()
		boot("event-delivery", opts, nil, false)
		exerciseAuditReplay(t, f, chainScope, id, auditFault)
		if e := f.b.provider.(taskHost).TaskParticipant().ReconcilePolicyQuota(c, ref, verifiers); e != nil {
			t.Fatal(e)
		}
		if after := readPolicySignLedger(t, f.b.s, ref); after != settled {
			t.Fatal("delivery changed original settlement", settled, after)
		}
		stop()
		return
	}
	// Inject loss in this W1 test directory after a successful startup.
	// The running verifier must fence B before the next ordinary reservation.
	corrupt, e := sql.Open("sqlite", filepath.Join(cfg.DataDirectory, localfs.DatabaseFileName))
	if e != nil {
		t.Fatal(e)
	}
	changed, e := corrupt.Exec("DELETE FROM mpc_quota_entries WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID)
	if e != nil {
		t.Fatal(e)
	}
	nrows, e := changed.RowsAffected()
	if e != nil || nrows != 1 {
		t.Fatal("missing fault target", nrows, e)
	}
	if e = corrupt.Close(); e != nil {
		t.Fatal(e)
	}
	awaitMaintenance(t, f.b, "critical-journal", func(tx storage.TxPorts) (bool, error) {
		return f.b.s.(*sqlite.Store).AuthorityStatus(core.RolePolicy) == core.ErrPolicyStateRecoveryBlocked.Error(), nil
	})
	_, path, body, sig := prepare("deny-live-gap")
	post(path, body, sig)
	select {
	case e := <-watch.results:
		if !errors.Is(e, core.ErrPolicyStateRecoveryBlocked) {
			t.Fatal("unfenced B", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing blocked peer request")
	}

	stop()
	// Independent disaster directories prevent one case's marker from proving another.
	base := opts.Directory.Path
	for _, label := range []string{"known-old", "known-loss", "trusted-head-gap"} {
		dir := filepath.Join(filepath.Dir(base), label)
		if e = os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		opts.Directory.Path = dir
		cfg.DataDirectory = dir
		cfg.DevelopmentMode = true
		var anchors []recovery.TrustedJournalHead
		switch label {
		case "known-loss":
			opts.AuthorityLoss = core.RolePolicy
			if _, err := sqlite.Open(c, opts); !errors.Is(err, core.ErrPolicyStateRecoveryBlocked) {
				t.Fatal("empty authority signed or silently initialized", err)
			}
			opts.AuthorityLoss = "" // remount only the last surviving old image, without repeating the flag
		case "known-old":
			opts.AuthorityLoss = core.RolePolicy
		case "trusted-head-gap":
			opts.AuthorityLoss = ""
			anchors = []recovery.TrustedJournalHead{anchor}
		}
		imagePath := snapshot
		if label == "known-old" {
			imagePath = reservedSnapshot
		}
		image, e := os.ReadFile(imagePath)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, localfs.DatabaseFileName), image, 0600); e != nil {
			t.Fatal(e)
		}
		obs := boot(label, opts, anchors, true)
		if label == "known-old" {
			old := readPolicySignLedger(t, f.b.s, ref)
			if old.State != quota.Reserved || old.Gate || old.Entries != 1 {
				t.Fatal("expected snapshot before W1 gate", old)
			}
			for range 2 {
				err := obs.TaskParticipant().ReconcilePolicyQuota(c, ref, verifiers)
				after := readPolicySignLedger(t, f.b.s, ref)
				if !errors.Is(err, core.ErrPolicyStateRecoveryBlocked) || after != old {
					t.Fatalf("stale reservation reconciled: state=%s, error=%v", after.State, err)
				}
			}
		}
		verifyIsolatedPolicyBackup(t, c, f.b, ref.Wallet, base)
		id, path, body, sig := prepare("deny-" + label)
		code, reply := post(path, body, sig)
		if !strings.Contains(string(reply), core.ErrPolicyStateRecoveryBlocked.Error()) || code == 200 && strings.Contains(string(reply), `"authorization_status":"EXPOSED"`) {
			t.Fatalf("%s returned a signature", label)
		}
		select {
		case err := <-obs.results:
			if !errors.Is(err, core.ErrPolicyStateRecoveryBlocked) {
				t.Fatal(label, "wrong denial", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal(label, "request did not reach B")
		}
		if e = f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			lookup := ref
			lookup.RequestID = id
			if _, e := tx.Quota().Get(tx.Context(), lookup); !errors.Is(e, core.ErrNotFound) {
				return core.ErrInvalidTransition
			}
			if _, e := tx.Peering().Get(tx.Context(), cfg.InstanceID, peer.SpendAuthorization, id); !errors.Is(e, core.ErrNotFound) {
				return core.ErrInvalidTransition
			}
			if label != "known-old" {
				if _, e := tx.Quota().Get(tx.Context(), ref); !errors.Is(e, core.ErrNotFound) {
					return core.ErrInvalidTransition
				}
			}
			return nil
		}); e != nil {
			t.Fatal("unexpected reservation on old database", e)
		}
		stop()
	}
}
func verifyIsolatedPolicyBackup(t *testing.T, c context.Context, h *pairingHTTP, ref core.WalletRef, sourceDirectory string) {
	t.Helper()
	files := localfs.NewRecoveryFiles(localfs.Options{Path: sourceDirectory + ".recovery-packages", DevelopmentMode: true})
	verifyConfigPackage(t, c, h, ref, files.Get)
}

func verifyConfigPackage(t *testing.T, c context.Context, h *pairingHTTP, ref core.WalletRef, get func(context.Context, string) (recovery.Envelope, error)) {
	t.Helper()
	var id mpc.BackupIdentity
	var packageID string
	e := h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		rec, mat, e := tx.MPCConfigs().ActiveSource(tx.Context(), ref)
		if e != nil {
			return e
		}
		packageID = hex.EncodeToString(mat.Backup[:])
		meta, e := tx.Recovery().Package(tx.Context(), ref, packageID)
		if e != nil {
			return e
		}
		scope, e := mpc.ConfigScopeFor(rec.Descriptor, h.f.cfg.NodeRole)
		if e != nil {
			return e
		}
		i := meta.Identity.MPC
		id = mpc.BackupIdentity{Scope: scope, Protection: i.Protection, CreationID: i.Creation, SessionID: i.Session, CreatedAt: i.CreatedAt, ConfigID: mat.Config, Root: mat.Public.Root, ChainHash: mat.Public.Chain}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	envelope, e := get(c, packageID)
	if e != nil || envelope.ID() != packageID {
		t.Fatal("recovery package identity", e)
	}
	pkg, e := wallet.NewConfigBackup(envelope.Ciphertext)
	if e != nil {
		t.Fatal(e)
	}
	key, e := secret.NewSecretBytes(testRecovery(h))
	if e != nil {
		t.Fatal(e)
	}
	defer key.Destroy()
	protector, e := (backupkey.Local{}).Open(c, id.Protection, key)
	if e != nil {
		t.Fatal(e)
	}
	defer protector.Close()
	config, e := (cmp.RecoveryCodec{}).Restore(c, id, pkg, protector)
	if e != nil {
		t.Fatal(e)
	}
	defer config.Destroy()
	info, e := cmp.InspectActiveConfig(c, id.Scope, config, id.ConfigID)
	if e != nil || info.RootPublicKey != id.Root || info.ChainKeyHash != id.ChainHash {
		t.Fatal("valid recovered role config required", e)
	}
}

func TestBlockedPolicyCannotDeliverHistoricalRelease(t *testing.T) {
	runMPCSign(t, false, "stale-release-delivery")
}

func checkBlockedReleaseDelivery(t *testing.T, f *peerPairFixture, db *sqlite.Store, policyRef, localRef job.JobRef) {
	t.Helper()
	ctx := storage.PeerAdmission(context.Background())
	prior := readPolicySignLedger(t, db, policyRef)
	if prior.State != quota.Released || prior.Nonce != 9 {
		t.Fatal("expected stored release")
	}
	// Model a retained head newer than this otherwise valid ledger.
	anchor := recovery.TrustedJournalHead{Wallet: policyRef.Wallet.WalletID, Sequence: core.StateVersion(prior.JournalSeq + 1), Hash: strings.Repeat("a", 64)}
	err := db.VerifyAuthorityState(ctx, policyRef.Wallet.InstanceID, core.RolePolicy, policyRef.Environment, []recovery.TrustedJournalHead{anchor})
	if err != nil || db.AuthorityStatus(core.RolePolicy) != core.ErrPolicyStateRecoveryBlocked.Error() {
		t.Fatal("authority did not block", err)
	}
	err = f.a.localNode.management.TaskParticipant().SyncQuotaDecision(ctx, localRef)
	if !errors.Is(err, core.ErrPolicyStateRecoveryBlocked) {
		t.Fatal("stale B attested a release", err)
	}
	err = f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := tx.Peering().Get(c, localRef.Wallet.InstanceID, peer.QuotaDecision, localRef.RequestID); !errors.Is(e, core.ErrNotFound) {
			return core.ErrInvalidTransition
		}
		l, e := tx.Nonces().Get(c, evm.NonceLeaseRef{Wallet: localRef.Wallet, RequestID: localRef.RequestID})
		if e != nil {
			return e
		}
		slot, e := tx.Nonces().Slot(c, l.Account, l.Nonce)
		if e != nil {
			return e
		}
		if slot.State == evm.NonceReusable {
			return core.ErrInvalidTransition
		}
		return nil
	})
	if err != nil || readPolicySignLedger(t, db, policyRef) != prior {
		t.Fatal("historical release changed state", err)
	}
}
