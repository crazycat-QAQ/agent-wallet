//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupserver"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
)

func TestReleaseContainerW1(t *testing.T) {
	if os.Getenv("WALLETD_CONTAINER_DRILL") != "1" {
		t.Skip("requires tests/release/container_drill.py and fresh Docker volumes")
	}
	runMPCSign(t, true, "container-release")
}

func drillWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
func drillCopy(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	drillWrite(t, dst, b)
}
func drillSync(t *testing.T, event string) {
	t.Helper()
	drillWrite(t, "/drill/control/"+event, nil)
	until := time.Now().Add(90 * time.Second)
	for time.Now().Before(until) {
		if _, err := os.Stat("/drill/control/" + event + ".ok"); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("container coordinator timed out at %s", event)
}
func drillSocket(path string) *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "unix", path)
	}}}
}
func drillPrepare(t *testing.T, h *pairingHTTP, signedRequest []byte) (int, []byte) {
	t.Helper()
	// After restoring A, its worker must observe B's policy head again.
	// Reuse the signed bytes and the original Agent HTTP time budget.
	client := *h.agent
	deadline := time.Now().Add(client.Timeout)
	for {
		code, body := h.send(t, &client, http.MethodPost, "/v1/transactions:prepare", signedRequest, nil, nil)
		var reply struct {
			Error struct {
				Code      string
				Retryable bool
			}
		}
		const poll = 250 * time.Millisecond
		if code != http.StatusServiceUnavailable || json.Unmarshal(body, &reply) != nil ||
			reply.Error.Code != core.ErrPolicySyncPending.Error() || !reply.Error.Retryable || time.Until(deadline) <= poll {
			return code, body
		}
		time.Sleep(poll)
		client.Timeout = time.Until(deadline)
		if client.Timeout <= 0 {
			return code, body
		}
	}
}

func verifyContainerDeployment(t *testing.T, f *peerPairFixture, q pairing.OwnerTask, configID identity.MessageDigest, s *remoteFixture, rpc string, sim *apiChain,
	prepare func(string) (string, string, []byte, []byte), post func(string, []byte, []byte) (int, []byte), proof func(identity.APIAction, string, identity.MessageDigest) []byte) {
	t.Helper()
	ctx := t.Context()
	const base = "/var/lib/walletd"
	// Keep the protected Owner inputs and the RPC simulator outside all release images.
	prof := map[string]any{"chain_id": "1", "network_v1": map[string]any{}, "endpoint": rpc, "allow_loopback_http": true, "request_timeout": "1s", "query_timeout": "3s", "max_response_bytes": 1048576, "max_scan_blocks": 4, "max_block_transactions": 32, "finality": "confirmations", "confirmations": 2}
	var packages [2]recovery.Metadata
	saved := []*pairingHTTP{f.a, f.b}
	var deployed [2]*pairingHTTP
	for i, role := range []string{"local", "policy", "backup"} {
		root := "/drill/" + role
		if err := os.Mkdir(filepath.Join(root, "data"), 0700); err != nil {
			t.Fatal(err)
		}
		cfg := map[string]any{"node_role": role, "environment": "test", "data_directory": base + "/data", "ai_uid": 31002, "socket_group_id": 31003}
		var src, dbfile string
		if role == "backup" {
			cfg["instance_id"] = "S"
			cfg["owner_https_listen_address"] = strings.TrimPrefix(s.ep.URL, "https://")
			cfg["owner_https_certificate_file"] = base + "/cert.pem"
			cfg["owner_https_private_key_file"] = base + "/key.pem"
			cert := s.server.TLS.Certificates[0]
			key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			drillWrite(t, root+"/key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
			clear(key)
			drillWrite(t, root+"/cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
			s.server.Close()
			if err := s.store.Close(ctx); err != nil {
				t.Fatal(err)
			}
			src = s.dataDirectory
			dbfile = filepath.Join(src, localfs.DatabaseFileName)
		} else {
			h := saved[i]
			meta := h.f.cfg
			var packageID string
			if err := h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				mat, err := tx.MPCConfigs().Active(tx.Context(), core.WalletRef{InstanceID: meta.InstanceID, WalletID: q.Wallet.WalletID})
				packageID = hex.EncodeToString(mat.Backup[:])
				return err
			}); err != nil {
				t.Fatal(err)
			}
			packages[i] = s.manifest(t, h, q.Wallet.WalletID, packageID)
			cfg["instance_id"] = meta.InstanceID
			cfg["evm_rpc_profiles"] = []any{prof}
			cfg["backup_endpoints"] = meta.BackupEndpoints
			cfg["listen_address"] = base + "/run/admin.sock"
			if i == 0 {
				cfg["listen_address"] = base + "/run/agent.sock"
				cfg["evm_preparation"] = map[string]any{"max_outstanding": 8}
				cfg["peer_endpoints"] = map[string]string{"policy": "https://127.0.0.1:18443"}
			} else {
				cfg["peer_listen_address"] = "127.0.0.1:18443"
			}
			sid, err := h.s.(*sqlite.Store).Backup(ctx)
			if err != nil {
				t.Fatal(err)
			}
			src = meta.DataDirectory
			dbfile = filepath.Join(filepath.Dir(src), "snapshots", string(sid), localfs.DatabaseFileName)
			copyHost := *h
			copyHost.client = drillSocket(root + "/run/admin.sock")
			copyHost.ownerClient = nil
			if i == 0 {
				copyHost.agent = drillSocket(root + "/run/agent.sock")
			}
			deployed[i] = &copyHost
		}
		drillCopy(t, dbfile, filepath.Join(root, "data", localfs.DatabaseFileName))
		if entries, err := os.ReadDir(src + ".recovery-packages"); err == nil {
			if err = os.Mkdir(root+"/data.recovery-packages", 0700); err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				drillCopy(t, filepath.Join(src+".recovery-packages", entry.Name()), filepath.Join(root, "data.recovery-packages", entry.Name()))
			}
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		drillWrite(t, root+"/config.json", raw)
	}
	drillSync(t, "installed")
	f.a, f.b = deployed[0], deployed[1]
	// Shadow only the Owner sequence on the source fixture so the second unlock
	// uses a valid fresh command after the deployed instances restart.
	unlock := func(op string) {
		for i, h := range deployed {
			cmd, sig := makeUnlock(t, saved[i], q, configID, 300, op, testWalletPassword(h))
			pc, _ := cc.NewPeeringCodec()
			wire, err := pc.EncodePeerCommand(cmd)
			if err != nil {
				t.Fatal(err)
			}
			for _, node := range []*pairingHTTP{h, saved[i]} {
				code, raw := node.call(t, node.client, "POST", "/v1/admin/peer-control", wire, sig, "")
				if code != 200 {
					t.Fatalf("deployed %s unlock %d %s", h.f.cfg.NodeRole, code, raw)
				}
			}
		}
	}
	unlock("deploy-unlock")
	for i, h := range saved {
		sig, err := newIdentitySignatures()
		if err != nil {
			t.Fatal(err)
		}
		client, err := backupserver.NewClient(s.ep, h.f.keys.SignBackupAccess, sig)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := client.Access(ctx, "get", packages[i].Placement.Receipt.Object, nil, nil)
		if err != nil || packet.Package == nil || packet.Package.ID() != packages[i].ID || packet.Receipt != packages[i].Placement.Receipt {
			t.Fatal("restored S package", i, err)
		}
		verifyConfigPackage(t, ctx, h, core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}, func(context.Context, string) (recovery.Envelope, error) { return *packet.Package, nil })
	}
	id, path, body, auth := prepare("deployed-R9")
	code, first := post(path, body, auth)
	var result struct {
		State         string
		Authorization string `json:"authorization_status"`
	}
	if code != 200 || json.Unmarshal(first, &result) != nil || result.State != "SIGNED" || result.Authorization != "EXPOSED" {
		t.Fatalf("deployed R9 confirm %d %s", code, first)
	}
	drillSync(t, "restart")
	unlock("deploy-unlock-again")
	code, again := post(path, body, auth)
	if code != 200 || !bytes.Equal(first, again) {
		t.Fatalf("restart original R9 %d %s", code, again)
	}
	codec, _ := cc.NewEVMConfirmationCodec()
	confirm, err := codec.DecodeConfirmation(body)
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := cc.NewEVMPlanCodec()
	hash, err := pc.HashPlan(confirm.Plan)
	if err != nil {
		t.Fatal(err)
	}
	read := evm.PayloadReadBody{Ref: job.JobRef{Wallet: confirm.Ref.Wallet, RequestID: id, Environment: confirm.Ref.Environment}, OperationID: "deploy-read", PlanHash: hash}
	rc, _ := cc.NewPayloadReadCodec()
	wire, err := rc.EncodePayloadRead(read)
	if err != nil {
		t.Fatal(err)
	}
	rh, err := rc.HashPayloadRead(read)
	if err != nil {
		t.Fatal(err)
	}
	code, data := f.a.send(t, f.a.agent, "GET", "/v1/transactions/"+id+"/signed-payload", nil, wire, proof(identity.ActionTransactionSignedPayload, string(read.OperationID), rh))
	var payload struct {
		Raw  string `json:"raw_signed_transaction"`
		Hash string `json:"transaction_hash"`
	}
	if code != 200 || json.Unmarshal(data, &payload) != nil {
		t.Fatal("deployed signed payload", code)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(payload.Raw, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	var tx types.Transaction
	if tx.UnmarshalBinary(raw) != nil || tx.Nonce() != 9 || tx.Value().String() != "50000000000000000" || tx.Hash().Hex() != payload.Hash {
		t.Fatal("wrong W1 transaction")
	}
	clientBroadcastRaw(t, rpc, payload.Raw)
	sim.set(&tx, 3)
	db, err := sql.Open("sqlite", "file:/drill/policy/data/walletd.db?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	until := time.Now().Add(90 * time.Second)
	for time.Now().Before(until) {
		var record []byte
		err = db.QueryRowContext(ctx, "SELECT record FROM mpc_quota_resolutions WHERE instance_id=? AND request_id=?", q.Pair.Devices.Policy.Instance, id).Scan(&record)
		if err == nil {
			var r quota.MPCResolution
			if json.Unmarshal(record, &r) != nil || r.Final == nil || r.Final.TransactionHash != tx.Hash() || !r.Final.Success || r.Final.OuterValueSpent != confirm.Plan.Value() {
				t.Fatal("wrong finality")
			}
			var n int
			if err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM mpc_quota_entries WHERE wallet_id='W1' AND state='SETTLED'").Scan(&n); err != nil || n != 1 {
				t.Fatal("duplicate or missing settlement", n, err)
			}
			gas, _ := r.Final.ActualGas.Decimal()
			if gas != "42000" {
				t.Fatalf("wrong fee %s", gas)
			}
			t.Logf("production roles A/B/S; recovered C1; R9 replay identical; nonce=9 value=50000000000000000 fee=%s settled=%d tx=%s", gas, n, payload.Hash)
			return
		}
		if err != sql.ErrNoRows {
			t.Fatal(err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal(fmt.Errorf("no B settlement for %s", id))
}
