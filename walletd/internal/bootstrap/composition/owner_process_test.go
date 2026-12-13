//go:build linux || darwin

package composition

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestOwnerMixedProductionProcessesW1(t *testing.T) {
	bin := os.Getenv("WALLETD_LIFECYCLE_TEST_BINARY")
	if bin == "" {
		t.Skip("set WALLETD_LIFECYCLE_TEST_BINARY to the built walletd")
	}
	a, af := namedNodeFixture(t, core.RoleLocal, "proc-local")
	b, bf := namedNodeFixture(t, core.RolePolicy, "proc-policy")
	ha, hb := &pairingHTTP{s: a, f: af}, &pairingHTTP{s: b, f: bf}
	q := taskDeclaration(t, af, bf)
	root, e := os.MkdirTemp("/tmp", "aw-owner-proc-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	sock := filepath.Join(root, "run", "admin.sock")
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}
	defer tr.CloseIdleConnections()
	ha.client = &http.Client{Transport: tr, Timeout: 25 * time.Second}
	cert, client := ownerTestTLS(t, hb)
	hb.client, hb.ownerClient = client, client
	leasePort := func() net.Listener {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		return l
	}
	// Hold both reservations until their distinct listen addresses are known.
	pl, ol := leasePort(), leasePort()
	paddr, oaddr := pl.Addr().String(), ol.Addr().String()
	pl.Close()
	ol.Close()
	hb.ownerURL = "https://" + oaddr
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Minute)
	defer stop()
	codec, _ := canonicalcbor.NewPeeringCodec()
	type query struct {
		body  []byte
		proof identity.SignedOwnerCommand
	}
	receipts := map[*pairingHTTP]query{}
	command := func(mode, cfg string) (*exec.Cmd, *os.File) {
		rd, wr, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		_, e = io.WriteString(wr, "CANARY-local-node-password")
		wr.Close()
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, bin, mode, "--config", cfg, "--password-fd", "3")
		cmd.ExtraFiles = []*os.File{rd}
		return cmd, rd
	}
	var shutdown []func()
	for _, h := range []*pairingHTTP{hb, ha} {
		cfg := h.f.cfg
		d := map[string]any{"node_role": cfg.NodeRole, "instance_id": cfg.InstanceID, "environment": cfg.Environment, "data_directory": cfg.DataDirectory, "development_mode": true}
		if h == ha {
			d["listen_address"] = filepath.Join(root, "run", "agent.sock")
			d["peer_endpoints"] = map[string]string{"policy": "https://" + paddr}
		} else {
			d["peer_listen_address"] = paddr
			d["owner_https_listen_address"] = oaddr
			d["owner_https_certificate_file"] = cert.CertificateFile
			d["owner_https_private_key_file"] = cert.PrivateKeyFile
		}
		raw, _ := json.Marshal(d)
		file := filepath.Join(root, string(cfg.NodeRole)+".json")
		if e = os.WriteFile(file, raw, 0600); e != nil {
			t.Fatal(e)
		}
		cmdBody := peer.Command{Action: peer.TaskReceipt, Instance: cfg.InstanceID, Environment: cfg.Environment, WalletID: q.Wallet.WalletID, PairingID: q.Pair.PairingID, Version: 1, OperationID: "process-final-receipt", Payload: []byte(q.ID)}
		qb, _ := codec.EncodePeerCommand(cmdBody)
		qh, _ := codec.HashPeerCommand(cmdBody)
		receipts[h] = query{qb, pairingProof(t, h.s, h.f, identity.ActionOwnerTaskRead, string(cmdBody.OperationID), qh)}
		if e = h.f.keys.Close(ctx); e != nil {
			t.Fatal(e)
		}
		if e = h.s.(*sqlite.Store).Close(ctx); e != nil {
			t.Fatal(e)
		}
		cmd, rd := command("owner-pin", file)
		out, e := cmd.Output()
		rd.Close()
		if e != nil {
			t.Fatal("owner-pin", e)
		}
		h.pin = new(keyruntime.OwnerRecipientPin)
		if e = json.Unmarshal(out, h.pin); e != nil {
			t.Fatal(e)
		}
		h.boxes = map[core.OperationID][]byte{}
		cmd, rd = command("run", file)
		stdout, e := cmd.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		rd.Close()
		stopNode := sync.OnceFunc(func() {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			if e := cmd.Wait(); e != nil && !t.Failed() {
				t.Error("process shutdown", e)
			}
		})
		defer stopNode()
		shutdown = append(shutdown, stopNode)
		line, e := bufio.NewReader(stdout).ReadBytes('\n')
		if e != nil || !bytes.Contains(line, []byte(`"identity_ready":true`)) {
			t.Fatal("startup", cfg.NodeRole, e)
		}
	}
	f := &peerPairFixture{a: ha, b: hb}
	q = deliverProtected(t, f, q)
	for _, h := range []*pairingHTTP{ha, hb} {
		db, e := sql.Open("sqlite", "file:"+filepath.Join(h.f.cfg.DataDirectory, localfs.DatabaseFileName)+"?mode=ro")
		if e != nil {
			t.Fatal(e)
		}
		defer db.Close()
		for {
			var state string
			e = db.QueryRowContext(ctx, "SELECT state FROM wallet_metadata WHERE instance_id=? AND wallet_id=?", h.f.cfg.InstanceID, q.Wallet.WalletID).Scan(&state)
			if e == nil && state == "ACTIVE" {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal(h.f.cfg.NodeRole, state, e)
			case <-time.After(250 * time.Millisecond):
			}
		}
		v := receipts[h]
		code, out := h.call(t, h.client, "POST", "/v1/admin/peer-control", v.body, v.proof, "")
		var result peer.Result
		if code != 200 || json.Unmarshal(out, &result) != nil || result.State != "CREATE_COMMITTED" || len(result.Receipt) == 0 {
			t.Fatal("process commit receipt", code, string(out))
		}
		var starts int
		if e = db.QueryRowContext(ctx, "SELECT count(*) FROM mpc_execution_starts WHERE creation_id=?", q.ID).Scan(&starts); e != nil || starts != 1 {
			t.Fatal("start count", starts, e)
		}
	}
	for _, stopNode := range shutdown {
		stopNode()
	}
	if !t.Failed() {
		runProcessPair(t, f, q, false)
	}
}
