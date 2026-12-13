//go:build linux || darwin

package composition

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"path/filepath"
	"testing"
)

func TestRehashedCorruptPackageCannotBeExported(t *testing.T) {
	for _, committed := range []bool{false, true} {
		name := "before-ready"
		if committed {
			name = "committed"
		}
		t.Run(name, func(t *testing.T) {
			f, q := protectedTask(t)
			a, b := nodesFor(f)
			var pa, pb mpc.Protocol = a, b
			if !committed {
				type mathOnly struct{ mpc.Protocol }
				pa, pb = mathOnly{a}, mathOnly{b}
			}
			runner := creationEndpoint(t, f, pa, pb, nil)
			if e := runner.Run(context.Background(), q.ID); e != nil {
				t.Fatal(e)
			}
			_, state, r := storedCandidate(t, f.a, q)
			if committed && state != core.WalletActive {
				t.Fatal(state)
			}
			// Simulate a damaged local artifact with an internally consistent but
			// untrusted SHA-256 and verified flag in the disposable fixture database.
			db, e := sql.Open("sqlite", filepath.Join(f.a.f.cfg.DataDirectory, localfs.DatabaseFileName))
			if e != nil {
				t.Fatal(e)
			}
			defer db.Close()
			var packet []byte
			if e = db.QueryRow("SELECT package FROM mpc_config_backups WHERE session_id=?", r.Descriptor.Scope.SessionID).Scan(&packet); e != nil {
				t.Fatal(e)
			}
			packet[len(packet)-1] ^= 1
			h := sha256.Sum256(packet)
			if _, e = db.Exec("UPDATE mpc_config_backups SET package=?,package_hash=? WHERE session_id=?", packet, h[:], r.Descriptor.Scope.SessionID); e != nil {
				t.Fatal(e)
			}
			body, proof := signOwnerTask(t, q)
			box := f.a.seal(t, q, p.ExportInput, "", testRecovery(f.a))
			auth := exportTestProof(t, f.a, q, box)
			if code, _ := f.a.taskPost(t, "export-backup", body, proof, box, &auth); code == 200 {
				t.Fatal("exported corrupt packet")
			}
			real := creationEndpoint(t, f, a, b, nil)
			if e := real.Run(context.Background(), q.ID); e == nil {
				t.Fatal("new or replayed READY for changed backup")
			}
		})
	}
}
