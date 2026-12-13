//go:build linux || darwin

package command

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// This probe checks the mounted configuration without opening the database. Peer
// reachability is at TCP level. Pairing authenticates the peer certificate.
func checkDeployment(ctx context.Context, cfg config.Config, out io.Writer) error {
	report := map[string]any{"instance_id": cfg.InstanceID, "role": cfg.NodeRole}
	if cfg.EVMPreparation != nil {
		report["max_outstanding"] = cfg.EVMPreparation.MaxOutstanding
	}
	checks := map[string]string{}
	report["checks"] = checks
	failed := false
	if cfg.NodeRole == core.RoleLocal && cfg.EVMPreparation == nil {
		checks["evm_preparation.max_outstanding"] = "MISSING"
		failed = true
	}
	if (cfg.NodeRole == core.RoleLocal || cfg.NodeRole == core.RolePolicy) && len(cfg.EVMRPCProfiles) == 0 {
		checks["evm_rpc_profiles"] = "MISSING"
		failed = true
	}
	for _, p := range cfg.EVMRPCProfiles {
		name := "rpc/" + p.Selection.Chain.Reference
		reader, err := evm.NewReadOnlyRPC(ctx, p)
		if err == nil {
			_, err = reader.ChainID(ctx)
			reader.Close()
		}
		if err != nil {
			checks[name] = "RPC_CHECK_FAILED"
			var rpcError domain.ReadError
			if errors.As(err, &rpcError) {
				checks[name] = rpcError.Error()
			}
			failed = true
		} else {
			checks[name] = "CHAIN_VERIFIED"
		}
	}
	for id, endpoint := range cfg.PeerEndpoints {
		u, err := url.Parse(endpoint)
		if err != nil {
			return config.ErrInvalidConfig
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		d := net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
		if err != nil {
			checks["peer/"+string(id)] = "TCP_UNREACHABLE"
			failed = true
		} else {
			conn.Close()
			checks["peer/"+string(id)] = "TCP_REACHABLE"
		}
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return err
	}
	if failed {
		return core.ErrInvalidArgument
	}
	return nil
}
