//go:build linux || darwin

package command

import (
	"context"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// The caller already owns the data-directory lock and has checked the
// initialized device identity. No network listener or worker is started.
func instancePassword(ctx context.Context, n *commandNode, cfg config.Config, o commandOptions, w io.Writer) error {
	changes := n.keys.PasswordChanges()
	var result secret.PasswordChangeResult
	var err error
	if o.command == "instance-password-status" {
		result, err = changes.Resolve(ctx, secret.SecretScope{Kind: secret.ScopeInstance, InstanceID: cfg.InstanceID}, o.operation)
	} else {
		old, e := readPasswordFD(ctx, o.oldFD)
		if e != nil {
			return e
		}
		defer old.Destroy()
		next, e := readPasswordFD(ctx, o.newFD)
		if e != nil {
			return e
		}
		defer next.Destroy()
		result, err = changes.ChangeInstancePassword(ctx, cfg.InstanceID, secret.PasswordChangeRequest{OperationID: o.operation, OldPassword: old, NewPassword: next})
	}
	if err != nil {
		return err
	}
	cleanup := "PENDING"
	err = n.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		complete, e := tx.PasswordChanges().CleanupComplete(tx.Context(), secret.SecretScope{Kind: secret.ScopeInstance, InstanceID: cfg.InstanceID}, o.operation)
		if complete {
			cleanup = "COMPLETE"
		}
		return e
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(map[string]any{"instance_id": cfg.InstanceID, "operation_id": o.operation, "applied": result.Applied, "applied_version": result.CredentialVersion, "cleanup": cleanup})
}
