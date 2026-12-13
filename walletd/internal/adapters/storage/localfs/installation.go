//go:build linux || darwin

package localfs

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"os"
	"strings"
)

// CheckInstallation is called before opening the database or reading a password.
func CheckInstallation(ctx context.Context, serviceFiles []string) error {
	path, err := os.Executable()
	if err != nil {
		return core.ErrIsolationRequired
	}
	for _, kv := range os.Environ() {
		key, value, _ := strings.Cut(kv, "=")
		if value != "" && (strings.HasPrefix(key, "LD_") || strings.HasPrefix(key, "DYLD_")) {
			return core.ErrIsolationRequired
		}
	}
	binary, err := openTrustedFile(ctx, path, false)
	if err != nil {
		return err
	}
	defer binary.Close()
	if err = checkReleaseImage(binary); err != nil {
		return err
	}
	for _, path := range serviceFiles {
		f, err := openTrustedFile(ctx, path, false)
		if err != nil {
			return err
		}
		if err = f.Close(); err != nil {
			return core.ErrStorageFailure
		}
	}
	return nil
}
