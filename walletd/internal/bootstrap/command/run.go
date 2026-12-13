// Package command owns the walletd command lifecycle.
package command

import (
	"context"
	"encoding/json"
	"io"

	buildinfo "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/buildinfo"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
)

const (
	ExitOK      = 0
	ExitFailure = 1
	ExitUsage   = 2
)

const usage = "Usage: walletd <command>\n\nCommands:\n  version  Print JSON build information\n  init     --config <absolute-path> --request <absolute-path> --password-fd <N> [--authority-state lost|old-snapshot]\n  owner-pin --config <absolute-path> --password-fd <N> (print public enrollment data)\n  config-check --config <path> (check node RPC and configured peer connectivity)\n  clean-storage --config <path> (offline password history cleanup)\n  change-instance-password --config <path> --operation <id> --old-password-fd <N> --new-password-fd <N>\n  instance-password-status --config <path> --operation <id>\n  run      --config <absolute-path> [--password-fd <N>] [--authority-state lost|old-snapshot]\n  help     Show this help\n\nPasswords: raw bytes through a dedicated pipe/file descriptor (0 or >=3), ending at EOF. No terminal echo, argv, or environment passwords.\nRun starts SEALED unless a startup password descriptor is supplied. A configured absolute listen_address enables the local Unix Socket API; owner_https_listen_address enables the separate Owner TLS endpoint. peer_listen_address serves the Policy peer protocol.\n"

// Run is retained for embedders. The executable supplies signal cancellation
// through RunContext so shutdown can drain key work before closing storage.
func Run(args []string, stdout, stderr io.Writer) int {
	return RunContext(context.Background(), args, stdout, stderr)
}

func RunContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil || stdout == nil || stderr == nil {
		return ExitFailure
	}
	logger, err := startupconfig.NewLogger(stderr, "info")
	if err != nil {
		return ExitFailure
	}
	if len(args) == 0 {
		if _, err := io.WriteString(stderr, usage); err != nil {
			return ExitFailure
		}
		return ExitUsage
	}
	if (args[0] == "init" || args[0] == "run" || args[0] == "owner-pin") && len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
		_, err = io.WriteString(stdout, usage)
		if err != nil {
			return ExitFailure
		}
		return ExitOK
	}
	if args[0] == "init" || args[0] == "run" || args[0] == "owner-pin" || args[0] == "config-check" || args[0] == "clean-storage" || instancePasswordCommand(args[0]) {
		opts, err := parseCommandOptions(args)
		if err != nil {
			logger.Error("invalid command arguments; use walletd help", "code", "INVALID_ARGUMENT")
			return ExitUsage
		}
		if err = disableProcessCoreDumps(); err != nil {
			logger.Error("unable to disable process core dumps", "code", "PROCESS_PROTECTION_FAILED")
			return ExitFailure
		}
		if err = executeLifecycle(ctx, opts, stdout, stderr); err != nil {
			logger.Error("instance command failed", "code", commandErrorCode(err))
			return ExitFailure
		}
		return ExitOK
	}
	if len(args) != 1 {
		logger.Error("invalid command arguments; use walletd help", "code", "INVALID_ARGUMENT")
		return ExitUsage
	}
	switch args[0] {
	case "help", "--help", "-h":
		if _, err := io.WriteString(stdout, usage); err != nil {
			return ExitFailure
		}
		return ExitOK
	case "version":
		if err := json.NewEncoder(stdout).Encode(buildinfo.CurrentBuildInfo()); err != nil {
			logger.Error("unable to write version information", "code", "OUTPUT_FAILED")
			return ExitFailure
		}
		return ExitOK
	default:
		// Do not echo unknown arguments: they might contain a credential.
		logger.Error("unknown command; use walletd help", "code", "INVALID_ARGUMENT")
		return ExitUsage
	}
}
