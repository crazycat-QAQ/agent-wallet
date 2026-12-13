package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/command"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := command.RunContext(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
