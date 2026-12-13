//go:build linux || darwin

package sqlite

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
)

func TestBackupCrashHelper(t *testing.T) {
	path := os.Getenv("WALLETD_BACKUP_HELPER_PATH")
	if path == "" {
		return
	}
	phase := os.Getenv("WALLETD_BACKUP_HELPER_PHASE")
	opts := Options{Directory: localfs.Options{Path: path, DevelopmentMode: true}, BackupDirectory: filepath.Join(filepath.Dir(path), "backups")}
	s, err := Open(context.Background(), opts)
	if err != nil {
		fmt.Println(err)
		os.Exit(17)
	}
	if err = s.WithinTransaction(context.Background(), writeAcceptanceRecords); err != nil {
		fmt.Println(err)
		os.Exit(18)
	}
	pause := func() { fmt.Println("READY"); _, _ = os.Stdin.Read(make([]byte, 1)) }
	if phase == "before-publication" {
		// Stop after SQLite completed copying, while the directory is still
		// private staging. This is a process crash at the publication boundary.
		s.connector.native = backupFaultDriver{s.connector.native, func(context.Context, string) error { pause(); return nil }, true}
	}
	if _, err = s.Backup(context.Background()); err != nil {
		fmt.Println(err)
		os.Exit(19)
	}
	if phase == "after-publication" {
		pause()
	}
	_ = s.Close(context.Background())
	os.Exit(0)
}

func TestStorageBackupKillRecovery(t *testing.T) {
	for _, phase := range []string{"before-publication", "after-publication"} {
		t.Run(phase, func(t *testing.T) {
			opts := storeOptions(t)
			opts.BackupDirectory = filepath.Join(filepath.Dir(opts.Directory.Path), "backups")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBackupCrashHelper$")
			cmd.Env = append(os.Environ(), "WALLETD_BACKUP_HELPER_PATH="+opts.Directory.Path, "WALLETD_BACKUP_HELPER_PHASE="+phase)
			stdout, err := cmd.StdoutPipe()
			checkError(t, err, nil)
			stdin, err := cmd.StdinPipe()
			checkError(t, err, nil)
			defer stdin.Close()
			checkError(t, cmd.Start(), nil)
			t.Cleanup(func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			})
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || line != "READY\n" {
				t.Fatalf("backup helper: %q %v", line, err)
			}
			checkError(t, cmd.Process.Kill(), nil)
			if err := cmd.Wait(); err == nil {
				t.Fatal("helper was not killed")
			}
			entries, err := os.ReadDir(opts.BackupDirectory)
			checkError(t, err, nil)
			if len(entries) != 1 {
				t.Fatal("unexpected pre-crash backup count")
			}
			name := entries[0].Name()
			partial := strings.HasPrefix(name, ".partial-")
			if partial != (phase == "before-publication") {
				t.Fatal("staging and published snapshots confused")
			}
			original := filepath.Join(opts.BackupDirectory, name, localfs.DatabaseFileName)
			if !partial {
				checkError(t, inspectSnapshot(context.Background(), original, expectedSchemaVersion), nil)
			}
			data, err := os.ReadFile(original)
			checkError(t, err, nil)
			s := openStore(t, opts)
			checkError(t, s.IntegrityCheck(context.Background()), nil)
			for _, table := range []string{"instance_metadata", "wallet_metadata", "operation_records", "idempotency_records"} {
				countBusiness(t, s, table, 1)
			}
			// Both source and backup locks must be released by process death.
			id, err := s.Backup(context.Background())
			checkError(t, err, nil)
			if string(id) == name || ".partial-"+string(id) == name {
				t.Fatal("old backup/stage reused")
			}
			checkError(t, inspectSnapshot(context.Background(), filepath.Join(opts.BackupDirectory, string(id), localfs.DatabaseFileName), expectedSchemaVersion), nil)
			again, err := os.ReadFile(original)
			checkError(t, err, nil)
			if string(again) != string(data) {
				t.Fatal("crash material overwritten")
			}
		})
	}
}
