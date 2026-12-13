//go:build linux || darwin

package localfs

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestStartupFileProtection(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.json")
	if err = os.WriteFile(path, []byte("public"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := ReadStartupFile(context.Background(), path, 6)
	if err != nil || string(data) != "public" {
		t.Fatal("valid public file rejected")
	}
	if _, err = ReadStartupFile(context.Background(), path, 5); err == nil {
		t.Fatal("oversize accepted")
	}
	link := filepath.Join(root, "link")
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadStartupFile(context.Background(), link, 64); err == nil {
		t.Fatal("symlink accepted")
	}
	if err = os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadStartupFile(context.Background(), path, 64); err == nil {
		t.Fatal("hardlink accepted")
	}
	if err = os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadStartupFile(context.Background(), path, 64); err == nil {
		t.Fatal("group writable file accepted")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	parentLink := root + "-link"
	if err = os.Symlink(root, parentLink); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(parentLink)
	if _, err = ReadStartupFile(context.Background(), filepath.Join(parentLink, "config.json"), 64); err == nil {
		t.Fatal("parent symlink accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = ReadStartupFile(ctx, path, 64); err == nil {
		t.Fatal("cancellation ignored")
	}
}

func TestInstallationRejectsWritableAncestorAndLoaderOverride(t *testing.T) {
	ctx := context.Background()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(root, "units")
	if err = os.Mkdir(parent, 0755); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(parent, "walletd.service")
	if err = os.WriteFile(unit, []byte("fixture"), 0644); err != nil {
		t.Fatal(err)
	}
	// Use the same descriptor walk used for the binary, service definitions and config.
	f, err := openTrustedFile(ctx, unit, false)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err = os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	if f, err = openTrustedFile(ctx, unit, false); err == nil {
		f.Close()
		t.Fatal("replaceable unit accepted")
	}
	t.Setenv("DYLD_LIBRARY_PATH", root)
	if err = CheckInstallation(ctx, nil); err == nil {
		t.Fatal("loader override accepted")
	}
}
