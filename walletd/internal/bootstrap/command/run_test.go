package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	buildinfo "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/buildinfo"
)

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
		code string
	}{
		{"version", []string{"version"}, ExitOK, ""},
		{"help", []string{"help"}, ExitOK, ""},
		{"help flag", []string{"--help"}, ExitOK, ""},
		{"missing command", nil, ExitUsage, ""},
		{"init needs arguments", []string{"init"}, ExitUsage, "INVALID_ARGUMENT"},
		{"run needs arguments", []string{"run"}, ExitUsage, "INVALID_ARGUMENT"},
		{"init help", []string{"init", "--help"}, ExitOK, ""},
		{"run help", []string{"run", "--help"}, ExitOK, ""},
		{"unknown", []string{"secret-canary-value"}, ExitUsage, "INVALID_ARGUMENT"},
		{"extra argument", []string{"version", "secret-canary-value"}, ExitUsage, "INVALID_ARGUMENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := Run(tc.args, &out, &errOut); got != tc.want {
				t.Fatalf("exit = %d, want %d", got, tc.want)
			}
			if strings.Contains(out.String()+errOut.String(), "secret-canary-value") {
				t.Fatal("untrusted argument leaked into output")
			}
			if tc.code != "" {
				var record map[string]any
				if err := json.Unmarshal(errOut.Bytes(), &record); err != nil {
					t.Fatal(err)
				}
				if record["code"] != tc.code || out.Len() != 0 {
					t.Fatal("invalid structured failure response")
				}
			}
			if tc.name == "version" {
				var info buildinfo.BuildInfo
				if err := json.Unmarshal(out.Bytes(), &info); err != nil {
					t.Fatal(err)
				}
				if info != buildinfo.CurrentBuildInfo() || errOut.Len() != 0 {
					t.Fatal("version output does not match build metadata")
				}
			}
		})
	}
}

func TestIncompleteCommandsDoNotWriteFiles(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, command := range []string{"init", "run"} {
		var output bytes.Buffer
		if Run([]string{command}, &output, &output) != ExitUsage {
			t.Fatal("incomplete command must fail explicitly")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unexpected filesystem effect: entries=%d, error=%v", len(entries), err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestOutputFailure(t *testing.T) {
	var errOut bytes.Buffer
	if Run([]string{"version"}, failingWriter{}, &errOut) != ExitFailure {
		t.Fatal("output failure was reported as success")
	}
}
