package config

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

const validConfig = `{"node_role":"local","data_directory":"/var/lib/agent-wallet/local","log_level":"info"}`

func TestDecodeConfig(t *testing.T) {
	cfg, err := DecodeConfig(strings.NewReader(validConfig))
	if err != nil || cfg.NodeRole != domaincore.RoleLocal || cfg.LogLevel != "info" {
		t.Fatalf("valid config failed: %v", err)
	}
	policy := `{"node_role":"policy","data_directory":"/var/lib/agent-wallet/policy"}`
	if cfg, err = DecodeConfig(strings.NewReader(policy)); err != nil || cfg.LogLevel != "info" {
		t.Fatal("default log level or policy role failed")
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	for _, value := range []string{
		`{}`, `null`, `[]`, `{"node_role":`, validConfig + ` {}`,
		strings.Replace(validConfig, `"local"`, `"standalone"`, 1),
		strings.Replace(validConfig, `"local"`, `"managed"`, 1),
		strings.Replace(validConfig, `"/var/lib/agent-wallet/local"`, `"relative"`, 1),
		strings.Replace(validConfig, `"info"`, `"verbose"`, 1),
		strings.Replace(validConfig, `"info"`, `null`, 1),
		strings.Replace(validConfig, `"info"`, `1`, 1),
		strings.Replace(validConfig, `"local"`, `"local","node_role":"policy"`, 1),
		strings.TrimSuffix(validConfig, "}") + `,"password":"secret-canary-value"}`,
		strings.Repeat("x", MaxConfigBytes+1),
		string([]byte{0xff, 0xfe}),
	} {
		if _, err := DecodeConfig(strings.NewReader(value)); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal("invalid config was accepted or leaked a raw decoder error")
		}
	}
}

func TestLoggerLevel(t *testing.T) {
	var output bytes.Buffer
	logger, err := NewLogger(&output, "warn")
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("not emitted")
	logger.Warn("startup warning", "code", "TEST_WARNING")
	if strings.Contains(output.String(), "not emitted") || !strings.Contains(output.String(), "TEST_WARNING") {
		t.Fatal("log level filtering failed")
	}
	if _, err := NewLogger(&output, "invalid"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("invalid log level was accepted")
	}
}

func FuzzDecodeConfig(f *testing.F) {
	f.Add([]byte(rpcConfig("[" + rpcProfileJSON + "]")))
	for _, seed := range []string{validConfig, "{}", "null", `{"password":"test-only"}`, `{"node_role":"local","data_directory":"/var/lib/agent-wallet/local","wallet_unlock_default_ttl":"1s","wallet_unlock_max_ttl":"2s"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := DecodeConfig(bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatal("unexpected error type")
			}
			return
		}
		if !cfg.NodeRole.Valid() || cfg.DataDirectory == "" || cfg.InstanceLeaseLimits.Validate() != nil || cfg.WalletLeaseLimits.Validate() != nil {
			t.Fatal("invalid successful result")
		}
		for _, profile := range cfg.EVMRPCProfiles {
			if profile.Validate() != nil {
				t.Fatal("invalid successful RPC profile")
			}
		}
	})
}

func TestUnlockTTLConfiguration(t *testing.T) {
	cfg, err := DecodeConfig(strings.NewReader(validConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InstanceLeaseLimits != secretmodel.DefaultLeaseLimits() || cfg.WalletLeaseLimits != secretmodel.DefaultLeaseLimits() {
		t.Fatal("missing defaults")
	}
	input := strings.TrimSuffix(validConfig, "}") + `,"instance_unlock_default_ttl":"2h","instance_unlock_max_ttl":"12h","wallet_unlock_default_ttl":"15m","wallet_unlock_max_ttl":"3h"}`
	cfg, err = DecodeConfig(strings.NewReader(input))
	if err != nil || cfg.InstanceLeaseLimits.DefaultTTL != 2*time.Hour || cfg.WalletLeaseLimits.DefaultTTL != 15*time.Minute {
		t.Fatal("separate limits not decoded")
	}
	for _, extra := range []string{
		`"wallet_unlock_default_ttl":"0s"`, `"wallet_unlock_max_ttl":"30m"`, `"instance_unlock_max_ttl":"25h"`,
		`"wallet_unlock_default_ttl":null`, `"wallet_unlock_default_ttl":3600`, `"wallet_unlock_default_ttl":"CANARY-bad"`,
		`"wallet_unlock_default_ttl":"1.5s"`, `"wallet_unlock_default_ttl":"1h","wallet_unlock_default_ttl":"2h"`,
	} {
		_, err := DecodeConfig(strings.NewReader(strings.TrimSuffix(validConfig, "}") + "," + extra + "}"))
		if !errors.Is(err, ErrInvalidConfig) || strings.Contains(err.Error(), "CANARY") {
			t.Fatal("invalid TTL accepted or leaked")
		}
	}
}

func TestOperationBudgetsStrictVersionedConfiguration(t *testing.T) {
	for _, tc := range []struct {
		json string
		ok   bool
	}{{`{"wallet":{"per_second":1,"burst":1,"in_flight":1}}`, true}, {`{"wallet":{"per_second":0,"burst":1,"in_flight":1}}`, false}, {`{"wallet":{"per_second":1,"burst":1,"burst":1,"in_flight":1}}`, false}, {`{"unknown":{}}`, false}} {
		_, e := DecodeConfig(strings.NewReader(`{"node_role":"local","data_directory":"/var/lib/walletd","operations_limits_v1":` + tc.json + `}`))
		if (e == nil) != tc.ok {
			t.Fatal(tc, e)
		}
	}
}

func TestWorkerScheduleRejectsInvalidOverrides(t *testing.T) {
	for _, value := range []string{
		"null", `{"parallelism":0}`, `{"parallelism":17}`, `{"parallelism":null}`, `{"parallelism":1.5}`,
		`{"parallelism":1,"parallelism":2}`, `{"unknown":1}`, `{"tasks":[]}`,
		`{"tasks":{"sign-results":null}}`, `{"tasks":{"sign-results":{},"sign-results":{}}}`,
		`{"tasks":{"sign-results":{"scan_page_size":0}}}`, `{"tasks":{"sign-results":{"scan_page_size":101}}}`,
		`{"tasks":{"sign-results":{"poll_interval_seconds":0}}}`, `{"tasks":{"sign-results":{"poll_interval_seconds":3601}}}`,
		`{"tasks":{"sign-results":{"scan_page_size":2,"scan_page_size":3}}}`, `{"tasks":{"sign-results":{"period":2}}}`,
	} {
		_, err := DecodeConfig(strings.NewReader(strings.TrimSuffix(validConfig, "}") + `,"worker_schedule_v1":` + value + "}"))
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("accepted %s: %v", value, err)
		}
	}
	for _, value := range []string{`{"parallelism":1,"tasks":{"sign-results":{"poll_interval_seconds":1,"scan_page_size":1}}}`, `{"parallelism":16,"tasks":{"sign-results":{"poll_interval_seconds":3600,"scan_page_size":100}}}`} {
		if _, err := DecodeConfig(strings.NewReader(strings.TrimSuffix(validConfig, "}") + `,"worker_schedule_v1":` + value + "}")); err != nil {
			t.Fatal(value, err)
		}
	}
}
