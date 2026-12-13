package config

import (
	"bytes"
	"encoding/json"
	"errors"
	recovery "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

const MaxConfigBytes = 64 << 10

// Errors intentionally do not echo input, unknown field names, or reader errors.
var ErrInvalidConfig = errors.New("invalid non-secret startup configuration")

// Config is not a wallet policy and must never contain credentials or secrets.
func (c Config) RecipientVersion() uint32 {
	if c.OwnerRecipientVersion == 0 {
		return 1
	}
	return c.OwnerRecipientVersion
}

type Config struct {
	WorkerSchedule        WorkerSchedule
	ServiceFiles          []string
	Logger                *slog.Logger `json:"-"` // supplied by the command, never decoded from configuration
	ResourceLimits        map[string]domaincore.ResourceBudget
	TrustedJournalHeads   []recovery.TrustedJournalHead
	BackupEndpoints       []recovery.Endpoint
	OwnerRecipientVersion uint32
	NodeRole              domaincore.NodeRole
	InstanceID            domaincore.InstanceID
	Environment           string
	MinimumOwnerVersion   identitymodel.CredentialVersion
	DataDirectory         string
	LogLevel              string
	ListenAddress         string
	OwnerHTTPS            OwnerHTTPS
	AgentHTTPS            OwnerHTTPS
	PeerListenAddress     string
	PeerEndpoints         map[string]string
	DevelopmentMode       bool
	AIUID                 *uint32
	SocketGroupID         *uint32
	InstanceLeaseLimits   secretmodel.LeaseLimits
	WalletLeaseLimits     secretmodel.LeaseLimits
	EVMRPCProfiles        []evm.RPCSettings
	EVMPreparation        *EVMPreparation
}

// DecodeConfig validates non-secret settings without accessing disk or network.
// Token-level decoding rejects duplicate keys, nulls, unknown fields, and trailers.
func DecodeConfig(r io.Reader) (Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxConfigBytes+1))
	if err != nil || len(data) > MaxConfigBytes || !utf8.Valid(data) {
		return Config{}, ErrInvalidConfig
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return Config{}, ErrInvalidConfig
	}
	cfg := Config{LogLevel: "info", MinimumOwnerVersion: 1, InstanceLeaseLimits: secretmodel.DefaultLeaseLimits(), WalletLeaseLimits: secretmodel.DefaultLeaseLimits()}
	seen := make(map[string]bool)
	for dec.More() {
		token, err = dec.Token()
		if err != nil {
			return Config{}, ErrInvalidConfig
		}
		name, ok := token.(string)
		if !ok || seen[name] {
			return Config{}, ErrInvalidConfig
		}
		seen[name] = true
		switch name {
		case "service_files":
			var paths []string
			if dec.Decode(&paths) != nil || len(paths) == 0 || len(paths) > 32 {
				return Config{}, ErrInvalidConfig
			}
			for _, path := range paths {
				if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
					return Config{}, ErrInvalidConfig
				}
			}
			cfg.ServiceFiles = paths
			continue
		case "trusted_journal_heads":
			var heads []recovery.TrustedJournalHead
			dec.DisallowUnknownFields()
			if dec.Decode(&heads) != nil || heads == nil {
				return Config{}, ErrInvalidConfig
			}
			seen := map[domaincore.WalletID]bool{}
			for _, h := range heads {
				if !h.Valid() || seen[h.Wallet] {
					return Config{}, ErrInvalidConfig
				}
				seen[h.Wallet] = true
			}
			cfg.TrustedJournalHeads = heads
			continue
		case "worker_schedule_v1":
			v, e := decodeWorkerSchedule(dec)
			if e != nil {
				return Config{}, ErrInvalidConfig
			}
			cfg.WorkerSchedule = v
			continue
		case "operations_limits_v1":
			limits, e := decodeLimits(dec)
			if e != nil {
				return Config{}, e
			}
			cfg.ResourceLimits = limits
			continue
		case "backup_endpoints":
			var eps []recovery.Endpoint
			dec.DisallowUnknownFields()
			if e := dec.Decode(&eps); e != nil || len(eps) > 32 {
				return Config{}, ErrInvalidConfig
			}
			seen := map[string]bool{}
			for _, ep := range eps {
				if !ep.Valid() || seen[ep.ID()] {
					return Config{}, ErrInvalidConfig
				}
				seen[ep.ID()] = true
			}
			cfg.BackupEndpoints = eps
			continue
		case "owner_recipient_version":
			var v uint32
			if dec.Decode(&v) != nil || v == 0 {
				return Config{}, ErrInvalidConfig
			}
			cfg.OwnerRecipientVersion = v
			continue
		case "peer_endpoints":
			v, e := decodePeerEndpoints(dec)
			if e != nil {
				return Config{}, ErrInvalidConfig
			}
			cfg.PeerEndpoints = v
			continue
		case "evm_preparation":
			value, err := decodeEVMPreparation(dec)
			if err != nil {
				return Config{}, ErrInvalidConfig
			}
			cfg.EVMPreparation = &value
			continue
		case "evm_rpc_profiles":
			profiles, err := decodeRPCProfiles(dec)
			if err != nil {
				return Config{}, ErrInvalidConfig
			}
			cfg.EVMRPCProfiles = profiles
			continue
		case "development_mode":
			var value *bool
			if dec.Decode(&value) != nil || value == nil {
				return Config{}, ErrInvalidConfig
			}
			cfg.DevelopmentMode = *value
			continue
		case "ai_uid", "socket_group_id", "minimum_owner_credential_version":
			var value *uint64
			if dec.Decode(&value) != nil || value == nil {
				return Config{}, ErrInvalidConfig
			}
			if name == "ai_uid" || name == "socket_group_id" {
				if *value == 0 || *value > 1<<32-1 {
					return Config{}, ErrInvalidConfig
				}
				uid := uint32(*value)
				if name == "ai_uid" {
					cfg.AIUID = &uid
				} else {
					cfg.SocketGroupID = &uid
				}
			} else {
				if *value == 0 || *value > domaincore.MaxVersion {
					return Config{}, ErrInvalidConfig
				}
				cfg.MinimumOwnerVersion = identitymodel.CredentialVersion(*value)
			}
			continue
		}
		var value *string
		if err = dec.Decode(&value); err != nil || value == nil {
			return Config{}, ErrInvalidConfig
		}
		switch name {
		case "node_role":
			cfg.NodeRole = domaincore.NodeRole(*value)
		case "instance_id":
			cfg.InstanceID = domaincore.InstanceID(*value)
		case "environment":
			cfg.Environment = *value
		case "data_directory":
			cfg.DataDirectory = *value
		case "log_level":
			cfg.LogLevel = *value
		case "owner_https_listen_address":
			cfg.OwnerHTTPS.ListenAddress = *value
		case "owner_https_certificate_file":
			cfg.OwnerHTTPS.CertificateFile = *value
		case "owner_https_private_key_file":
			cfg.OwnerHTTPS.PrivateKeyFile = *value
		case "owner_https_client_ca_file":
			cfg.OwnerHTTPS.ClientCAFile = *value
		case "agent_https_listen_address":
			cfg.AgentHTTPS.ListenAddress = *value
		case "agent_https_certificate_file":
			cfg.AgentHTTPS.CertificateFile = *value
		case "agent_https_private_key_file":
			cfg.AgentHTTPS.PrivateKeyFile = *value
		case "agent_https_client_ca_file":
			cfg.AgentHTTPS.ClientCAFile = *value
		case "peer_listen_address":
			cfg.PeerListenAddress = *value
		case "listen_address":
			cfg.ListenAddress = *value
		case "instance_unlock_default_ttl", "instance_unlock_max_ttl", "wallet_unlock_default_ttl", "wallet_unlock_max_ttl":
			duration, e := time.ParseDuration(*value)
			if e != nil {
				return Config{}, ErrInvalidConfig
			}
			switch name {
			case "instance_unlock_default_ttl":
				cfg.InstanceLeaseLimits.DefaultTTL = duration
			case "instance_unlock_max_ttl":
				cfg.InstanceLeaseLimits.MaxTTL = duration
			case "wallet_unlock_default_ttl":
				cfg.WalletLeaseLimits.DefaultTTL = duration
			case "wallet_unlock_max_ttl":
				cfg.WalletLeaseLimits.MaxTTL = duration
			}
		default:
			return Config{}, ErrInvalidConfig
		}
	}
	if token, err = dec.Token(); err != nil || token != json.Delim('}') {
		return Config{}, ErrInvalidConfig
	}
	if _, err = dec.Token(); err != io.EOF {
		return Config{}, ErrInvalidConfig
	}
	if !cfg.NodeRole.IsInstanceRole() || !filepath.IsAbs(cfg.DataDirectory) || cfg.InstanceLeaseLimits.Validate() != nil || cfg.WalletLeaseLimits.Validate() != nil {
		return Config{}, ErrInvalidConfig
	}
	if seen["worker_schedule_v1"] && cfg.NodeRole == domaincore.RoleBackup {
		return Config{}, ErrInvalidConfig
	}
	if cfg.AgentHTTPS != (OwnerHTTPS{}) && (cfg.NodeRole != domaincore.RoleLocal || cfg.AgentHTTPS.ClientCAFile == "" || cfg.AgentHTTPS.Validate() != nil) {
		return Config{}, ErrInvalidConfig
	}
	if ValidatePeerConfig(cfg) != nil || cfg.OwnerHTTPS.Validate() != nil {
		return Config{}, ErrInvalidConfig
	}
	if _, err = parseLogLevel(cfg.LogLevel); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func parseLogLevel(value string) (slog.Level, error) {
	switch value {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, ErrInvalidConfig
	}
}

func NewLogger(w io.Writer, level string) (*slog.Logger, error) {
	parsed, err := parseLogLevel(level)
	if err != nil {
		return nil, err
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: parsed})), nil
}
