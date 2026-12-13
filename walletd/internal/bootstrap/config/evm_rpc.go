package config

import (
	"encoding/json"
	"strconv"
	"time"

	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func decodeRPCProfiles(dec *json.Decoder) ([]evm.RPCSettings, error) {
	token, err := dec.Token()
	if err != nil || token != json.Delim('[') {
		return nil, ErrInvalidConfig
	}
	profiles := make([]evm.RPCSettings, 0)
	chains := make(map[chain.Selection]bool)
	for dec.More() {
		if len(profiles) >= 16 {
			return nil, ErrInvalidConfig
		}
		profile, err := decodeRPCProfile(dec)
		if err != nil || chains[profile.Selection] {
			return nil, ErrInvalidConfig
		}
		chains[profile.Selection] = true
		profiles = append(profiles, profile)
	}
	if token, err = dec.Token(); err != nil || token != json.Delim(']') {
		return nil, ErrInvalidConfig
	}
	return profiles, nil
}
func decodeRPCProfile(dec *json.Decoder) (evm.RPCSettings, error) {
	var preset bool
	var s evm.RPCSettings
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return s, ErrInvalidConfig
	}
	seen := make(map[string]bool)
	s.Selection = chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace}, Profile: evm.Descriptor().Ref}
	for dec.More() {
		token, err = dec.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return s, ErrInvalidConfig
		}
		seen[name] = true
		switch name {
		case "network_v1":
			var err error
			s.Network, preset, err = decodeNetwork(dec)
			if err != nil {
				return s, err
			}
		case "approved_private_ip", "chain_id", "endpoint", "request_timeout", "query_timeout", "finality":
			var value *string
			if dec.Decode(&value) != nil || value == nil {
				return s, ErrInvalidConfig
			}
			switch name {
			case "approved_private_ip":
				if *value == "" {
					return s, ErrInvalidConfig
				}
				s.ApprovedPrivateIP = *value
			case "chain_id":
				s.Selection.Chain.Reference = *value
			case "endpoint":
				s.Endpoint = *value
			case "finality":
				s.Finality = evm.FinalityMode(*value)
			default:
				d, err := time.ParseDuration(*value)
				if err != nil {
					return s, ErrInvalidConfig
				}
				if name == "request_timeout" {
					s.RequestTimeout = d
				} else {
					s.QueryTimeout = d
				}
			}
		case "allow_loopback_http":
			var value *bool
			if dec.Decode(&value) != nil || value == nil {
				return s, ErrInvalidConfig
			}
			s.AllowLoopbackHTTP = *value
		case "max_response_bytes", "max_scan_blocks", "max_block_transactions", "confirmations":
			var value *uint64
			if dec.Decode(&value) != nil || value == nil {
				return s, ErrInvalidConfig
			}
			switch name {
			case "max_response_bytes":
				s.MaxResponseBytes = *value
			case "max_scan_blocks":
				s.MaxScanBlocks = *value
			case "max_block_transactions":
				s.MaxBlockTransactions = *value
			case "confirmations":
				s.Confirmations = *value
			}
		default:
			return s, ErrInvalidConfig
		}
	}
	if token, err = dec.Token(); err != nil || token != json.Delim('}') {
		return s, ErrInvalidConfig
	}
	for _, name := range []string{"chain_id", "endpoint", "request_timeout", "query_timeout", "max_response_bytes", "max_scan_blocks", "max_block_transactions", "finality", "confirmations"} {
		if !seen[name] {
			return s, ErrInvalidConfig
		}
	}
	if preset {
		var ok bool
		s.Network, ok = evm.NetworkPreset(s.Selection.Chain.Reference)
		if !ok {
			return s, ErrInvalidConfig
		}
	}
	if seen["network_v1"] && s.Network.Validate(s.Selection.Chain.Reference) != nil {
		return s, ErrInvalidConfig
	}
	if s.Validate() != nil {
		return s, ErrInvalidConfig
	}
	return s, nil
}

func (c Config) FinalityRules() map[string]string {
	rules := make(map[string]string, len(c.EVMRPCProfiles))
	for _, profile := range c.EVMRPCProfiles {
		rule := string(profile.Finality)
		if profile.Confirmations != 0 {
			rule += ":" + strconv.FormatUint(profile.Confirmations, 10)
		}
		rules[profile.Selection.Chain.Reference] = rule
	}
	return rules
}
