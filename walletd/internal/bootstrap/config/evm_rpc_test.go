package config

import (
	"encoding/json"
	"strings"
	"testing"
)

const rpcProfileJSON = `{"chain_id":"1","endpoint":"https://rpc.example.invalid/path","request_timeout":"1s","query_timeout":"10s","max_response_bytes":1048576,"max_scan_blocks":32,"max_block_transactions":1024,"finality":"confirmations","confirmations":12}`

func rpcConfig(profile string) string {
	return `{"node_role":"local","data_directory":"/var/lib/agent-wallet/local","evm_rpc_profiles":` + profile + `}`
}
func TestDecodeEVMRPCProfilesIsStrictAndOffline(t *testing.T) {
	cfg, e := DecodeConfig(strings.NewReader(rpcConfig("[" + rpcProfileJSON + "]")))
	if e != nil || len(cfg.EVMRPCProfiles) != 1 || cfg.EVMRPCProfiles[0].Validate() != nil {
		t.Fatal("valid config", e)
	}
	if _, e = DecodeConfig(strings.NewReader(rpcConfig("[]"))); e != nil {
		t.Fatal("explicit disabled configuration")
	}
	for _, p := range []string{"null", "{}", `[null]`, `[{}]`, "[" + rpcProfileJSON + "," + rpcProfileJSON + "]", "[" + strings.Replace(rpcProfileJSON, `"chain_id":"1"`, `"chain_id":"1","chain_id":"2"`, 1) + "]", "[" + strings.Replace(rpcProfileJSON, `"confirmations":12`, `"confirmations":null`, 1) + "]", "[" + strings.Replace(rpcProfileJSON, `"endpoint":"https://rpc.example.invalid/path"`, `"endpoint":"http://127.0.0.1:8545"`, 1) + "]", "[" + strings.Replace(rpcProfileJSON, `"confirmations":12`, `"confirmations":12,"unknown":true`, 1) + "]"} {
		if _, e := DecodeConfig(strings.NewReader(rpcConfig(p))); e == nil {
			t.Fatal("invalid RPC configuration accepted", p)
		}
	}
	for _, field := range []string{"chain_id", "endpoint", "request_timeout", "query_timeout", "max_response_bytes", "max_scan_blocks", "max_block_transactions", "finality", "confirmations"} {
		var fields map[string]any
		if json.Unmarshal([]byte(rpcProfileJSON), &fields) != nil {
			t.Fatal("bad fixture")
		}
		delete(fields, field)
		raw, _ := json.Marshal(fields)
		if _, e := DecodeConfig(strings.NewReader(rpcConfig("[" + string(raw) + "]"))); e == nil {
			t.Fatal("required field omitted", field)
		}
	}
}

func TestPrivateRPCRequiresExactHTTPSProfile(t *testing.T) {
	private := strings.Replace(rpcProfileJSON, "https://rpc.example.invalid/path", "https://10.0.0.5:8545", 1)
	if _, e := DecodeConfig(strings.NewReader(rpcConfig("[" + private + "]"))); e == nil {
		t.Fatal("unsigned private exception")
	}
	for _, tc := range []struct {
		ip    string
		valid bool
	}{{"10.0.0.5", true}, {"10.0.0.6", false}, {"169.254.169.254", false}, {"10.0.0.0/8", false}} {
		raw := strings.Replace(private, `"chain_id"`, `"approved_private_ip":"`+tc.ip+`","chain_id"`, 1)
		_, e := DecodeConfig(strings.NewReader(rpcConfig("[" + raw + "]")))
		if (e == nil) != tc.valid {
			t.Fatal(tc, e)
		}
	}
}

func TestNetworkRegistrationV1(t *testing.T) {
	for _, tc := range []struct {
		id, network string
		ok          bool
	}{
		{"73571", `{"name":"Custom X","native_symbol":"X","native_decimals":8,"fee_rule":"read-only/v1"}`, true},
		{"8453", "{}", true}, {"73571", "{}", false},
		{"73571", `{"name":"X","native_symbol":"X","native_decimals":0,"fee_rule":"execution/v1"}`, true},
		{"8453", `{"name":"Base","native_symbol":"ETH","native_decimals":18,"fee_rule":"execution/v1"}`, false},
		{"73571", `{"name":"X","native_symbol":"X","fee_rule":"execution/v1"}`, false},
		{"73571", `{"name":"X","native_symbol":"X","native_decimals":256,"fee_rule":"execution/v1"}`, false},
		{"73571", `{"name":"X","native_symbol":"X","native_decimals":18,"fee_rule":"bad/v1"}`, false},
	} {
		raw := strings.Replace(rpcProfileJSON, `"chain_id":"1"`, `"network_v1":`+tc.network+`,"chain_id":"`+tc.id+`"`, 1)
		cfg, e := DecodeConfig(strings.NewReader(rpcConfig("[" + raw + "]")))
		if (e == nil) != tc.ok {
			t.Fatal(tc, e)
		}
		if tc.id == "8453" && e == nil && cfg.EVMRPCProfiles[0].Network.Rule != "additive-rollup/v1" {
			t.Fatal("wrong preset")
		}
	}
}
