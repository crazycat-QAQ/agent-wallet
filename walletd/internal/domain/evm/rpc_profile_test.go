package evm

import (
	"fmt"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func rpcSettings() RPCSettings {
	return RPCSettings{Selection: chain.Selection{Chain: chain.Ref{Namespace: Namespace, Reference: "1"}, Profile: Descriptor().Ref}, Endpoint: "https://rpc.example.invalid/provider-path", RequestTimeout: time.Second, QueryTimeout: 10 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 32, MaxBlockTransactions: 1024, Finality: FinalityConfirmations, Confirmations: 12}
}
func TestEVMRPCConfigurationRequiresExplicitLimitsAndSafeEndpoint(t *testing.T) {
	s := rpcSettings()
	if s.Validate() != nil {
		t.Fatal("valid owner configuration")
	}
	for _, endpoint := range []string{"http://rpc.example.invalid", "http://localhost:8545", "http://127.0.0.1.evil.invalid", "ws://127.0.0.1:8545", "file:///tmp/rpc", "https://user:password@example.invalid", "https://rpc.example.invalid?key=secret", "https://rpc.example.invalid#fragment", "https://rpc.example.invalid:0", "https://rpc.example.invalid:99999", " https://rpc.example.invalid", "http://[::1%25lo0]:8545"} {
		x := s
		x.Endpoint = endpoint
		x.AllowLoopbackHTTP = true
		if x.Validate() == nil {
			t.Fatal("unsafe endpoint accepted", endpoint)
		}
	}
	for _, endpoint := range []string{"http://127.0.0.1:8545", "http://[::1]:8545"} {
		x := s
		x.Endpoint = endpoint
		if x.Validate() == nil {
			t.Fatal("HTTP opt-in omitted")
		}
		x.AllowLoopbackHTTP = true
		if x.Validate() != nil {
			t.Fatal("explicit local HTTP rejected")
		}
	}
	mutations := []func(*RPCSettings){func(x *RPCSettings) { x.RequestTimeout = 0 }, func(x *RPCSettings) { x.RequestTimeout = 31 * time.Second }, func(x *RPCSettings) { x.QueryTimeout = 0 }, func(x *RPCSettings) { x.QueryTimeout = 3 * time.Minute }, func(x *RPCSettings) { x.MaxResponseBytes = 0 }, func(x *RPCSettings) { x.MaxResponseBytes = 17 << 20 }, func(x *RPCSettings) { x.MaxScanBlocks = 257 }, func(x *RPCSettings) { x.MaxScanBlocks = 0 }, func(x *RPCSettings) { x.MaxBlockTransactions = 4097 }, func(x *RPCSettings) { x.Finality = "guess" }, func(x *RPCSettings) { x.Confirmations = 0 }, func(x *RPCSettings) { x.Finality = FinalityFinalizedTag }, func(x *RPCSettings) { x.Selection.Chain.Reference = "01" }}
	for i, mutate := range mutations {
		x := s
		mutate(&x)
		if x.Validate() == nil {
			t.Fatal("invalid limits accepted", i)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", s, s), s.Endpoint) {
		t.Fatal("default formatting leaked provider path")
	}
}
func FuzzEVMRPCSettings(f *testing.F) {
	f.Add("https://rpc.example.invalid", uint64(8), uint64(4096))
	f.Add("http://127.0.0.1:8545", uint64(256), uint64(1<<20))
	f.Add("https://10.0.0.1", uint64(8), uint64(4096))
	f.Fuzz(func(t *testing.T, endpoint string, blocks, bytes uint64) {
		if len(endpoint) > 4096 {
			return
		}
		s := rpcSettings()
		s.Endpoint = endpoint
		s.AllowLoopbackHTTP = true
		s.MaxScanBlocks = blocks
		s.MaxResponseBytes = bytes
		if s.Validate() != nil {
			return
		}
		if blocks == 0 || blocks > 256 || bytes < 4096 || bytes > 16<<20 {
			t.Fatal("resource bound bypass")
		}
		u, err := url.Parse(endpoint)
		if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			t.Fatal("unexpected RPC endpoint components")
		}
		ip, err := netip.ParseAddr(u.Hostname())
		switch u.Scheme {
		case "http":
			if err != nil || !ip.IsLoopback() {
				t.Fatal("cleartext RPC outside explicit loopback")
			}
		case "https":
			if err == nil && (ip.IsPrivate() || ip.IsLoopback() || !ip.IsGlobalUnicast() || ip.Is4In6()) {
				t.Fatal("unapproved RPC address")
			}
		default:
			t.Fatal("unexpected RPC scheme")
		}
	})
}
