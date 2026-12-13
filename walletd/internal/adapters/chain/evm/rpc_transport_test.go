package evm

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/endpoint"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func transportSettings(endpoint string) domain.RPCSettings {
	return domain.RPCSettings{Selection: chain.Selection{Chain: chain.Ref{Namespace: domain.Namespace, Reference: "1"}, Profile: domain.Descriptor().Ref}, Endpoint: endpoint, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: time.Second, MaxResponseBytes: 4096, MaxScanBlocks: 1, MaxBlockTransactions: 1, Finality: domain.FinalityConfirmations, Confirmations: 1}
}
func TestEVMReadResultCancellationAfterSDKSuccessIsNotPublished(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	out, e := readResult(ctx, time.Second, func(context.Context) (uint64, error) { cancel(); return 42, nil })
	if !errors.Is(e, context.Canceled) || out != 0 {
		t.Fatal("late cancellation published SDK success", out, e)
	}
}
func TestEVMRPCTransportLimitsRedirectsAndMethodAllowlist(t *testing.T) {
	for _, name := range []string{"oversized", "chunked-oversized", "redirect", "compressed", "write", "generic-call", "generic-estimate", "batch", "other-endpoint", "provider-error", "timeout"} {
		t.Run(name, func(t *testing.T) {
			var targetCalls atomic.Uint64
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetCalls.Add(1) }))
			defer target.Close()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch name {
				case "oversized":
					w.Header().Set("Content-Length", "5000")
					_, _ = io.WriteString(w, strings.Repeat("x", 5000))
				case "chunked-oversized":
					w.(http.Flusher).Flush()
					_, _ = io.WriteString(w, strings.Repeat("x", 5000))
				case "redirect":
					http.Redirect(w, r, target.URL+"/admin", http.StatusTemporaryRedirect)
				case "compressed":
					w.Header().Set("Content-Encoding", "gzip")
					_, _ = io.WriteString(w, "fake")
				case "provider-error":
					http.Error(w, "secret-provider-path", http.StatusInternalServerError)
				case "timeout":
					select {
					case <-r.Context().Done():
					case <-time.After(100 * time.Millisecond):
					}
				default:
					_, _ = io.WriteString(w, "{}")
				}
			}))
			defer server.Close()
			s := transportSettings(server.URL)
			if name == "timeout" {
				s.RequestTimeout = 20 * time.Millisecond
			}
			client, transport := newReadHTTP(s)
			defer transport.base.CloseIdleConnections()
			body := `{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}`
			endpoint := server.URL
			if name == "write" {
				body = `{"method":"eth_sendRawTransaction"}`
			}
			if name == "generic-call" {
				body = `{"method":"eth_call","params":[{},"latest"]}`
			}
			if name == "generic-estimate" {
				body = `{"method":"eth_estimateGas","params":[{}]}`
			}
			if name == "batch" {
				body = `[{"method":"eth_chainId"}]`
			}
			if name == "other-endpoint" {
				endpoint = target.URL
			}
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, strings.NewReader(body))
			resp, e := client.Do(req)
			if resp != nil {
				resp.Body.Close()
			}
			if e == nil {
				t.Fatal("unsafe HTTP request accepted")
			}
			if targetCalls.Load() != 0 {
				t.Fatal("endpoint/redirect escaped configuration")
			}
		})
	}
}

func TestChainIDDiagnosesRPCConnection(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	for _, want := range []domain.ReadError{domain.ErrRPCDNS, domain.ErrRPCTLS} {
		c, err := NewReadOnlyRPC(t.Context(), transportSettings("https://rpc.example/provider-credential"))
		if err != nil {
			t.Fatal(err)
		}
		c.transport.base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if want == domain.ErrRPCDNS {
				return nil, endpoint.ErrDNS
			}
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		}
		_, err = c.ChainID(t.Context())
		c.Close()
		if err != want {
			t.Fatalf("got %v want %v", err, want)
		}
	}
}
