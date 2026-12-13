package evm

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/endpoint"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"io"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"sync/atomic"

	"net/http"

	domain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// This transport is private to the fixed SDK client. It has no ambient proxy,
// redirects, batch calls, compression expansion or generic write-RPC escape.
type readTransport struct {
	base     *http.Transport
	endpoint string
	maxBytes uint64
}

func newReadHTTP(s domain.RPCSettings) (*http.Client, *readTransport) {
	u, _ := url.Parse(s.Endpoint) // validated during offline construction
	private, _ := netip.ParseAddr(s.ApprovedPrivateIP)
	loopback := s.AllowLoopbackHTTP && u.Scheme == "http"
	if loopback {
		private, _ = netip.ParseAddr(u.Hostname())
	}
	t := &readTransport{endpoint: s.Endpoint, maxBytes: s.MaxResponseBytes, base: endpoint.Transport(u, s.RequestTimeout, private, loopback)}
	return &http.Client{Transport: t, Timeout: s.RequestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return domain.ErrRPCResponse }}, t
}

func (t *readTransport) RoundTrip(req *http.Request) (response *http.Response, err error) {
	if req == nil || req.URL == nil || req.Host != "" && req.Host != req.URL.Host || req.URL.String() != t.endpoint || req.Method != http.MethodPost || req.Body == nil {
		return nil, domain.ErrRPCResponse
	}
	defer func() {
		result := op.Succeeded
		if err != nil {
			result = op.Failed
		}
		op.Event(req.Context(), op.RPCRead, result, "")
	}()
	release, e := op.Enter(req.Context(), op.RPC, "")
	if e != nil {
		return nil, e
	}
	defer release()
	limit := 4096
	permit, quoted := req.Context().Value(quotePermitKey{}).(quotePermit)
	if quoted {
		limit = 2*domain.MaxUnsignedTransactionBytes + 4096
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, int64(limit)+1))
	_ = req.Body.Close()
	if err != nil || len(body) > limit {
		return nil, domain.ErrRPCLimit
	}
	var call struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(body, &call) != nil || !(readMethod(call.Method) || quoted && permit.method == call.Method && (call.Method == "eth_call" || call.Method == "eth_estimateGas") && bytes.Equal(permit.params, call.Params)) {
		return nil, domain.ErrRPCResponse
	}
	copy := req.Clone(req.Context())
	copy.Body = io.NopCloser(bytes.NewReader(body))
	copy.Header.Set("Accept-Encoding", "identity")
	var tlsFailed atomic.Bool
	if copy.URL.Scheme == "https" {
		trace := &httptrace.ClientTrace{TLSHandshakeDone: func(_ tls.ConnectionState, err error) { tlsFailed.Store(err != nil) }}
		copy = copy.WithContext(httptrace.WithClientTrace(copy.Context(), trace))
	}
	resp, err := t.base.RoundTrip(copy)
	if err != nil {
		if errors.Is(err, endpoint.ErrDNS) {
			return nil, domain.ErrRPCDNS
		}
		if tlsFailed.Load() {
			return nil, domain.ErrRPCTLS
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > int64(t.maxBytes) {
		return nil, domain.ErrRPCLimit
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity" {
		return nil, domain.ErrRPCResponse
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(t.maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) > t.maxBytes {
		return nil, domain.ErrRPCLimit
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	return resp, nil
}

func readMethod(method string) bool {
	switch method {
	case "eth_maxPriorityFeePerGas", "eth_chainId", "eth_getBlockByNumber", "eth_getTransactionCount", "eth_getBalance", "eth_getTransactionByHash", "eth_getTransactionReceipt":
		return true
	}
	return false
}
