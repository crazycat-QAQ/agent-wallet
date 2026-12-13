package evm

import (
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

type FinalityMode string

const (
	FinalityConfirmations FinalityMode = "confirmations"
	FinalityFinalizedTag  FinalityMode = "finalized"
)

// RPCSettings is Owner/operations configuration, never request input. There are
// no implicit finality or scan defaults. Bounds are project resource limits.
type RPCSettings struct {
	Network              Network
	Selection            chain.Selection
	Endpoint             string
	AllowLoopbackHTTP    bool
	ApprovedPrivateIP    string
	RequestTimeout       time.Duration
	QueryTimeout         time.Duration
	MaxResponseBytes     uint64
	MaxScanBlocks        uint64
	MaxBlockTransactions uint64
	Finality             FinalityMode
	Confirmations        uint64
}

func (s RPCSettings) Validate() error {
	if s.Network != (Network{}) && s.Network.Validate(s.Selection.Chain.Reference) != nil {
		return core.ErrInvalidArgument
	}
	if ValidateSelection(s.Selection) != nil || s.RequestTimeout <= 0 || s.RequestTimeout > 30*time.Second || s.QueryTimeout < s.RequestTimeout || s.QueryTimeout > 2*time.Minute || s.MaxResponseBytes < 4096 || s.MaxResponseBytes > 16<<20 || s.MaxScanBlocks == 0 || s.MaxScanBlocks > 256 || s.MaxBlockTransactions == 0 || s.MaxBlockTransactions > 4096 {
		return core.ErrInvalidArgument
	}
	if s.Finality != FinalityConfirmations && s.Finality != FinalityFinalizedTag || s.Finality == FinalityConfirmations && (s.Confirmations == 0 || s.Confirmations > 1_000_000) || s.Finality == FinalityFinalizedTag && s.Confirmations != 0 {
		return core.ErrInvalidArgument
	}
	if len(s.Endpoint) == 0 || len(s.Endpoint) > 2048 || strings.TrimSpace(s.Endpoint) != s.Endpoint || strings.ContainsAny(s.Endpoint, "\\\r\n\t") {
		return core.ErrInvalidArgument
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != s.Endpoint || strings.HasSuffix(u.Host, ":") {
		return core.ErrInvalidArgument
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return core.ErrInvalidArgument
		}
	}
	host := u.Hostname()
	if strings.Contains(host, "%") || strings.Contains(s.Endpoint, "#") {
		return core.ErrInvalidArgument
	}
	ip, ipErr := netip.ParseAddr(host)
	if ipErr != nil && !validRPCHost(host) {
		return core.ErrInvalidArgument
	}
	if s.ApprovedPrivateIP != "" {
		addr, e := netip.ParseAddr(s.ApprovedPrivateIP)
		if e != nil || addr.Zone() != "" || !addr.IsPrivate() || addr.String() != s.ApprovedPrivateIP || addr.Is4In6() || u.Scheme != "https" || ipErr == nil && ip != addr {
			return core.ErrInvalidArgument
		}
	}
	if u.Scheme == "https" {
		if ipErr == nil && (ip.IsPrivate() && s.ApprovedPrivateIP == "" || ip.IsLoopback() || !ip.IsGlobalUnicast() || ip.Is4In6()) {
			return core.ErrInvalidArgument
		}

		return nil
	}
	ip, err = netip.ParseAddr(u.Hostname())
	if u.Scheme != "http" || !s.AllowLoopbackHTTP || err != nil || !ip.IsLoopback() || ip.Zone() != "" {
		return core.ErrInvalidArgument
	}
	return nil
}

// Endpoint paths may contain provider identifiers; default formatting is redacted.
func (RPCSettings) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("EVMRPCSettings{redacted}")) }
func (RPCSettings) LogValue() slog.Value         { return slog.StringValue("EVMRPCSettings{redacted}") }
func (RPCSettings) MarshalJSON() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (s *RPCSettings) UnmarshalJSON([]byte) error {
	if s != nil {
		*s = RPCSettings{}
	}
	return core.ErrInvalidMessageEncoding
}

// ReadError never carries endpoint/provider text and is not a persisted job code.
type ReadError string

const (
	ErrGasLimitTooLow   ReadError = "GAS_LIMIT_TOO_LOW"
	ErrTokenAmountLimit ReadError = "TOKEN_AMOUNT_LIMIT"
	ErrPolicyGasLimit   ReadError = "GAS_LIMIT_ABOVE_POLICY"
	ErrPolicyFeeCap     ReadError = "FEE_CAP_ABOVE_POLICY"
	ErrPolicyTipCap     ReadError = "TIP_CAP_ABOVE_POLICY"
	ErrFeeBelowBase     ReadError = "FEE_CAP_BELOW_BASE_FEE"
	ErrGasEstimate      ReadError = "GAS_ESTIMATE_FAILED"
	ErrRPCDNS           ReadError = "RPC_DNS_FAILED"
	ErrRPCTLS           ReadError = "RPC_TLS_FAILED"
	ErrRPCUnavailable   ReadError = "RPC_UNAVAILABLE"
	ErrRPCResponse      ReadError = "RPC_INVALID_RESPONSE"
	ErrRPCChain         ReadError = "RPC_CHAIN_MISMATCH"
	ErrRPCLimit         ReadError = "RPC_LIMIT_EXCEEDED"
	ErrRPCUnsupported   ReadError = "RPC_UNSUPPORTED_TRANSACTION"
)

func (e ReadError) Error() string {
	switch e {
	case ErrGasLimitTooLow, ErrTokenAmountLimit, ErrPolicyGasLimit, ErrPolicyFeeCap, ErrPolicyTipCap, ErrFeeBelowBase, ErrGasEstimate, ErrRPCDNS, ErrRPCTLS, ErrRPCUnavailable, ErrRPCResponse, ErrRPCChain, ErrRPCLimit, ErrRPCUnsupported:
		return string(e)
	}
	return "UNKNOWN_RPC_ERROR"
}

func validRPCHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// LimitError carries only public decimal values from the authenticated policy or fee simulation.
type LimitError struct {
	Code            ReadError
	Required, Limit string
}

func (e *LimitError) Error() string { return e.Code.Error() }
func (e *LimitError) Unwrap() error { return e.Code }
