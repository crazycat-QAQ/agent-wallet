// Package endpoint constructs a bounded HTTP client for one trusted profile.
package endpoint

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ErrDNS carries no resolver or endpoint details.
var ErrDNS = errors.New("endpoint DNS resolution failed")

var errDenied = errors.New("endpoint not permitted")

type lookup func(context.Context, string, string) ([]netip.Addr, error)
type dial func(context.Context, string, string) (net.Conn, error)

// Non-public and special-use ranges not covered by IsGlobalUnicast.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}
var globalV6 = netip.MustParsePrefix("2000::/3")

func allowed(ip netip.Addr, pinned netip.Addr, loopback bool) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	// These metadata endpoints can sit inside otherwise approvable private ranges.
	if ip == netip.MustParseAddr("fd00:ec2::254") || ip == netip.MustParseAddr("192.0.0.192") || ip == netip.MustParseAddr("100.100.100.200") {
		return false
	}
	if pinned.IsValid() && ip != pinned {
		return false
	}
	if ip.IsLoopback() {
		return loopback && ip == pinned
	}
	if ip.IsPrivate() {
		return ip == pinned
	}
	if !ip.IsGlobalUnicast() || ip.Is6() && !globalV6.Contains(ip) {
		return false
	}
	for _, prefix := range special {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
func pinnedDial(host, port string, private netip.Addr, loopback bool, resolve lookup, connect dial) dial {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(address)
		if e != nil || network != "tcp" || !strings.EqualFold(h, host) || p != port {
			return nil, errDenied
		}
		ip, e := netip.ParseAddr(host)
		ips := []netip.Addr{ip}
		if e != nil {
			ips, e = resolve(ctx, "ip", host)
			if e != nil || len(ips) == 0 {
				return nil, ErrDNS
			}
		}
		if len(ips) == 0 || len(ips) > 32 {
			return nil, errDenied
		}
		for _, ip := range ips {
			if !allowed(ip, private, loopback) {
				return nil, errDenied
			}
		}
		// Dial exactly the vetted addresses. TLS still verifies the configured DNS name.
		for _, ip := range ips {
			conn, e := connect(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
			if e == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, errDenied
	}
}

// Transport is bound to one scheme/host/port. Caller binds request path and
// methods, disables redirects and caps the decoded body for its protocol.
func Transport(u *url.URL, timeout time.Duration, private netip.Addr, loopback bool) *http.Transport {
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return &http.Transport{Proxy: nil, DialContext: pinnedDial(u.Hostname(), port, private, loopback, net.DefaultResolver.LookupNetIP, (&net.Dialer{Timeout: timeout}).DialContext), TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, IdleConnTimeout: timeout, MaxIdleConns: 2, MaxIdleConnsPerHost: 2, MaxConnsPerHost: 4, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10}
}
