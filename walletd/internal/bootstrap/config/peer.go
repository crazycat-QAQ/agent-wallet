package config

import (
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"net"
	"net/url"
)

func decodePeerEndpoints(d *json.Decoder) (map[string]string, error) {
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, ErrInvalidConfig
	}
	out := map[string]string{}
	for d.More() {
		t, e := d.Token()
		name, ok := t.(string)
		if e != nil || !ok || !core.ValidToken(name, 128) || len(out) >= 64 {
			return nil, ErrInvalidConfig
		}
		if _, ok = out[name]; ok {
			return nil, ErrInvalidConfig
		}
		var value string
		if d.Decode(&value) != nil {
			return nil, ErrInvalidConfig
		}
		u, e := url.Parse(value)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
			return nil, ErrInvalidConfig
		}
		out[name] = value
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') {
		return nil, ErrInvalidConfig
	}
	return out, nil
}
func ValidatePeerConfig(c Config) error {
	if c.PeerListenAddress != "" {
		if c.NodeRole != core.RolePolicy {
			return ErrInvalidConfig
		}
		if _, _, e := net.SplitHostPort(c.PeerListenAddress); e != nil {
			return ErrInvalidConfig
		}
	}
	if len(c.PeerEndpoints) > 0 && c.NodeRole != core.RoleLocal {
		return ErrInvalidConfig
	}
	return nil
}
