package config

import (
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func decodeLimits(d *json.Decoder) (map[string]core.ResourceBudget, error) {
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, ErrInvalidConfig
	}
	out := map[string]core.ResourceBudget{}
	for d.More() {
		t, e = d.Token()
		k, ok := t.(string)
		if e != nil || !ok {
			return nil, ErrInvalidConfig
		}
		switch k {
		case "ingress", "agent", "auth", "wallet", "mpc", "pairing", "recovery", "rpc", "key", "outbox":
		default:
			return nil, ErrInvalidConfig
		}
		if _, dup := out[k]; dup {
			return nil, ErrInvalidConfig
		}
		t, e = d.Token()
		if e != nil || t != json.Delim('{') {
			return nil, ErrInvalidConfig
		}
		var b core.ResourceBudget
		for d.More() {
			field, e := d.Token()
			if e != nil {
				return nil, ErrInvalidConfig
			}
			var ptr *int
			switch field {
			case "per_second":
				ptr = &b.Rate
			case "burst":
				ptr = &b.Burst
			case "in_flight":
				ptr = &b.Active
			default:
				return nil, ErrInvalidConfig
			}
			if *ptr != 0 || d.Decode(ptr) != nil || *ptr < 1 {
				return nil, ErrInvalidConfig
			}
		}
		if _, e = d.Token(); e != nil || !b.Valid() {
			return nil, ErrInvalidConfig
		}
		out[k] = b
	}
	_, e = d.Token()
	return out, e
}
