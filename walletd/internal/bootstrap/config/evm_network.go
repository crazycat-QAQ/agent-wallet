package config

import (
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// An empty object selects a known preset. Custom networks explicitly declare
// their trusted metadata, including zero when the native unit has no decimals.
func decodeNetwork(d *json.Decoder) (evm.Network, bool, error) {
	var n evm.Network
	fields := 0
	err := configObject(d, func(key string) error {
		fields++
		switch key {
		case "name":
			return d.Decode(&n.Name)
		case "native_symbol":
			return d.Decode(&n.Symbol)
		case "native_decimals":
			var decimals *uint8
			if d.Decode(&decimals) != nil || decimals == nil {
				return ErrInvalidConfig
			}
			n.Decimals = *decimals
		case "fee_rule":
			return d.Decode(&n.Rule)
		default:
			return ErrInvalidConfig
		}
		return nil
	})
	if err != nil || fields != 0 && fields != 4 {
		return evm.Network{}, false, ErrInvalidConfig
	}
	return n, fields == 0, nil
}
