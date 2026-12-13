package config

import (
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// max_outstanding controls node capacity. Retired fee schedules are decoded
// for config-file upgrades but do not grant authority to prepare new payments.
type EVMPreparation struct {
	Fees           evm.PrepareFeeSchedule
	MaxOutstanding uint64
}

func (v EVMPreparation) Validate() error {
	if (v.Fees != (evm.PrepareFeeSchedule{}) && v.Fees.Validate() != nil) || v.MaxOutstanding == 0 || v.MaxOutstanding > core.MaxVersion {
		return ErrInvalidConfig
	}
	return nil
}

func decodeEVMPreparation(d *json.Decoder) (v EVMPreparation, err error) {
	if token, e := d.Token(); e != nil || token != json.Delim('{') {
		return v, ErrInvalidConfig
	}
	seen := map[string]bool{}
	for d.More() {
		token, e := d.Token()
		name, ok := token.(string)
		if e != nil || !ok || seen[name] {
			return v, ErrInvalidConfig
		}
		seen[name] = true
		if name == "max_outstanding" {
			var n *uint64
			if d.Decode(&n) != nil || n == nil {
				return v, ErrInvalidConfig
			}
			v.MaxOutstanding = *n
			continue
		}
		fees, e := decodePrepareFees(d)
		if e != nil {
			return v, e
		}
		switch name {
		case "native":
			v.Fees.Native = fees
		case "erc20":
			v.Fees.ERC20 = fees
		case "contract":
			v.Fees.Contract = fees
		default:
			return v, ErrInvalidConfig
		}
	}
	if token, e := d.Token(); e != nil || token != json.Delim('}') || (len(seen) != 4 && len(seen) != 1) || v.Validate() != nil {
		return EVMPreparation{}, ErrInvalidConfig
	}
	// Accept old configuration files without enabling fresh legacy requests.
	v.Fees = evm.PrepareFeeSchedule{}
	return v, nil
}

func decodePrepareFees(d *json.Decoder) (v evm.EIP1559FeeBounds, err error) {
	if token, e := d.Token(); e != nil || token != json.Delim('{') {
		return v, ErrInvalidConfig
	}
	seen := map[string]bool{}
	for d.More() {
		token, e := d.Token()
		name, ok := token.(string)
		if e != nil || !ok || seen[name] {
			return v, ErrInvalidConfig
		}
		seen[name] = true
		var text *string
		if d.Decode(&text) != nil || text == nil {
			return v, ErrInvalidConfig
		}
		switch name {
		case "gas_limit":
			v.MaxGasLimit, e = evm.ParseGasLimit(*text)
		case "max_fee_per_gas":
			v.MaxFeePerGas, e = evm.ParseUint256(*text)
		case "max_priority_fee_per_gas":
			v.MaxPriorityFeePerGas, e = evm.ParseUint256(*text)
		default:
			return v, ErrInvalidConfig
		}
		if e != nil {
			return v, ErrInvalidConfig
		}
	}
	if token, e := d.Token(); e != nil || token != json.Delim('}') || len(seen) != 3 || v.Validate() != nil {
		return evm.EIP1559FeeBounds{}, ErrInvalidConfig
	}
	return v, nil
}
