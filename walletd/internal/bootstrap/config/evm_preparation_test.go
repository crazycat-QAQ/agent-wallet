package config

import (
	"strings"
	"testing"
)

const prepareConfig = `{"max_outstanding":8,"native":{"gas_limit":"21000","max_fee_per_gas":"20","max_priority_fee_per_gas":"2"},"erc20":{"gas_limit":"100000","max_fee_per_gas":"20","max_priority_fee_per_gas":"2"},"contract":{"gas_limit":"500000","max_fee_per_gas":"20","max_priority_fee_per_gas":"2"}}`

func TestEVMPreparationStrictConfiguration(t *testing.T) {
	decode := func(body string) (Config, error) {
		return DecodeConfig(strings.NewReader(strings.TrimSuffix(validConfig, "}") + `,"evm_preparation":` + body + `}`))
	}
	c, e := decode(prepareConfig)
	if e != nil || c.EVMPreparation == nil || c.EVMPreparation.Validate() != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"null", "{}", strings.Replace(prepareConfig, `"max_outstanding":8`, `"max_outstanding":0`, 1), strings.Replace(prepareConfig, `"max_outstanding":8`, `"max_outstanding":8,"max_outstanding":9`, 1), strings.Replace(prepareConfig, `"gas_limit":"21000"`, `"gas_limit":21000`, 1), strings.Replace(prepareConfig, `"gas_limit":"21000"`, `"gas_limit":"021000"`, 1), strings.Replace(prepareConfig, `"max_fee_per_gas":"20"`, `"max_fee_per_gas":"1"`, 1), strings.Replace(prepareConfig, `"max_priority_fee_per_gas":"2"`, `"extra":"x"`, 1)} {
		if _, e = decode(s); e != ErrInvalidConfig {
			t.Fatal("unsafe fee config accepted", e)
		}
	}
}
