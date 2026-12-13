package canonicalcbor

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"

type assetUnitsDTO struct {
	Native policyMetadataDTO  `cbor:"1,keyasint"`
	Token  *policyMetadataDTO `cbor:"2,keyasint"`
}

func assetUnitsWire(units evm.AssetUnits) *assetUnitsDTO {
	if units == (evm.AssetUnits{}) {
		return nil
	}
	d := &assetUnitsDTO{Native: policyMetadataWire(units.Native)}
	if units.Token != (evm.PolicyAssetMetadata{}) {
		token := policyMetadataWire(units.Token)
		d.Token = &token
	}
	return d
}
func (d *assetUnitsDTO) value() (units evm.AssetUnits, err error) {
	if d == nil {
		return units, nil
	}
	units.Native, err = d.Native.value()
	if err == nil && d.Token != nil {
		units.Token, err = d.Token.value()
	}
	return units, err
}
