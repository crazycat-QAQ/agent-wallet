package evm

// FeeContract is part of the signed business plan (not an Ethereum wire
// field). The empty encoding is the frozen legacy execution-cap contract.
type FeeContract string

const (
	ExecutionCapV1     FeeContract = "execution/cap/v1"
	InclusiveCapV1     FeeContract = "inclusive-rollup/cap/v1"
	AdditiveCapV1      FeeContract = "additive-rollup/cap/v1"
	AdditiveEstimateV1 FeeContract = "additive-rollup/estimate/v1"
)

func (f FeeContract) Rule() FeeRule {
	switch f {
	case "", ExecutionCapV1:
		return ExecutionFees
	case InclusiveCapV1:
		return InclusiveFees
	case AdditiveCapV1, AdditiveEstimateV1:
		return AdditiveFees
	default:
		return ""
	}
}

// AssetUnits pins the display-to-base-unit conversion approved with a new
// intent. Legacy plans keep their original byte representation and policy.
type AssetUnits struct{ Native, Token PolicyAssetMetadata }

func (u AssetUnits) validFor(f FeeContract, kind OperationKind) bool {
	if f == "" {
		return u == (AssetUnits{})
	}
	if u.Native.Validate() != nil {
		return false
	}
	if kind == ERC20Transfer {
		return u.Token.Validate() == nil
	}
	return u.Token == (PolicyAssetMetadata{})
}
