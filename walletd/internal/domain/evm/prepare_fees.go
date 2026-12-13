package evm

import core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

// PrepareFeeSchedule supplies the legacy exact parameters and the server
// ceilings for dynamic quotes on explicitly registered networks.
type PrepareFeeSchedule struct{ Native, ERC20, Contract EIP1559FeeBounds }

func (s PrepareFeeSchedule) Validate() error {
	for _, f := range []EIP1559FeeBounds{s.Native, s.ERC20, s.Contract} {
		g, e := f.MaxGasLimit.Uint64()
		if e != nil || g < NativeTransferBaseGas || f.Validate() != nil {
			return core.ErrInvalidArgument
		}
	}
	return nil
}
func (s PrepareFeeSchedule) For(kind OperationKind) (EIP1559FeeBounds, error) {
	switch kind {
	case NativeTransfer:
		return s.Native, nil
	case ERC20Transfer:
		return s.ERC20, nil
	case TrustedContractCall:
		return s.Contract, nil
	}
	return EIP1559FeeBounds{}, core.ErrInvalidArgument
}
