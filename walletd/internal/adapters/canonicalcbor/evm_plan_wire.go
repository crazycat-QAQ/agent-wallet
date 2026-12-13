package canonicalcbor

import (
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// Legacy keys remain mandatory, including explicit nulls. Key 9 binds explicit fee terms.
type evmPlanDTO struct {
	Quote         *feeQuoteDTO          `cbor:"11,keyasint,omitempty"`
	Units         *assetUnitsDTO        `cbor:"10,keyasint,omitempty"`
	FeeContract   domainevm.FeeContract `cbor:"9,keyasint,omitempty"`
	Domain        string                `cbor:"1,keyasint"`
	PlanVersion   uint64                `cbor:"2,keyasint"`
	ParserVersion uint64                `cbor:"3,keyasint"`
	Binding       evmPlanBindingDTO     `cbor:"4,keyasint"`
	Operation     string                `cbor:"5,keyasint"`
	Accounting    string                `cbor:"6,keyasint"`
	Transaction   evmPlanTransactionDTO `cbor:"7,keyasint"`
	Details       evmPlanDetailsDTO     `cbor:"8,keyasint"`
}
type evmPlanBindingDTO struct {
	Namespace        string `cbor:"1,keyasint"`
	ChainID          string `cbor:"2,keyasint"`
	ProfileID        string `cbor:"3,keyasint"`
	RulesVersion     uint64 `cbor:"4,keyasint"`
	InstanceID       string `cbor:"5,keyasint"`
	WalletID         string `cbor:"6,keyasint"`
	AddressID        string `cbor:"7,keyasint"`
	KeyRef           string `cbor:"8,keyasint"`
	BackendID        string `cbor:"9,keyasint"`
	DerivationScheme string `cbor:"10,keyasint"`
	DerivationPath   string `cbor:"11,keyasint"`
	RootIdentityHash []byte `cbor:"12,keyasint"`
}
type evmPlanTransactionDTO struct {
	Type                 uint64   `cbor:"1,keyasint"`
	From                 []byte   `cbor:"2,keyasint"`
	To                   []byte   `cbor:"3,keyasint"`
	Nonce                uint64   `cbor:"4,keyasint"`
	Value                []byte   `cbor:"5,keyasint"`
	Data                 []byte   `cbor:"6,keyasint"`
	GasLimit             uint64   `cbor:"7,keyasint"`
	MaxFeePerGas         []byte   `cbor:"8,keyasint"`
	MaxPriorityFeePerGas []byte   `cbor:"9,keyasint"`
	AccessList           []uint64 `cbor:"10,keyasint"`
}
type evmPlanDetailsDTO struct {
	AssetKind     string `cbor:"1,keyasint"`
	TokenContract []byte `cbor:"2,keyasint"`
	Recipient     []byte `cbor:"3,keyasint"`
	Amount        []byte `cbor:"4,keyasint"`
}

func planWire(plan domainevm.TransactionPlan) (evmPlanDTO, error) {
	h, p := plan.Header(), plan.Parameters()
	b := h.Binding
	from, _ := p.From.Bytes20()
	to, _ := plan.To().Bytes20()
	value, _ := plan.Value().Bytes32()
	fee, _ := p.MaxFeePerGas.Bytes32()
	tip, _ := p.MaxPriorityFeePerGas.Bytes32()
	nonce, _ := p.Nonce.Uint64()
	gas, _ := p.GasLimit.Uint64()
	data, _ := plan.Data().Bytes()
	if data == nil {
		data = []byte{}
	}
	dto := evmPlanDTO{Quote: quoteWire(p.Quote), Units: assetUnitsWire(p.Units), FeeContract: p.FeeContract,
		Domain: EVMPlanDomain, PlanVersion: uint64(h.PlanVersion), ParserVersion: uint64(h.ParserVersion),
		Binding: evmPlanBindingDTO{
			Namespace: b.Selection.Chain.Namespace, ChainID: b.Selection.Chain.Reference,
			ProfileID: b.Selection.Profile.ID, RulesVersion: uint64(b.Selection.Profile.RulesVersion),
			InstanceID: string(b.Wallet.InstanceID), WalletID: string(b.Wallet.WalletID), AddressID: b.AddressID,
			KeyRef: b.KeyRef, BackendID: b.BackendID, DerivationScheme: b.DerivationScheme,
			DerivationPath: b.DerivationPath, RootIdentityHash: b.RootIdentityHash[:],
		},
		Operation: string(plan.OperationKind()), Accounting: string(plan.AccountingMode()),
		Transaction: evmPlanTransactionDTO{Type: plan.TransactionType(), From: from[:], To: to[:], Nonce: nonce, Value: value[:], Data: data, GasLimit: gas, MaxFeePerGas: fee[:], MaxPriorityFeePerGas: tip[:], AccessList: []uint64{}},
	}
	switch plan.OperationKind() {
	case domainevm.NativeTransfer:
		f, err := plan.NativeTransfer()
		if err != nil {
			return evmPlanDTO{}, err
		}
		recipient, _ := f.To.Bytes20()
		amount, _ := f.Amount.Bytes32()
		dto.Details = evmPlanDetailsDTO{AssetKind: "native", Recipient: recipient[:], Amount: amount[:]}
	case domainevm.ERC20Transfer:
		f, err := plan.ERC20Transfer()
		if err != nil {
			return evmPlanDTO{}, err
		}
		token, _ := f.TokenContract.Bytes20()
		recipient, _ := f.Recipient.Bytes20()
		amount, _ := f.Amount.Bytes32()
		dto.Details = evmPlanDetailsDTO{AssetKind: "erc20", TokenContract: token[:], Recipient: recipient[:], Amount: amount[:]}
	case domainevm.TrustedContractCall:
		dto.Details = evmPlanDetailsDTO{AssetKind: "not_applicable"}
	default:
		return evmPlanDTO{}, domaincore.ErrInvalidArgument
	}
	return dto, nil
}

func (d evmPlanDTO) value() (domainevm.TransactionPlan, error) {
	bad := func() (domainevm.TransactionPlan, error) {
		return domainevm.TransactionPlan{}, domaincore.ErrInvalidMessageEncoding
	}
	if d.Domain != EVMPlanDomain || d.PlanVersion != uint64(domainevm.PlanVersion) || d.ParserVersion != uint64(domainevm.ParserVersion) || d.Binding.RulesVersion != uint64(domainevm.RulesVersion) || d.Transaction.Type != domainevm.EIP1559TransactionType || len(d.Binding.RootIdentityHash) != 32 || len(d.Transaction.AccessList) != 0 {
		return bad()
	}
	b := d.Binding
	h := domainevm.PlanHeader{PlanVersion: uint32(d.PlanVersion), ParserVersion: uint32(d.ParserVersion), Binding: domainchain.PlanBinding{
		Selection: domainchain.Selection{Chain: domainchain.Ref{Namespace: b.Namespace, Reference: b.ChainID}, Profile: domainchain.ProfileRef{ID: b.ProfileID, RulesVersion: uint32(b.RulesVersion)}},
		Wallet:    domaincore.WalletRef{InstanceID: domaincore.InstanceID(b.InstanceID), WalletID: domaincore.WalletID(b.WalletID)},
		AddressID: b.AddressID, KeyRef: b.KeyRef, BackendID: b.BackendID, DerivationScheme: b.DerivationScheme, DerivationPath: b.DerivationPath,
	}}
	copy(h.Binding.RootIdentityHash[:], b.RootIdentityHash)
	t := d.Transaction
	from, e1 := planAddress(t.From)
	to, e2 := planAddress(t.To)
	value, e3 := planUint256(t.Value)
	fee, e4 := planUint256(t.MaxFeePerGas)
	tip, e5 := planUint256(t.MaxPriorityFeePerGas)
	data, e6 := domainevm.NewCalldata(t.Data)
	nonce, e7 := domainevm.NewNonce(t.Nonce)
	gas, e8 := domainevm.NewGasLimit(t.GasLimit)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || e7 != nil || e8 != nil {
		return bad()
	}
	units, err := d.Units.value()
	if err != nil {
		return bad()
	}
	p := domainevm.EIP1559Parameters{Units: units, FeeContract: d.FeeContract, From: from, Nonce: nonce, GasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}
	if d.Quote != nil {
		p.Quote, err = d.Quote.value(p, b.ChainID, value)
		if err != nil {
			return bad()
		}
	}
	f := d.Details
	switch domainevm.OperationKind(d.Operation) {
	case domainevm.NativeTransfer:
		if d.Accounting != string(domainevm.TransferAccounting) || f.AssetKind != "native" || f.TokenContract != nil || data.Len() != 0 {
			return bad()
		}
		recipient, e1 := planAddress(f.Recipient)
		amount, e2 := planUint256(f.Amount)
		if e1 != nil || e2 != nil || recipient != to || amount != value {
			return bad()
		}
		return domainevm.NewNativeTransferPlan(h, p, domainevm.NativeTransferPlanFields{To: to, Amount: amount})
	case domainevm.ERC20Transfer:
		if d.Accounting != string(domainevm.TransferAccounting) || f.AssetKind != "erc20" || !value.IsZero() {
			return bad()
		}
		token, e1 := planAddress(f.TokenContract)
		recipient, e2 := planAddress(f.Recipient)
		amount, e3 := planUint256(f.Amount)
		if e1 != nil || e2 != nil || e3 != nil || token != to {
			return bad()
		}
		return domainevm.NewERC20TransferPlan(h, p, domainevm.ERC20TransferPlanFields{TokenContract: token, Recipient: recipient, Amount: amount, Data: data})
	case domainevm.TrustedContractCall:
		if d.Accounting != string(domainevm.OuterTransactionOnly) || f.AssetKind != "not_applicable" || f.TokenContract != nil || f.Recipient != nil || f.Amount != nil {
			return bad()
		}
		return domainevm.NewTrustedContractCallPlan(h, p, domainevm.TrustedContractCallPlanFields{ContractAddress: to, NativeValue: value, Data: data})
	default:
		return bad()
	}
}

func planAddress(value []byte) (domainevm.Address, error) {
	if len(value) != 20 {
		return domainevm.Address{}, domaincore.ErrInvalidMessageEncoding
	}
	var fixed [20]byte
	copy(fixed[:], value)
	return domainevm.NewAddress(fixed), nil
}
func planUint256(value []byte) (domainevm.Uint256, error) {
	if len(value) != 32 {
		return domainevm.Uint256{}, domaincore.ErrInvalidMessageEncoding
	}
	var fixed [32]byte
	copy(fixed[:], value)
	return domainevm.Uint256FromBytes(fixed), nil
}
