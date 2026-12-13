package canonicalcbor

import (
	"bytes"
	"crypto/sha256"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

const EVMIntentDomain = "agent-wallet/evm-transaction-intent/v1"
const MaxEVMIntentEncodedBytes = 70 << 10

// The legacy keys are mandatory; fee contract is present only for explicit terms. Inapplicable branch fields are explicit null.
type evmIntentDTO struct {
	Units       *assetUnitsDTO    `cbor:"11,keyasint,omitempty"`
	FeeContract evm.FeeContract   `cbor:"10,keyasint,omitempty"`
	Domain      string            `cbor:"1,keyasint"`
	Version     uint64            `cbor:"2,keyasint"`
	Operation   string            `cbor:"3,keyasint"`
	Scope       evmIntentScopeDTO `cbor:"4,keyasint"`
	Fees        *evmIntentFeesDTO `cbor:"5,keyasint"`
	To          []byte            `cbor:"6,keyasint"`
	Amount      []byte            `cbor:"7,keyasint"`
	Token       []byte            `cbor:"8,keyasint"`
	Data        []byte            `cbor:"9,keyasint"`
}
type evmIntentScopeDTO struct {
	Namespace string `cbor:"1,keyasint"`
	ChainID   string `cbor:"2,keyasint"`
	Profile   string `cbor:"3,keyasint"`
	Rules     uint64 `cbor:"4,keyasint"`
	Instance  string `cbor:"5,keyasint"`
	Wallet    string `cbor:"6,keyasint"`
	Address   string `cbor:"7,keyasint"`
}
type evmIntentFeesDTO struct {
	Gas uint64 `cbor:"1,keyasint"`
	Fee []byte `cbor:"2,keyasint"`
	Tip []byte `cbor:"3,keyasint"`
}
type EVMIntentCodec struct{ modes modes }

var _ ports.IntentCodec = (*EVMIntentCodec)(nil)

func NewEVMIntentCodec() (*EVMIntentCodec, error) {
	m, e := newModes()
	if e != nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	return &EVMIntentCodec{m}, nil
}
func (c *EVMIntentCodec) EncodeIntent(i evm.TransactionIntent) ([]byte, error) {
	if c == nil || c.modes.enc == nil {
		return nil, core.ErrCanonicalCodecUnavailable
	}
	if i.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	s := i.Scope()
	d := evmIntentDTO{Units: assetUnitsWire(s.Units), FeeContract: s.FeeContract, Domain: EVMIntentDomain, Version: 1,
		Operation: string(i.OperationKind()), Scope: evmIntentScopeDTO{s.Selection.Chain.Namespace, s.Selection.Chain.Reference, s.Selection.Profile.ID, uint64(s.Selection.Profile.RulesVersion), string(s.From.Wallet.InstanceID), string(s.From.Wallet.WalletID), s.From.AddressID}}
	if s.FeeSelection != "" {
		d.Version = 2
	}
	if s.FeeSelection != evm.FeesAutomatic {
		f := i.Fees()
		fee, _ := f.MaxFeePerGas.Bytes32()
		tip, _ := f.MaxPriorityFeePerGas.Bytes32()
		gas, _ := f.MaxGasLimit.Uint64()
		d.Fees = &evmIntentFeesDTO{gas, fee[:], tip[:]}
	}
	var to evm.Address
	var amount evm.Uint256
	switch i.OperationKind() {
	case evm.NativeTransfer:
		v, _ := i.Native()
		to, amount = v.Fields().To, v.Fields().Amount
	case evm.ERC20Transfer:
		v, _ := i.Token()
		to, amount = v.Fields().To, v.Fields().Amount
		token, _ := v.Fields().TokenContract.Bytes20()
		d.Token = token[:]
	case evm.TrustedContractCall:
		v, _ := i.Contract()
		to, amount = v.Fields().ContractAddress, v.Fields().NativeValue
		d.Data, _ = v.Fields().Calldata.Bytes()
		if d.Data == nil {
			d.Data = []byte{}
		}
	}
	toBytes, _ := to.Bytes20()
	amountBytes, _ := amount.Bytes32()
	d.To = toBytes[:]
	d.Amount = amountBytes[:]
	out, e := c.modes.enc.Marshal(d)
	if e != nil || c.modes.validateBounded(out, MaxEVMIntentEncodedBytes) != nil {
		return nil, core.ErrInvalidMessageEncoding
	}
	return out, nil
}
func (c *EVMIntentCodec) HashIntent(i evm.TransactionIntent) (identity.MessageDigest, error) {
	b, e := c.EncodeIntent(i)
	if e != nil {
		return identity.MessageDigest{}, e
	}
	h := sha256.New()
	h.Write([]byte(EVMIntentDomain + "\x00"))
	h.Write(b)
	return identity.MessageDigest(h.Sum(nil)), nil
}
func (c *EVMIntentCodec) DecodeIntent(raw []byte) (evm.TransactionIntent, error) {
	bad := func() (evm.TransactionIntent, error) { return evm.TransactionIntent{}, core.ErrInvalidMessageEncoding }
	if c == nil || c.modes.dec == nil {
		return evm.TransactionIntent{}, core.ErrCanonicalCodecUnavailable
	}
	if c.modes.validateBounded(raw, MaxEVMIntentEncodedBytes) != nil {
		return bad()
	}
	var d evmIntentDTO
	if c.modes.dec.Unmarshal(raw, &d) != nil {
		return bad()
	}
	if d.Domain != EVMIntentDomain || (d.Version != 1 && d.Version != 2) || d.Scope.Rules != 1 || len(d.To) != 20 || len(d.Amount) != 32 {
		return bad()
	}
	units, err := d.Units.value()
	if err != nil {
		return bad()
	}
	s := evm.IntentScope{Units: units, FeeContract: d.FeeContract, Selection: chain.Selection{Chain: chain.Ref{Namespace: d.Scope.Namespace, Reference: d.Scope.ChainID}, Profile: chain.ProfileRef{ID: d.Scope.Profile, RulesVersion: uint32(d.Scope.Rules)}}, From: address.Ref{Wallet: core.WalletRef{InstanceID: core.InstanceID(d.Scope.Instance), WalletID: core.WalletID(d.Scope.Wallet)}, AddressID: d.Scope.Address}}
	var f evm.EIP1559FeeBounds
	if d.Fees == nil {
		if d.Version != 2 {
			return bad()
		}
		s.FeeSelection = evm.FeesAutomatic
	} else {
		if len(d.Fees.Fee) != 32 || len(d.Fees.Tip) != 32 {
			return bad()
		}
		gas, err := evm.NewGasLimit(d.Fees.Gas)
		if err != nil {
			return bad()
		}
		f = evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: evm.Uint256FromBytes([32]byte(d.Fees.Fee)), MaxPriorityFeePerGas: evm.Uint256FromBytes([32]byte(d.Fees.Tip))}
		if d.Version == 2 {
			s.FeeSelection = evm.FeesExact
		}
	}
	to := evm.NewAddress([20]byte(d.To))
	amount := evm.Uint256FromBytes([32]byte(d.Amount))
	var result evm.TransactionIntent
	switch evm.OperationKind(d.Operation) {
	case evm.NativeTransfer:
		if d.Token != nil || d.Data != nil {
			return bad()
		}
		v, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: s, To: to, Amount: amount, Fees: f})
		if e != nil {
			return bad()
		}
		result, e = evm.NativeIntent(v)
		if e != nil {
			return bad()
		}
	case evm.ERC20Transfer:
		if len(d.Token) != 20 || d.Data != nil {
			return bad()
		}
		v, e := evm.NewERC20TransferIntent(evm.ERC20TransferFields{Scope: s, TokenContract: evm.NewAddress([20]byte(d.Token)), To: to, Amount: amount, Fees: f})
		if e != nil {
			return bad()
		}
		result, e = evm.TokenIntent(v)
		if e != nil {
			return bad()
		}
	case evm.TrustedContractCall:
		if d.Token != nil || d.Data == nil {
			return bad()
		}
		data, e := evm.NewCalldata(d.Data)
		if e != nil {
			return bad()
		}
		v, e := evm.NewEVMTrustedContractCallIntent(evm.TrustedContractCallFields{Scope: s, ContractAddress: to, NativeValue: amount, Calldata: data, Fees: f})
		if e != nil {
			return bad()
		}
		result, e = evm.ContractIntent(v)
		if e != nil {
			return bad()
		}
	default:
		return bad()
	}
	canonical, e := c.EncodeIntent(result)
	if e != nil || !bytes.Equal(raw, canonical) {
		return bad()
	}
	return result, nil
}
