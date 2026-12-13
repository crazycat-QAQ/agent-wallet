package canonicalcbor

import (
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
)

// All keys are mandatory. Lists have one explicit [] representation, never null.
type policyManifestDTO struct {
	Domain        string         `cbor:"1,keyasint"`
	Version       uint64         `cbor:"2,keyasint"`
	Environment   string         `cbor:"3,keyasint"`
	InstanceID    string         `cbor:"4,keyasint"`
	WalletID      string         `cbor:"5,keyasint"`
	KeyRef        string         `cbor:"6,keyasint"`
	PolicyVersion uint64         `cbor:"7,keyasint"`
	PreviousHash  []byte         `cbor:"8,keyasint"`
	Algorithm     string         `cbor:"9,keyasint"`
	OwnerVersion  uint64         `cbor:"10,keyasint"`
	OwnerKeyID    []byte         `cbor:"11,keyasint"`
	Agent         policyAgentDTO `cbor:"12,keyasint"`
	NotBefore     uint64         `cbor:"13,keyasint"`
	ExpiresAt     uint64         `cbor:"14,keyasint"`
	RulesHash     []byte         `cbor:"15,keyasint"`
	Rules         policyRulesDTO `cbor:"16,keyasint"`
}
type policyAgentDTO struct {
	ID                string   `cbor:"1,keyasint"`
	PublicKey         []byte   `cbor:"2,keyasint"`
	KeyID             []byte   `cbor:"3,keyasint"`
	CredentialVersion uint64   `cbor:"4,keyasint"`
	BindingVersion    uint64   `cbor:"5,keyasint"`
	Status            string   `cbor:"6,keyasint"`
	Scopes            []string `cbor:"7,keyasint"`
}
type policyRulesDTO struct {
	Version          uint64         `cbor:"1,keyasint"`
	Window           string         `cbor:"2,keyasint"`
	TransactionCount uint64         `cbor:"3,keyasint"`
	CountReverted    bool           `cbor:"4,keyasint"`
	Rate             policyRateDTO  `cbor:"5,keyasint"`
	EVM              []evmPolicyDTO `cbor:"6,keyasint"`
}
type policyRateDTO struct {
	WindowSeconds uint64 `cbor:"1,keyasint"`
	MaxRequests   uint64 `cbor:"2,keyasint"`
}
type policyAmountDTO struct {
	PerTransaction []byte `cbor:"1,keyasint"`
	PerWindow      []byte `cbor:"2,keyasint"`
}
type policyMetadataDTO struct {
	Decimals uint64 `cbor:"1,keyasint"`
	Version  uint64 `cbor:"2,keyasint"`
}
type policyTokenDTO struct {
	Contract []byte            `cbor:"1,keyasint"`
	Metadata policyMetadataDTO `cbor:"2,keyasint"`
	Amount   policyAmountDTO   `cbor:"3,keyasint"`
}
type policyTrustedDTO struct {
	Contract   []byte `cbor:"1,keyasint"`
	Methods    string `cbor:"2,keyasint"`
	Accounting string `cbor:"3,keyasint"`
}
type policyFeesDTO struct {
	GasLimit    uint64 `cbor:"1,keyasint"`
	MaxFee      []byte `cbor:"2,keyasint"`
	PriorityFee []byte `cbor:"3,keyasint"`
}
type evmPolicyDTO struct {
	FeeContract      domainevm.FeeContract `cbor:"16,keyasint,omitempty"`
	Namespace        string                `cbor:"1,keyasint"`
	ChainID          string                `cbor:"2,keyasint"`
	ProfileID        string                `cbor:"3,keyasint"`
	ProfileVersion   uint64                `cbor:"4,keyasint"`
	AllowNative      bool                  `cbor:"5,keyasint"`
	Recipients       [][]byte              `cbor:"6,keyasint"`
	DeniedRecipients [][]byte              `cbor:"7,keyasint"`
	Tokens           []policyTokenDTO      `cbor:"8,keyasint"`
	TrustedCalls     []policyTrustedDTO    `cbor:"9,keyasint"`
	NativeMetadata   policyMetadataDTO     `cbor:"10,keyasint"`
	NativeValue      policyAmountDTO       `cbor:"11,keyasint"`
	Fees             policyFeesDTO         `cbor:"12,keyasint"`
	GasBudget        policyAmountDTO       `cbor:"13,keyasint"`
	MaxOutstanding   uint64                `cbor:"14,keyasint"`
	MaxVariants      uint64                `cbor:"15,keyasint"`
}

func policyAmountWire(v domainevm.AmountLimit) policyAmountDTO {
	a, _ := v.PerTransaction.Bytes32()
	b, _ := v.PerWindow.Bytes32()
	return policyAmountDTO{a[:], b[:]}
}
func policyMetadataWire(v domainevm.PolicyAssetMetadata) policyMetadataDTO {
	return policyMetadataDTO{uint64(v.Decimals), uint64(v.Version)}
}
func policyAddressWire(v []domainevm.Address) [][]byte {
	result := make([][]byte, len(v))
	for i, address := range v {
		b, _ := address.Bytes20()
		result[i] = b[:]
	}
	return result
}
func policyRulesWire(r policymodel.Rules) policyRulesDTO {
	d := policyRulesDTO{r.Version, string(r.Window), r.TransactionCount, r.CountReverted, policyRateDTO{r.Rate.WindowSeconds, r.Rate.MaxRequests}, make([]evmPolicyDTO, len(r.EVM))}
	for i, rule := range r.EVM {
		gas, _ := rule.Fees.MaxGasLimit.Uint64()
		fee, _ := rule.Fees.MaxFeePerGas.Bytes32()
		tip, _ := rule.Fees.MaxPriorityFeePerGas.Bytes32()
		v := evmPolicyDTO{
			FeeContract: rule.FeeContract, Namespace: rule.Selection.Chain.Namespace, ChainID: rule.Selection.Chain.Reference, ProfileID: rule.Selection.Profile.ID, ProfileVersion: uint64(rule.Selection.Profile.RulesVersion),
			AllowNative: rule.AllowNativeTransfer, Recipients: policyAddressWire(rule.Recipients), DeniedRecipients: policyAddressWire(rule.DeniedRecipients),
			Tokens: make([]policyTokenDTO, len(rule.Tokens)), TrustedCalls: make([]policyTrustedDTO, len(rule.TrustedCalls)),
			NativeMetadata: policyMetadataWire(rule.NativeMetadata), NativeValue: policyAmountWire(rule.NativeValue),
			Fees: policyFeesDTO{gas, fee[:], tip[:]}, GasBudget: policyAmountWire(rule.GasBudget), MaxOutstanding: rule.MaxOutstanding, MaxVariants: rule.MaxVariantsPerNonce,
		}
		for j, token := range rule.Tokens {
			address, _ := token.Contract.Bytes20()
			v.Tokens[j] = policyTokenDTO{address[:], policyMetadataWire(token.Metadata), policyAmountWire(token.Amount)}
		}
		for j, call := range rule.TrustedCalls {
			address, _ := call.Contract.Bytes20()
			v.TrustedCalls[j] = policyTrustedDTO{address[:], call.Methods, string(call.Accounting)}
		}
		d.EVM[i] = v
	}
	return d
}

func (d policyAmountDTO) value() (domainevm.AmountLimit, error) {
	a, e1 := planUint256(d.PerTransaction)
	b, e2 := planUint256(d.PerWindow)
	if e1 != nil || e2 != nil {
		return domainevm.AmountLimit{}, domaincore.ErrInvalidMessageEncoding
	}
	return domainevm.AmountLimit{PerTransaction: a, PerWindow: b}, nil
}
func (d policyMetadataDTO) value() (domainevm.PolicyAssetMetadata, error) {
	if d.Decimals > 255 {
		return domainevm.PolicyAssetMetadata{}, domaincore.ErrInvalidMessageEncoding
	}
	return domainevm.PolicyAssetMetadata{Decimals: uint8(d.Decimals), Version: domaincore.StateVersion(d.Version)}, nil
}
func policyAddressesValue(list [][]byte) ([]domainevm.Address, error) {
	if len(list) > domainevm.MaxPolicyAddresses {
		return nil, domaincore.ErrInvalidMessageEncoding
	}
	result := make([]domainevm.Address, len(list))
	for i, b := range list {
		var err error
		result[i], err = planAddress(b)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}
func (d evmPolicyDTO) value() (domainevm.PolicyRules, error) {
	bad := func() (domainevm.PolicyRules, error) {
		return domainevm.PolicyRules{}, domaincore.ErrInvalidMessageEncoding
	}
	if d.ProfileVersion != uint64(domainevm.RulesVersion) || len(d.Tokens) > domainevm.MaxPolicyTokens || len(d.TrustedCalls) > domainevm.MaxPolicyTrustedCalls {
		return bad()
	}
	metadata, e1 := d.NativeMetadata.value()
	native, e2 := d.NativeValue.value()
	budget, e3 := d.GasBudget.value()
	gas, e4 := domainevm.NewGasLimit(d.Fees.GasLimit)
	fee, e5 := planUint256(d.Fees.MaxFee)
	tip, e6 := planUint256(d.Fees.PriorityFee)
	recipients, e7 := policyAddressesValue(d.Recipients)
	denied, e8 := policyAddressesValue(d.DeniedRecipients)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || e7 != nil || e8 != nil {
		return bad()
	}
	v := domainevm.PolicyRules{FeeContract: d.FeeContract,
		Selection:           domainchain.Selection{Chain: domainchain.Ref{Namespace: d.Namespace, Reference: d.ChainID}, Profile: domainchain.ProfileRef{ID: d.ProfileID, RulesVersion: uint32(d.ProfileVersion)}},
		AllowNativeTransfer: d.AllowNative, Recipients: recipients, DeniedRecipients: denied, NativeMetadata: metadata, NativeValue: native,
		Fees: domainevm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: fee, MaxPriorityFeePerGas: tip}, GasBudget: budget,
		MaxOutstanding: d.MaxOutstanding, MaxVariantsPerNonce: d.MaxVariants, Tokens: make([]domainevm.TokenPolicy, len(d.Tokens)), TrustedCalls: make([]domainevm.TrustedContractPolicy, len(d.TrustedCalls)),
	}
	for i, token := range d.Tokens {
		contract, e1 := planAddress(token.Contract)
		metadata, e2 := token.Metadata.value()
		amount, e3 := token.Amount.value()
		if e1 != nil || e2 != nil || e3 != nil {
			return bad()
		}
		v.Tokens[i] = domainevm.TokenPolicy{Contract: contract, Metadata: metadata, Amount: amount}
	}
	for i, call := range d.TrustedCalls {
		address, err := planAddress(call.Contract)
		if err != nil {
			return bad()
		}
		v.TrustedCalls[i] = domainevm.TrustedContractPolicy{Contract: address, Methods: call.Methods, Accounting: domainevm.AccountingMode(call.Accounting)}
	}
	if v.Validate() != nil {
		return bad()
	}
	return v, nil
}
func (d policyRulesDTO) value() (policymodel.Rules, error) {
	if len(d.EVM) > policymodel.MaxPolicyChains {
		return policymodel.Rules{}, domaincore.ErrInvalidMessageEncoding
	}
	r := policymodel.Rules{Version: d.Version, Window: policymodel.Window(d.Window), TransactionCount: d.TransactionCount, CountReverted: d.CountReverted,
		Rate: policymodel.RateLimit{WindowSeconds: d.Rate.WindowSeconds, MaxRequests: d.Rate.MaxRequests}, EVM: make([]domainevm.PolicyRules, len(d.EVM))}
	for i, rule := range d.EVM {
		var err error
		r.EVM[i], err = rule.value()
		if err != nil {
			return policymodel.Rules{}, err
		}
	}
	if r.Validate() != nil {
		return policymodel.Rules{}, domaincore.ErrInvalidMessageEncoding
	}
	return r, nil
}
func (d policyManifestDTO) value() (policymodel.Manifest, error) {
	bad := func() (policymodel.Manifest, error) {
		return policymodel.Manifest{}, domaincore.ErrInvalidMessageEncoding
	}
	if d.Domain != string(identitymodel.DomainPolicyManifest) || d.Algorithm != string(identitymodel.AlgorithmEd25519) ||
		len(d.PreviousHash) != 32 || len(d.OwnerKeyID) != 32 || len(d.RulesHash) != 32 || len(d.Agent.PublicKey) != 32 || len(d.Agent.KeyID) != 32 {
		return bad()
	}
	rules, err := d.Rules.value()
	if err != nil {
		return bad()
	}
	f := policymodel.ManifestFields{
		Version: d.Version, Scope: policymodel.Scope{Environment: d.Environment, Wallet: domaincore.WalletRef{InstanceID: domaincore.InstanceID(d.InstanceID), WalletID: domaincore.WalletID(d.WalletID)}, KeyRef: d.KeyRef},
		PolicyVersion: domaincore.StateVersion(d.PolicyVersion), PreviousPolicyHash: policymodel.ManifestHash(d.PreviousHash),
		OwnerCredentialVersion: identitymodel.CredentialVersion(d.OwnerVersion), OwnerKeyID: identitymodel.SigningKeyID(d.OwnerKeyID),
		Agent:     policymodel.AgentBinding{AgentID: d.Agent.ID, Key: identitymodel.CredentialKey{PublicKey: identitymodel.IdentityPublicKey(d.Agent.PublicKey), KeyID: identitymodel.SigningKeyID(d.Agent.KeyID)}, CredentialVersion: identitymodel.CredentialVersion(d.Agent.CredentialVersion), BindingVersion: domaincore.StateVersion(d.Agent.BindingVersion), Status: identitymodel.CredentialStatus(d.Agent.Status), Scopes: d.Agent.Scopes},
		NotBefore: identitymodel.MessageTime(d.NotBefore), ExpiresAt: identitymodel.MessageTime(d.ExpiresAt), Rules: rules,
	}
	return policymodel.NewManifest(f)
}
