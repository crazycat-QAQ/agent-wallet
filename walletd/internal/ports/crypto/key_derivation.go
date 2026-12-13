package crypto

import (
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// PurposeKeyDeriver is a low-level crypto dependency for trusted KeyServices and
// their handles, not an API or repository capability. Input must be a 32-byte
// random IDK/WDK; this is neither a password KDF nor wallet/address derivation.
// The input is synchronously borrowed without taking ownership. Success returns
// an independent 32-byte SecretBytes which the caller must Destroy. Failure
// returns no usable output. Implementations accept only fixed, scoped purposes,
// never arbitrary salt/info/algorithm/output-length arguments.
// Lease, authorization and provenance checks belong to the issuing KeyService.
type PurposeKeyDeriver interface {
	Derive(dataKey secretmodel.SecretBytes, binding secretmodel.DataKeyContext, purpose secretmodel.SecretPurpose) (secretmodel.SecretBytes, error)
}
