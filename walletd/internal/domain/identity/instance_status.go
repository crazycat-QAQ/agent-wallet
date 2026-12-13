package identity

// Public, verified storage snapshot. This does not grant access, attest to
// decrypted keys, or imply that wallet/transaction services are ready.
type InstanceIdentityStatus struct {
	Device                 DeviceIdentity
	OwnerCredentialVersion CredentialVersion
	AuditKeyID             SigningKeyID
}
