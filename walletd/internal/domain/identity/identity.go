package identity

// IdentityPublicKey contains only public Ed25519 bytes. Values crossing a trust
// boundary must pass the adapter's canonical point/subgroup validation; the
// fixed array alone does not prove that these bytes represent a valid key.
type IdentityPublicKey [32]byte

// DeviceIdentitySeedBytes is the RFC 8032 private-key seed length, not a wallet
// BIP-39 seed or an IDK/WDK. SecretBytes owns the actual sensitive buffer.
const DeviceIdentitySeedBytes = 32
