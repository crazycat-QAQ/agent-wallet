package crypto

// EntropySource fills a caller-owned buffer with cryptographically secure bytes.
// Success is exactly len(p), nil. Any returned failure clears all of p and
// returns zero bytes; partial output must never become a key, salt or nonce.
// Empty input succeeds without reading. Requests above domain.MaxSecretBytes
// are invalid. Callers exclusively own p during Read; distinct buffers may be
// filled concurrently. The synchronous OS random operation has no Context API.
// Consumers must check both count and error, including for injected test sources.
//
// Production composition uses only the concrete crypto/rand adapter, without a
// configurable seed/reader. Deterministic and failing implementations belong in
// tests only. Go's crypto/rand may terminate the process on OS entropy failure;
// no fallback, panic recovery or insecure PRNG may turn that into success.
type EntropySource interface {
	Read(p []byte) (int, error)
}
