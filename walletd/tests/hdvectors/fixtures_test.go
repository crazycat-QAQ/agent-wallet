package hdvectors

import "testing"

func TestImmutableOfficialCorpus(t *testing.T) {
	Check(t)
	BIP39(t)
	BIP32(t)
}
