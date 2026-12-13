package composition

import (
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
)

func TestProductionEntropyFactoryCannotAcceptInjectedReader(t *testing.T) {
	// Compile-time contract: no interface, seed or reader input, concrete output.
	var factory func() entropy.System = newEntropySource
	var source cryptoports.EntropySource = factory()
	p := make([]byte, 32)
	n, err := source.Read(p)
	clear(p)
	if n != 32 || err != nil {
		t.Fatal("production entropy is unavailable")
	}
	for _, field := range []string{"entropy_source", "random_seed", "test_random", "entropy_reader"} {
		input := `{"node_role":"local","data_directory":"/private/instance","` + field + `":"deterministic"}`
		if _, err := startupconfig.DecodeConfig(strings.NewReader(input)); err == nil {
			t.Fatal("configuration accepted randomness override")
		}
	}
}
