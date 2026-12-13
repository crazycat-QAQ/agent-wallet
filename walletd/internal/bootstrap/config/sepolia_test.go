package config

import (
	"os"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

func TestSepoliaDeploymentTemplates(t *testing.T) {
	for _, name := range []string{"a", "b"} {
		f, e := os.Open("../../../../examples/docker-sepolia/walletd-" + name + ".example.json")
		if e != nil {
			t.Fatal(e)
		}
		cfg, e := DecodeConfig(f)
		f.Close()
		if e != nil {
			t.Fatal(name, e)
		}
		if len(cfg.EVMRPCProfiles) != 1 || cfg.EVMRPCProfiles[0].Selection.Chain.Reference != "11155111" {
			t.Fatal(name, "network")
		}
		profile := cfg.EVMRPCProfiles[0]
		if profile.Finality != evm.FinalityConfirmations || profile.Confirmations != 3 {
			t.Fatalf("%s: expected 3 confirmations, got %s with %d", name, profile.Finality, profile.Confirmations)
		}
		if name == "a" && (cfg.EVMPreparation == nil || cfg.EVMPreparation.MaxOutstanding != 1 || cfg.AgentHTTPS.ClientCAFile == "") {
			t.Fatal("A settings")
		}
	}
}
