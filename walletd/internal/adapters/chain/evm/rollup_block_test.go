package evm

import (
	"encoding/json"
	"testing"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/ethereum/go-ethereum/common"
)

func TestSystemEnvelopeOnlyLocatesAnUnsupportedNonce(t *testing.T) {
	block := model.BlockReference{Number: 42, Hash: [32]byte{42}}
	for id, kind := range map[string]string{"8453": "0x7e", "42161": "0x6a"} {
		network, _ := model.NetworkPreset(id)
		client := ReadOnlyRPCClient{settings: model.RPCSettings{Network: network}}
		meta := map[string]string{"type": kind, "hash": common.Hash{1}.Hex(), "from": common.Address{2}.Hex(), "nonce": "0x9", "transactionIndex": "0x1", "blockHash": common.Hash(block.Hash).Hex(), "blockNumber": "0x2a"}
		raw, _ := json.Marshal(meta)
		loc, err := client.blockLocator(raw, block, 1)
		if err != nil || loc.Type == 2 || loc.Nonce != 9 {
			t.Fatal(loc, err)
		}
		if _, err = client.blockLocator(raw, block, 0); err == nil {
			t.Fatal("wrong receipt position accepted")
		}
		client.settings.Network, _ = model.NetworkPreset("1")
		if _, err = client.blockLocator(raw, block, 1); err == nil {
			t.Fatal("wrong network accepted")
		}
	}
}
