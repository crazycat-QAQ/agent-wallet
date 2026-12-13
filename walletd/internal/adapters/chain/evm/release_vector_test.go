package evm_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestReleaseW1BaseVector(t *testing.T) {
	// Reuse the public derivation and recipient from the original ethers corpus.
	v := interopVectors(t)[0]
	raw, err := os.ReadFile("testdata/w1-base-vector/expected.json")
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		Transfer, Public json.RawMessage
		SDKUnsigned      string
	}
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(fields.Transfer, &v.Input); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(fields.Public, &v.Expected); err != nil {
		t.Fatal(err)
	}
	if v.Input.ChainID != "8453" || v.Input.Nonce != "9" || v.Input.Amount != "50000000000000000" {
		t.Fatal("incorrect W1 transfer")
	}
	_, _, unsigned, _, _, out := interopPipeline(t, v)
	encoded, err := unsigned.Bytes()
	if err != nil || "0x"+hex.EncodeToString(encoded) != fields.SDKUnsigned {
		t.Fatal("mismatched unsigned W1 wire", err)
	}
	signed, err := out.RawSignedHex()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := out.ExpectedTxHash().Hex()
	if err != nil {
		t.Fatal(err)
	}
	if signed != v.Expected.RawSignedTransaction || hash != v.Expected.TxHash {
		t.Fatal("mismatched W1 signed wire or hash")
	}
}
