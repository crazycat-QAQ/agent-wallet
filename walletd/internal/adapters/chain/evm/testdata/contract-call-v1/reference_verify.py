"""Read-only independent ABI-word checks. No Geth/Go/Web3/production imports."""
import json
from pathlib import Path

vectors = json.loads(Path(__file__).with_name("vectors.json").read_text())
assert vectors["schema"] == "walletd/erc20-transfer-abi/v1"
assert len(vectors["vectors"]) == 8
for vector in vectors["vectors"]:
    recipient = bytes.fromhex(vector["recipient"][2:])
    amount = int(vector["amount"])
    assert len(recipient) == 20 and 0 <= amount < 2**256
    expected = bytes.fromhex("a9059cbb") + bytes(12) + recipient + amount.to_bytes(32, "big")
    actual = bytes.fromhex(vector["dataHex"][2:])
    assert len(actual) == 68 and actual == expected, vector["name"]
    assert actual[:4].hex() == "a9059cbb" and actual[4:16] == bytes(12)
    assert actual[16:36] == recipient and int.from_bytes(actual[36:], "big") == amount
print("Verified 8 independent ERC-20 transfer ABI word vectors.")
