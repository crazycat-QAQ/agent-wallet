"""Verify a second source's own nonce and W1's shared quota across both sources."""
import time


def exercise(call, rpc, read_quota, wallet, first, second, recipient, token):
    assert call("balance","--address-id",second["address_id"],"--token",token)["balance"] == "0"
    rpc("anvil_setBalance", second["address"], hex(10**18))
    first_nonce = rpc("eth_getTransactionCount", first["address"], "latest")
    amount = 10**15
    before, chain = read_quota()
    plan = call("send","native","--wallet",wallet,"--from-address-id",second["address_id"],
                "--amount","0.001","--to",recipient,"--business-key","second-source","--prepare-only")
    assert int(plan["nonce"]) == 0 and plan["transaction"]["from"].lower() == second["address"].lower()
    req = plan["request_id"]
    cut = call("tx","confirm",req,"--plan-hash",plan["plan_hash"],drop="/signed-payload")
    deadline = time.monotonic() + 90
    while cut is not None:
        assert time.monotonic() < deadline and "observation" not in cut, cut
        time.sleep(.4)
        cut = call("tx","resume",req,drop="/signed-payload")
    assert rpc("eth_getTransactionCount", second["address"], "pending") == "0x0"
    resumed = call("tx","resume","--business-key","second-source")
    tx_hash = resumed["observation"]["transaction_hash"]
    assert resumed["request_id"] == req and rpc("eth_getTransactionReceipt", tx_hash)["status"] == "0x1"
    rpc("evm_mine")
    while True:
        view = call("tx","reconcile",req)["transaction"]
        if view["nonce_finalized"]:
            break
        assert time.monotonic() < deadline, view
        time.sleep(.4)
    after, spent = read_quota()
    assert after["wallet_id"] == wallet == before["wallet_id"] and after["ledger_version"] > before["ledger_version"]
    assert int(chain["native_remaining"]) - int(spent["native_remaining"]) == amount
    assert rpc("eth_getTransactionCount", first["address"], "latest") == first_nonce
    assert rpc("eth_getTransactionCount", second["address"], "latest") == "0x1"
    print("SECOND_SOURCE", req, tx_hash, before["ledger_version"], after["ledger_version"], flush=True)
