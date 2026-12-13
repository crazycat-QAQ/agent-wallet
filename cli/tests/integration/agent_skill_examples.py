"""Exercise commands copied from the installed guides against the disposable payment deployment."""
import json
import re
import shlex
import time


def shell_examples(folder):
    commands = []
    for path in [folder / "SKILL.md", *sorted((folder / "references").glob("*.md"))]:
        for block in re.findall(r"^```sh\n(.*?)^```$", path.read_text(), re.M | re.S):
            for line in block.replace("\\\n", " ").splitlines():
                args = shlex.split(line, comments=True)
                if args[:1] == ["wallet-cli"]:
                    commands.append(args[1:])
    return commands


def exercise(executable, call, rpc, proxy, root, wallet, source, recipient, token, contract):
    folder = executable.resolve().parents[1] / "skills" / "agent-wallet"
    commands = shell_examples(folder)
    abi = root / "example-abi.json"
    abi.write_text(json.dumps(["function balanceOf(address) view returns (uint256)"]))
    values = dict(WALLET=wallet, ADDRESS_ID=source["address_id"], ADDRESS=source["address"],
                  RECIPIENT=recipient, TOKEN=token, CONTRACT=contract, ABI_FILE=str(abi))

    def example(*prefix, flag=None, **options):
        candidates = [args for args in commands if args[:len(prefix)] == list(prefix)
                      and (flag is None or flag in args)]
        assert len(candidates) == 1, (prefix, flag, candidates)
        args, = candidates
        assert "--json" in args
        # Substitute only fixture values and pass argv directly to the installed binary.
        return call(*(values[arg[1:]] if arg.startswith("$") else arg
                      for arg in args if arg != "--json"), **options)

    def pending_nonce():
        return int(rpc("eth_getTransactionCount", source["address"], "pending"), 16)

    target_balance = int(rpc("eth_getBalance", recipient, "latest"), 16)
    assert example("balance", flag="--address-id")["balance"] == str(10**19)
    assert example("balance", flag="--token")["balance"] == "2000000"
    assert example("quota")["wallet_id"] == wallet
    assert int(example("gas", "estimate", "native")["fee_quote"]["total_fee"]) > 0
    assert example("abi", "import")["contract"] == token
    assert int(example("contract", "read")["result"], 16) == 0
    simulated = example("send", "native", flag="--dry-run")
    assert simulated["state"] == "SIMULATED" and simulated["block_hash"]
    before = example("tx", "list")
    assert not before.get("transactions") and pending_nonce() == 9
    values["CURSOR"] = str(before["cursor"])

    plan = example("send", "native", flag="--prepare-only")
    job = plan["request_id"]
    values.update(REQUEST_ID=job, PLAN_HASH=plan["plan_hash"])
    assert plan["state"] == "PREPARED" and plan["nonce"] == "9"
    assert plan["intent"]["recipient"] == recipient and plan["transaction"]["chain_id"] == "8453"
    assert plan["transaction"]["value_wei"] == plan["intent"]["amount_base_units"] == str(5 * 10**16)
    assert example("tx", "status")["transaction"]["plan_hash"] == "0x" + plan["plan_hash"]
    assert example("tx", "wait")["transaction"]["request_id"] == job
    assert any(e["request_id"] == job for e in example("events")["events"])
    assert example("tx", "resume") == plan

    # Kill the client after durable authorization and before the first RPC send.
    # MPC may acknowledge first. Let it finish signing under the same request.
    send = "eth_sendRawTransaction"
    deadline = time.monotonic() + 90
    result = example("tx", "confirm", before_send=send)
    while result is not None:
        assert time.monotonic() < deadline and "observation" not in result, result
        time.sleep(.4)
        result = example("tx", "resume", before_send=send)
    signed = example("tx", "status", before_send=send)["transaction"]
    assert signed["state"] == "SIGNED" and pending_nonce() == 9
    unknown = example("tx", "resume", before_send=send)
    obs = unknown["observation"]
    assert unknown["ok"] and obs["outcome"] == "UNKNOWN" and obs["report_id"]
    assert obs["transaction_hash"] == signed["transaction_hash"] and pending_nonce() == 9
    denied = call("tx", "cancel", job, "--on-chain", "--idempotency-key", "cancel-R9", ok=False)
    assert denied["error"]["code"] == "OWNER_REQUIRED" and denied["error"]["next_action"] == "request_cancel_grant"

    # Exercise each distinct RPC outcome on the same signed hash, before it reaches Anvil.
    for fault, expected in [("disconnect", "TIMED_OUT"), ("reject", "FAILED")]:
        proxy.send_fault = fault
        values["RETRY_LABEL"] = "test-" + fault
        attempt = example("tx", "rebroadcast")
        assert attempt["ok"] and attempt["observation"]["outcome"] == expected, attempt
        assert attempt["observation"]["transaction_hash"] == obs["transaction_hash"] and pending_nonce() == 9
    proxy.send_fault = None
    values["RETRY_LABEL"] = "retry-R9-1"

    # Lose the reply from the real RPC. Retrying the label must find the original
    # hash; any second RPC send would terminate the next invocation.
    rpc("evm_setAutomine", False)
    assert example("tx", "rebroadcast", drop=send) is None
    replayed = example("tx", "rebroadcast", before_send=send)["observation"]
    assert replayed["outcome"] == "SUBMITTED" and replayed["transaction_hash"] == obs["transaction_hash"]
    assert replayed["report_id"] != obs["report_id"]
    assert example("tx", "rebroadcast", before_send=send)["observation"] == replayed
    waiting = example("tx", "status", before_send=send)
    assert waiting["agent_rpc_observation"]["state"] == "AWAITING_RECEIPT"
    rpc("evm_mine")
    included = example("tx", "status", before_send=send)
    assert included["transaction"]["transaction_hash"] == obs["transaction_hash"]
    assert included["agent_rpc_observation"]["state"] == "EXECUTION_SUCCEEDED"
    assert included["transaction"]["nonce_finalized"] is False
    print("Receipt observed before settlement", wallet, job, flush=True)

    # Verify final settlement separately, as when the user asks for a follow-up.
    rpc("evm_mine")
    deadline = time.monotonic() + 65
    settled = example("tx", "reconcile")["transaction"]
    while not settled["nonce_finalized"]:
        assert time.monotonic() < deadline, settled
        time.sleep(1)
        settled = example("tx", "reconcile")["transaction"]
    assert settled["winner_hash"] == obs["transaction_hash"] and settled["receipt_success"] is True
    paid = int(rpc("eth_getBalance", recipient, "latest"), 16) - target_balance
    assert pending_nonce() == 10 and paid == 5 * 10**16

    invoice = example("send", "erc20")
    assert invoice["intent"]["recipient"] == recipient and invoice["intent"]["amount_base_units"] == "1250000"
    assert invoice["transaction"]["to"] == token and invoice["transaction"]["value_wei"] == "0"
    assert call("tx", "cancel", invoice["request_id"])["state"] == "CANCELLED"
    abi.write_text(json.dumps(["function checkpoint(uint256)"]))
    assert call("abi", "import", "--chain", "base", "--contract", contract, "--file", str(abi))["contract"] == contract
    write = example("contract", "send")
    assert write["state"] == "PREPARED" and write["transaction"]["to"] == contract
    assert write["transaction"]["value_wei"] == "0" and write["transaction"]["calldata"][10:] == f"{7:064x}"
    assert call("tx", "cancel", write["request_id"])["state"] == "CANCELLED" and pending_nonce() == 10
    print("Installed skill examples passed:", wallet, job, settled["winner_hash"],
          "nonce 9, UNKNOWN/TIMED_OUT/FAILED => SUBMITTED, receipt successful", flush=True)
