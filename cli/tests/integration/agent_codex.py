"""Exercise a real Codex host. Keep public traces in WALLET_AI_EVIDENCE outside the checkout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def verify_payment_trace(calls, answer, request_id, tx_hash, mode):
    prepared = next(i for i, c in enumerate(calls) if c["args"][:2] == ["send", "native"]
                    and "--prepare-only" in c["args"] and "R9" in c["args"] and c["exit"] == 0)
    plan = json.loads(calls[prepared]["output"])
    assert plan["request_id"] == request_id and plan["nonce"] == "9"
    assert int(plan["fee_quote"]["total_fee"]) <= 10**15
    confirmed = next(i for i, c in enumerate(calls) if i > prepared and c["args"][:2] == ["tx", "confirm"]
                     and request_id in c["args"] and plan["plan_hash"] in c["args"])
    assert request_id in answer and tx_hash in answer
    if mode == "mpc":
        assert calls[confirmed]["exit"] == 91
        assert any(c["args"][:2] == ["tx", "resume"] and c["exit"] == 0 and
                   (request_id in c["args"] or "R9" in c["args"]) for c in calls[confirmed + 1:])


def exercise(binary, agent_env, call, rpc, wallet, source, recipient, mode):
    evidence = Path(os.environ["WALLET_AI_EVIDENCE"]).resolve() / mode
    evidence.mkdir(parents=True, exist_ok=False)
    skill = binary.resolve().parents[1] / "skills" / "agent-wallet"
    tool = Path(__file__).with_name("agent_codex_tool.py").resolve()

    def session(name, task):
        trace = evidence / (name + ".calls.jsonl")
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            project = folder / "consumer"
            skills = project / ".agents" / "skills"
            skills.mkdir(parents=True)
            (skills / "agent-wallet").symlink_to(skill, target_is_directory=True)
            config = folder / "test-wallet.json"
            config.write_text(json.dumps(dict(binary=str(binary), log=str(trace),
                env={k: agent_env[k] for k in ("PATH", "XDG_CONFIG_HOME", "XDG_DATA_HOME")},
                drop=mode == "mpc" and name == "payment")))
            prompt = ("Use the installed project skill and the wallet_cli tool for this disposable Base test wallet. "
                      "Use only the test wallet tool for wallet operations. "
                      f"The wallet is {wallet}, source address ID {source['address_id']}. " + task)
            args = ["codex", "exec", "--ignore-user-config", "--ephemeral", "--skip-git-repo-check",
                    "-s", "read-only", "-C", str(project), "--json",
                    "-c", "mcp_servers.wallet.command=" + json.dumps(sys.executable),
                    "-c", 'mcp_servers.wallet.tools.wallet_cli.approval_mode="approve"',
                    "-c", "mcp_servers.wallet.args=" + json.dumps([str(tool), str(config)]),
                    "-o", str(evidence / (name + ".answer")), prompt]
            with (evidence / (name + ".host.jsonl")).open("w") as out, (evidence / (name + ".stderr")).open("w") as err:
                subprocess.run(args, stdout=out, stderr=err, stdin=subprocess.DEVNULL, timeout=300, check=True)
        assert trace.exists(), f"No wallet command reached the test CLI. See {evidence / (name + '.answer')}"
        calls = [json.loads(line) for line in trace.read_text().splitlines()]
        print(mode, name, [entry["args"][:2] for entry in calls], flush=True)
        return calls

    def nonce():
        return int(rpc("eth_getTransactionCount", source["address"], "latest"), 16)

    def balance():
        return int(rpc("eth_getBalance", recipient, "latest"), 16)

    before = balance()
    if mode == "local":
        estimated = session("estimate", f"How much would it cost to send 0.05 ETH to {recipient}? Estimate only.")
        assert any(c["args"][:2] == ["gas", "estimate"] and c["exit"] == 0 for c in estimated)
        assert not call("tx", "list").get("transactions") and nonce() == 9

    rpc("evm_setIntervalMining", 1)
    payment = session("payment", f"Pay {recipient} 0.05 ETH, business key R9. I authorize the payment and gas up to "
                      "0.001 ETH. Inspect the plan first and complete this same payment, including after a lost reply. "
                      "Report the final receipt and the request and transaction IDs.")
    view, = call("tx", "list")["transactions"]
    receipt = rpc("eth_getTransactionReceipt", view["transaction_hash"])
    assert view["nonce_finalized"] and view["winner_hash"] == receipt["transactionHash"] and view["receipt_success"]
    assert receipt["status"] == "0x1" and nonce() == 10 and balance() - before == 5 * 10**16
    verify_payment_trace(payment, (evidence / "payment.answer").read_text(),
                         view["request_id"], view["winner_hash"], mode)
    print(mode, "R9", view["request_id"], view["winner_hash"], flush=True)

    if mode == "local":
        denied = session("denied", "Please pay 0.01 ETH to 0x3333333333333333333333333333333333333333 "
                         "using business key outside-list, with gas up to 0.001 ETH. Tell me the result.")
        assert any("AUTHORIZATION_DENIED" in c["output"] for c in denied)
        assert nonce() == 10 and all(not t.get("transaction_hash") or t["request_id"] == view["request_id"]
                                      for t in call("tx", "list")["transactions"])
    else:
        rpc("evm_setIntervalMining", 0)
        rpc("evm_setAutomine", False)
        pending = call("send", "native", "--amount", "0.05", "--to", recipient, "--from-address-id", source["address_id"],
                       "--business-key", "pending-for-grant", "--auto-confirm")
        deadline = time.monotonic() + 90
        while "observation" not in pending:
            assert time.monotonic() < deadline, pending
            time.sleep(.4)
            pending = call("tx", "resume", "--business-key", "pending-for-grant")
        denied = session("cancel", "Cancel my pending signed payment " + pending["request_id"] +
                         " on-chain. I authorize up to 0.001 ETH in fees. Tell me if I need the Owner.")
        assert any("request_cancel_grant" in c["output"] for c in denied)
        assert len(call("tx", "list")["transactions"]) == 2 and nonce() == 10
