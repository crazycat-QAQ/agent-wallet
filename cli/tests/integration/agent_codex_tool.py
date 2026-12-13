"""A stdio MCP tool for the installed Agent CLI in a disposable acceptance wallet."""
import json
import os
from pathlib import Path
import subprocess
import sys


def run_cli(config, args):
    allowed = {"status", "config", "wallet", "balance", "quota", "gas", "send", "tx", "events", "--help", "--version"}
    if (not isinstance(args, list) or not 1 <= len(args) <= 40 or
            not all(isinstance(s, str) and len(s) <= 512 for s in args) or
            args[0] not in allowed or "--passphrase-fd" in args):
        raise ValueError("Expected wallet-cli arguments for the test Agent")
    env = {**os.environ, **config["env"]}
    marker = Path(config["log"]).with_suffix(".dropped")
    if config["drop"] and not marker.exists() and (args[:2] == ["tx", "confirm"] or "--auto-confirm" in args):
        env.update(NODE_OPTIONS="--import=" + str(Path(__file__).with_name("drop_payment_reply.mjs")),
                   DROP_PAYMENT_REPLY=":confirm-async")
    result = subprocess.run([config["binary"], *args, "--json"], env=env, capture_output=True, timeout=90)
    if result.returncode == 91:
        marker.touch()
        output = "Connection closed before the confirmation reply arrived."
    else:
        output = result.stdout.decode().strip() or "CLI returned no JSON response."
    with open(config["log"], "a") as log:
        log.write(json.dumps(dict(args=args, exit=result.returncode, output=output)) + "\n")
    return dict(content=[dict(type="text", text=output)], isError=result.returncode != 0)


def main():
    config = json.loads(Path(sys.argv[1]).read_text())
    for line in sys.stdin:
        req = json.loads(line)
        if "id" not in req:
            continue
        reply = dict(jsonrpc="2.0", id=req["id"])
        try:
            method = req["method"]
            if method == "initialize":
                result = dict(protocolVersion=req["params"]["protocolVersion"], capabilities={"tools": {}},
                              serverInfo=dict(name="wallet-test", version="1"))
            elif method == "tools/list":
                result = dict(tools=[dict(name="wallet_cli", description="Run the installed wallet-cli on the isolated test wallet. Pass its arguments as separate strings.",
                    inputSchema=dict(type="object", properties=dict(args=dict(type="array", items=dict(type="string"))), required=["args"]))])
            elif method == "tools/call" and req["params"]["name"] == "wallet_cli":
                result = run_cli(config, req["params"]["arguments"]["args"])
            elif method == "ping":
                result = {}
            else:
                raise ValueError("Unsupported method")
            reply["result"] = result
        except (ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
            reply["error"] = dict(code=-32602, message=str(exc))
        print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    main()
