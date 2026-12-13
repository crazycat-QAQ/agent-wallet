"""Human-facing views. Keep policy inputs, receipts and CLI JSON untouched."""
import re
import time


def heading(title):
    print(f"\n{title}\n{'─' * len(title)}", flush=True)


def field(label, value):
    print(f"  {label:<20}  {value}")


def action(label, command):
    print(f"\n{label}\n  {command}")


def local_time(ms):
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(int(ms) / 1000))


def network(chain):
    return "Sepolia (11155111)" if str(chain) == "11155111" else f"Chain {chain}"


def symbol(chain, token=None):
    if token:
        if str(chain) == "11155111" and token.lower() == "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238":
            return "USDC"
        return "tokens"
    return "ETH" if str(chain) in ("1", "11155111", "8453", "84532") else "native units"


def amount(value, decimals, unit):
    # Preserve integer precision. A missing unit must never imply 18 decimals.
    if value is None:
        return "unverified"
    if not re.fullmatch(r"[0-9]+", str(value)):
        raise ValueError("Invalid amount in the policy or quota.")
    if not re.fullmatch(r"[0-9]{1,3}", str(decimals)) or int(decimals) > 255:
        return f"{value} base units"
    places = int(decimals)
    digits = str(value).zfill(places + 1)
    if places:
        digits = (digits[:-places] + "." + digits[-places:]).rstrip("0").rstrip(".")
    return f"{digits} {unit}"


def window_name(window):
    return {"rolling_24h":"Rolling 24 hours", "utc_day":"UTC day"}.get(window, "Unverified window")


def policy_review(path, wallet, spec):
    rules = spec["rules"]
    heading("Review wallet policy")
    field("Wallet", wallet)
    field("Agent", spec["agentID"])
    field("Valid from", local_time(spec["notBefore"]))
    field("Expires", local_time(spec["expiresAt"]))
    field("Window", window_name(rules["window"]))
    field("Transactions", f'{rules["count"]} per window')
    field("Count reverted", "Yes" if rules["countReverted"] else "No")
    seconds, count = rules["rate"]
    field("Rate limit", f"{count} per {seconds} seconds")
    for c in rules["chains"]:
        chain = c["chainID"]
        native, decimals = symbol(chain), c["nativeMetadata"][0]
        print("\n  "+network(chain))
        field("Concurrent slots", c["outstanding"])
        field("Max variants", c["variants"])
        def limits(label, pair, places, unit):
            single, window = pair
            field(label, f"{amount(single, places, unit)} per transaction · {amount(window, places, unit)} per window")
        if c["allowNative"]:
            limits("Native transfers", c["nativeValue"], decimals, native)
        else:
            field("Native transfers", "Disabled")
        for token in c["tokens"]:
            field("Token contract", token["contract"])
            limits("Token transfers", token["amount"], token["metadata"][0], symbol(chain, token["contract"]))
        limits("Gas budget", c["gasBudget"], decimals, native)
        gas, cap, tip = c["fees"]
        field("Gas limit", gas)
        field("Max fee per gas", amount(cap, 9, "gwei"))
        field("Max tip per gas", amount(tip, 9, "gwei"))
        if c.get("feeContract"):
            field("Fee contract", c["feeContract"])
        for label, key in (("Allowed recipients","recipients"),("Blocked addresses","denied"),("Trusted contracts","trusted")):
            entries = c[key]
            field(label, len(entries))
            for entry in entries:
                print("    "+entry)
    print("\n  Full policy file\n    "+str(path))


def quota_summary(wallet, quota):
    heading("Remaining quota")
    field("Wallet", wallet)
    field("Policy version", quota["policy_version"])
    units = {str(u["chain_id"]):u for u in quota.get("asset_units", [])}
    for c in quota["chains"]:
        chain = str(c["chain_id"])
        meta = units.get(chain, {})
        native = meta.get("native_unit", {}).get("decimals")
        tokens = {t["contract"].lower():t["unit"]["decimals"] for t in meta.get("tokens", [])}
        print("\n  "+network(chain)+" · "+window_name(c.get("fee_policy", {}).get("window")))
        total = c.get("outstanding_slots_limit")
        slots = str(c["outstanding_slots_remaining"])
        field("Available slots", slots + (f"/{total}" if total is not None else " (limit unavailable)"))
        field("Transactions left", c["transactions_remaining"])
        field("Rate slots left", c["rate_remaining"])
        field("Native transfers", amount(c["native_remaining"], native, symbol(chain)))
        field("Gas budget", amount(c["gas_remaining"], native, symbol(chain)))
        for contract, remaining in c["tokens_remaining"].items():
            field("Token transfers", amount(remaining, tokens.get(contract.lower()), symbol(chain, contract)))
            field("Contract", contract)


def config_report(report):
    field("Instance", f'{report["instance_id"]} · {report["role"]}')
    if "max_outstanding" in report:
        field("Node slot limit", report["max_outstanding"])
    for name, status in report["checks"].items():
        label = name.replace("rpc/", "RPC chain ").replace("peer/", "Peer ")
        field(label, {"CHAIN_VERIFIED":"Chain verified","TCP_REACHABLE":"TCP reachable"}.get(status, status))
