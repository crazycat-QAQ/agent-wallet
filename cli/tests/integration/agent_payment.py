"""Run the batch-5 Agent against disposable walletd nodes and a local Anvil chain."""
import json
import os
import secrets
import shutil
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import subprocess
import tempfile
import time
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from urllib.request import Request, urlopen
from owner_bootstrap import Deployment, port
from owner_keygen import authorize, finish, secret_fd, start

ROOT = Path(__file__).resolve().parents[3]
TOKEN, TARGET, TRUSTED = ["0x" + x * 40 for x in ("4", "1", "5")]
def rpc(url, method, *params):
    raw = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    with urlopen(Request(url, data=raw, headers={"Content-Type":"application/json"}), timeout=5) as r:
        response = json.load(r)
    if "error" in response:
        raise RuntimeError((method, response["error"]))
    return response["result"]

def run(root, mode):
    d = Deployment(str(root))
    slow_prepare = mode.startswith("slow-")
    mode = mode.removeprefix("slow-")
    handover = mode.startswith("handover-")
    mode = mode.removeprefix("handover-")
    multi_address = mode.startswith("two-address-")
    mode = mode.removeprefix("two-address-")
    competing = mode.startswith("competing-")
    mode = mode.removeprefix("competing-")
    refresh = mode == "refresh-mpc"
    expired_refresh = mode == "expired-refresh-mpc"
    if refresh or expired_refresh:
        mode = "mpc"
    backup_server = mode == "recovery-s-mpc"
    recovering = mode == "recovery-mpc" or backup_server
    if recovering: mode = "mpc"
    ai_session = mode.startswith("codex-")
    skill_examples = ai_session or mode.startswith("skill-")
    mode = mode.removeprefix("skill-").removeprefix("codex-")
    rebind = mode.startswith("rebind-")
    mode = mode.removeprefix("rebind-")
    over_window = mode.startswith("over-window-")
    mode = mode.removeprefix("over-window-")
    over_cap = mode.startswith("over-cap-")
    mode = mode.removeprefix("over-cap-")
    own_cancel = mode.startswith("own-")
    mode = mode.removeprefix("own-")
    cancel = mode.startswith("cancel-")
    original_wins = mode.startswith("cancel-original-")
    mode = mode.removeprefix("cancel-original-").removeprefix("cancel-")
    replacement = cancel or mode.startswith("speedup-")
    mode = mode.removeprefix("speedup-")
    restart = mode.startswith("restart-")
    mode = mode.removeprefix("restart-")
    if mode not in ("local", "mpc"):
        raise ValueError(f"Unknown payment mode: {mode}")
    installed = os.environ.get("WALLET_AGENT")
    local_only = handover and mode == "local"
    d.bootstrap(local_only=local_only)
    if (recovering or skill_examples) and not installed:
        raise ValueError("WALLET_AGENT must point to the installed wallet-cli")
    agent = [installed] if installed else ["node", ROOT/"cli/agent/dist/main.js"]
    k1 = secrets.token_hex(16)
    agent_env = dict(d.env)
    def owner_error(expected, *args):
        with ExitStack() as passfiles:
            fd = secret_fd(passfiles,d.passwords["owner"])
            result = subprocess.run([d.owner,*args,"--passphrase-fd",str(fd)],env=d.env,pass_fds=[fd],capture_output=True,timeout=30)
        assert result.returncode == 1 and expected.encode() in result.stderr, (args[:3],result.stderr)

    def call(*args, password=False, ok=True, drop=None, before_send=None, deadline=None):
        with ExitStack() as stack:
            fds = [secret_fd(stack,k1)] if password else []
            pw = ["--passphrase-fd",str(fds[0])] if fds else []
            env=dict(agent_env)
            if drop or before_send or env.get("TRACE_DISCOVERY"):
                env["NODE_OPTIONS"]="--import="+str(Path(__file__).with_name("drop_payment_reply.mjs").resolve())
                if drop:
                    env["DROP_PAYMENT_REPLY"]=drop
                elif before_send:
                    env["DROP_BEFORE_SEND"]=before_send
            p = subprocess.run([*agent,*map(str,args),*pw,"--json"], env=env,pass_fds=fds,capture_output=True,timeout=90)
        if (drop and p.returncode==91) or (before_send and p.returncode==92):
            return None
        view = json.loads(p.stdout)
        # Discovery can explicitly request a retry while A refreshes B's
        # authoritative policy. Retry the same command and original key only.
        if view.get("error",{}).get("next_action")=="retry_discovery":
            deadline=deadline or time.monotonic()+45
            if time.monotonic()<deadline:
                time.sleep(1)
                return call(*args,password=password,ok=ok,drop=drop,before_send=before_send,deadline=deadline)
        if ok is not None and (p.returncode == 0) != ok:
            raise RuntimeError((args,view))
        return view
    def close_agent(exc_type, original, traceback):
        try:
            result = call("agent", "lock", ok=None)
            if not result["ok"] and result["error"]["code"] != "UNLOCK_REQUIRED":
                raise RuntimeError(("agent lock", result))
        except Exception as cleanup_error:
            if original is None:
                raise
            print(f"Agent session cleanup also failed: {cleanup_error}", file=sys.stderr)
    with ExitStack() as stack:
        port_no = port()
        url = f"http://127.0.0.1:{port_no}"
        chain = subprocess.Popen(["anvil","--host","127.0.0.1","--port",str(port_no),"--chain-id","8453","--optimism","--silent"],stdout=subprocess.DEVNULL)
        def stop():
            chain.terminate()
            chain.wait(timeout=10)
        stack.callback(stop)
        for _ in range(100):
            try:
                assert rpc(url,"eth_chainId")=="0x2105"
                break
            except OSError: time.sleep(.05)
        # Explicit local oracle fixture for both fee components. All balances are test balances.
        rpc(url,"anvil_setCode","0x420000000000000000000000000000000000000F","0x600760005260206000f3")
        # Anvil executes the transactions, but omits OP's l1Fee receipt extension.
        # The fixture oracle quotes seven wei per extra fee component. Anvil also attaches a pre-Byzantium
        # root and a blob price to Type-2 receipts. Model Base's receipt schema
        # while preserving the real execution status, gas, hashes and logs.
        class RollupRPC(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                raw=self.rfile.read(int(self.headers["Content-Length"]))
                query=json.loads(raw)
                if self.server.measure is not None:
                    self.server.measure.append(query["method"])
                    time.sleep(.10)
                if query["method"] == "eth_estimateGas" and self.server.revert_estimate:
                    reply = dict(jsonrpc="2.0",id=query["id"],error=dict(code=-32000,message="execution reverted"))
                elif query["method"] == "eth_sendRawTransaction" and not skill_examples:
                    self.server.unexpected_broadcasts.append(query["id"])
                    reply = dict(jsonrpc="2.0", id=query["id"], error=dict(code=-32601, message="Read-only node RPC"))
                elif query["method"] == "eth_sendRawTransaction" and self.server.send_fault:
                    if self.server.send_fault == "disconnect":
                        self.close_connection = True
                        return
                    reply = dict(jsonrpc="2.0", id=query["id"], error=dict(code=-32003, message="Transaction rejected"))
                else:
                    with urlopen(Request(url,data=raw,headers={"Content-Type":"application/json"}),timeout=5) as upstream:
                        reply=json.load(upstream)
                if query["method"]=="eth_getTransactionReceipt" and isinstance(reply.get("result"),dict):
                    receipt=reply["result"]
                    if receipt["type"]=="0x2" and "status" in receipt:
                        receipt.pop("root",None)
                        receipt.pop("blobGasPrice",None)
                        receipt["l1Fee"]="0x7"
                payload=json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
        proxy=ThreadingHTTPServer(("127.0.0.1",0),RollupRPC)
        proxy.measure = None
        proxy.revert_estimate = False
        proxy.send_fault = None
        proxy.unexpected_broadcasts = []
        def assert_rpc_roles():
            assert not proxy.unexpected_broadcasts, "walletd attempted a broadcast through its read-only RPC"
        stack.callback(assert_rpc_roles)
        stack.callback(proxy.server_close)
        threading.Thread(target=proxy.serve_forever,daemon=True).start()
        stack.callback(proxy.shutdown)
        node_url=f"http://127.0.0.1:{proxy.server_port}"
        rpc(url,"anvil_setCode",TRUSTED,"0x600160005260206000f3")
        # The fixture token stores balances by address. balanceOf and transfer are the two selectors under test.
        # PUSH labels are filled according to the sizes of the two branches.
        read_balance = "5b6004355460005260206000f3"
        transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
        transfer = ("5b6024353354033355602435600435540160043555" +
                    "602435600052600435337f"+transfer_topic+"60206000a3600160005260206000f3")
        dispatch = "60003560e01c6370a0823114601257601f56"
        rpc(url,"anvil_setCode",TOKEN,"0x"+dispatch+read_balance+transfer)
        # Leave one block between execution and settlement for the receipt checks.
        confirmations = 2 if slow_prepare or (skill_examples and not ai_session) else 1
        for name in (("A",) if local_only else ("A","B")):
            path=root/name/"config.json"
            cfg=json.loads(path.read_text())
            profile=dict(chain_id="8453",endpoint=node_url,allow_loopback_http=True,request_timeout="2s",query_timeout="25s",
                         max_response_bytes=8388608,max_scan_blocks=64,max_block_transactions=4096,finality="confirmations",confirmations=confirmations,network_v1={})
            cfg.update(evm_rpc_profiles=[profile])
            if name=="A":
                cfg.update(evm_preparation=dict(max_outstanding=8))
            path.write_text(json.dumps(cfg))
        nodes=stack.enter_context(ExitStack())
        backup_profile=None
        if backup_server:
            from recovery_payment import prepare_server
            backup_profile=prepare_server(d,root,nodes)
        old_node = nodes.enter_context(ExitStack())
        start(d,"A",old_node)
        wp = secrets.token_hex(16)
        def local(cmd,op,*args,password=False):
            with ExitStack() as fds:
                ofd=secret_fd(fds,d.passwords["owner"])
                wfd=secret_fd(fds,wp)
                pw=["--password-a-fd",str(wfd)] if password else []
                p=subprocess.run([d.owner,"local",cmd,op,"--local","A",*map(str,args),*pw,"--passphrase-fd",str(ofd)],
                                 env=d.env,pass_fds=[ofd,wfd],capture_output=True,timeout=60)
                if p.returncode: raise RuntimeError((cmd,p.stderr.decode()))
                return json.loads(p.stdout)
        policy_node = nodes.enter_context(ExitStack())
        if mode=="mpc":
            start(d,"B",policy_node)
            authorize(d,"create","W1","CREATE1",backup_profile=backup_profile)
            task=finish(d,"CREATE1","CREATE_COMMITTED")
            wallet,keyref="W1",task["key_ref"]
            extra=["--policy","B"]; installation=[]
        else:
            wallet=local("create","C1","--creation","creation-w1",password=True)["result"]["wallet_id"]
            initial=local("show","Q1","--wallet",wallet)["wallet"]
            at=["--wallet",wallet,"--wallet-version",initial["version"]]
            backup=local("backup","P1",*at,password=True)
            local("verify","V1",*at,"--creation","creation-w1","--verification","verify-w1","--backup-operation","P1",password=True)
            ready=local("show","Q2","--wallet",wallet)["wallet"]
            keyref=ready["key_ref"];extra=[]
            installation=["--creation","creation-w1","--verification","verify-w1","--wallet-version",str(ready["version"]),"--package-hash",backup["result"]["package_hash"]]
        config=Path(d.env["XDG_CONFIG_HOME"])/"agent-wallet";config.mkdir(mode=0o700)
        (config/"config.json").write_text(json.dumps(dict(version=1,agentSocket=str(root/"A/run/agent.sock"),expectedWalletId=wallet,
            defaults=dict(chain="base"),chains=dict(base=dict(chainId="8453",rpcUrl=node_url if skill_examples else url),
                ethereum=dict(chainId="1",rpcUrl=url)))))
        public=call("agent","init",password=True)["public_key"]
        # CREATE1 (or a verified Local HD backup) grants no rights to K1.
        unbound = call("wallet", "list", password=True, ok=False)
        assert unbound["error"].get("walletd_code") == "AUTHENTICATION_FAILED", unbound
        spec=json.loads((ROOT/"protocol/testdata/policy-manifest-v1/vectors.json").read_text())["vectors"][0]["input"]
        for k in ("environment","instance","wallet","policyVersion","previousHash"):del spec[k]
        now=int(time.time()*1000)
        spec.update(agentPublicKey=public,keyRef=keyref,notBefore=str(now-5000),expiresAt=str(now+900000),
                    scopes=sorted(["address.derive","wallet.read","events.read",*["transaction."+x for x in
                        ("read","wait","signed-payload","reconcile","report-broadcast","quota","confirm","prepare","cancel","speedup","nonce-repair.prepare")]]))
        rule=spec["rules"]["chains"][0]
        rule.update(chainID="8453",feeContract="additive-rollup/estimate/v1")
        if slow_prepare:
            rule["outstanding"] = "1"
            rule["tokens"][0]["amount"] = ["2000000","5000000"]
            rule["fees"][0] = "200000"
        if skill_examples:
            rule["tokens"][0]["amount"][0] = "1250000"  # The guide's six-decimal invoice is 1.25 tokens.
        if replacement:
            rule["fees"] = ["100000","5000000000","2000000000"]
        if over_window:
            rule["gasBudget"] = ["65000000000000","70000000000000"]
        if over_cap:
            rule["fees"][1] = "2000000000"
        src=root/"spec.json";src.write_text(json.dumps(spec));manifest=root/"W1.b64"
        require_grant = skill_examples or (cancel and not own_cancel)
        d.cli("policy","compile",wallet,"--local","A","--spec",src,"--manifest",manifest,
              *(["--require-cancel-grant"] if require_grant else []))
        d.cli("binding","draft","APP1","--local","A",*extra,"--wallet",wallet,"--manifest",manifest)
        call("agent","unlock",password=True)
        stack.push(close_agent)
        call("agent","prove-binding","--application","APP1","--environment","test","--instance","A","--wallet",wallet)
        if competing:
            from competing_bindings import exercise
            if mode == "local":
                start(d, "B", policy_node)
            exercise(d, call, wallet, installation, spec, config/"config.json")
            return
        installed = json.loads(d.cli("binding","draft","APP1","--wait-install",*installation))
        if mode == "mpc":
            assert installed["state"] == "POLICY_INSTALLED", installed
        leases = {}
        def unlock(operation, expected_config=None):
            if mode=="mpc":
                for side in ("A","B"):
                    with ExitStack() as fds:
                        fd=secret_fd(fds,d.passwords[(wallet,side.lower())])
                        owner=secret_fd(fds,d.passwords["owner"])
                        issued = subprocess.run([d.owner,"wallet","unlock",wallet,"--node",side,"--seconds","600","--operation",operation+"-"+side,
                                        "--passphrase-fd",str(owner),"--password-"+side.lower()+"-fd",str(fd)],env=d.env,
                                       pass_fds=[fd,owner],check=True,stdout=subprocess.PIPE)
                        receipt = json.loads(issued.stdout)
                        assert receipt["wallet_id"] == wallet and receipt["instance_id"] == side
                        assert receipt["active_config_id"] == (expected_config or task["nodes"][0]["commit"]["config"])
                        assert receipt["operation_id"] == operation + "-" + side
                        assert receipt["state"] == "LEASE_ISSUED" and receipt["expires_at"] > time.time() * 1000
                        leases[side] = receipt["expires_at"]
            else:
                active=local("show","show-"+operation,"--wallet",wallet)["wallet"]
                issued = local("unlock",operation,"--wallet",wallet,"--wallet-version",active["version"],"--seconds","600",password=True)
                assert issued["result"]["wallet_id"] == wallet and issued["result"]["lease_issued"] is True
        unlock("U1")
        if restart:
            # Lose the prepare reply, restart the nodes on their original data,
            # then recover the exact plan from the Agent's original business key.
            src = call("address","derive","--business-key","D1")
            rpc(url,"anvil_setBalance",src["address"],hex(10**18))
            rpc(url,"anvil_setNonce",src["address"],"0x9")
            rpc(url,"evm_mine")
            payment = ["send","native","--to",TARGET,"--amount","0.05","--from-address-id",src["address_id"],
                       "--gas-limit","100000","--max-fee-per-gas-wei","2000000000","--max-priority-fee-per-gas-wei","1000000000"]
            assert call(*payment,"--business-key","R9",drop=":prepare") is None
            original, = call("tx","list")["transactions"]
            nodes.close()
            start(d,"A",nodes)
            if mode=="mpc":
                start(d,"B",nodes)
            unlock("U2")
            resumed = call("tx","resume","--business-key","R9")
            job, digest = resumed["request_id"], resumed["plan_hash"]
            assert resumed["state"] == "PREPARED" and int(resumed["nonce"]) == 9
            assert job == original["request_id"] and "0x"+digest == original["plan_hash"]
            result = call("tx","confirm",job,"--plan-hash",digest)
            until = time.monotonic()+90
            while "observation" not in result:
                assert time.monotonic()<until,result
                time.sleep(.4)
                result = call("tx","resume",job)
            receipt = rpc(url,"eth_getTransactionReceipt",result["observation"]["transaction_hash"])
            assert receipt["status"] == "0x1" and rpc(url,"eth_getTransactionCount",src["address"],"latest") == "0xa"
            print(mode,"restarted",job,digest,result["observation"]["transaction_hash"],flush=True)
            return
        discovered, = call("wallet", "list")["wallets"]
        assert discovered["wallet_id"] == wallet
        assert ("transaction.cancel-own" in discovered["actions"]) == (not require_grant)
        assert discovered["mode"] == ("mpc_2of2" if mode == "mpc" else "local_hd")
        detail = call("wallet","show","--wallet",wallet)
        shown = detail["wallet"]
        assert shown["policy_validity"]["not_before_ms"] <= detail["observed_at"] < shown["policy_validity"]["expires_at_ms"]
        rules = shown["chains"][0]["spending_rules"]
        assert rules["recipients"] == ["0x"+a for a in rule["recipients"]] and rules["denied"] == ["0x"+a for a in rule["denied"]]
        assert [t["contract"] for t in rules["trusted"]] == ["0x"+a for a in rule["trusted"]]
        assert all(t["methods"] == "all_methods" and t["accounting"] == "outer_transaction_only" for t in rules["trusted"])
        assert shown["chains"][0]["tokens"][0]["amount"]["per_transaction"] == rule["tokens"][0]["amount"][0]
        def read_quota():
            snapshot = call("quota", "--wallet", wallet)
            assert snapshot["wallet_id"] == wallet and snapshot["amount_unit"] == "base_units"
            return snapshot, next(row for row in snapshot["chains"] if row["chain_id"] == "8453")

        before, initial_quota = read_quota()
        assert int(discovered["policy_version"]) == before["policy_version"] == 1
        def owner_usage(details):
            overview = json.loads(d.cli("wallet","usage",*([wallet] if details else [])))["wallets"]
            row, = [r for r in overview if r["wallet_id"] == wallet]
            assert row["state"] == "VERIFIED" and row["node"] == ("B" if mode=="mpc" else "A"), row
            return row
        owner_view = owner_usage(False)
        assert int(owner_view["ledger_version"]) == before["ledger_version"]
        again, unchanged = read_quota()
        assert before["ledger_version"] == again["ledger_version"] and initial_quota == unchanged
        assert initial_quota["native_remaining"] == rule["nativeValue"][1]
        assert initial_quota["tokens_remaining"][TOKEN] == rule["tokens"][0]["amount"][1]
        policy=initial_quota["fee_policy"]
        assert [str(policy[k]) for k in ("max_gas_limit","max_fee_per_gas_wei","max_priority_fee_per_gas_wei")]==rule["fees"]
        assert [policy[k] for k in ("budget_per_transaction","budget_per_window")]==rule["gasBudget"]
        assert policy["window"]==spec["rules"]["window"] and policy["fee_contract"]==rule["feeContract"]
        a,b=[call("address","derive","--business-key",k) for k in ("D1","D2")]
        assert a["address_id"]!=b["address_id"] and a["address"]!=b["address"]
        assert call("address","derive","--business-key","D1")["address"]==a["address"]
        rpc(url,"anvil_setBalance",a["address"],hex(10**19))
        rpc(url,"anvil_setNonce",a["address"],"0x9")
        rpc(url,"anvil_setStorageAt",TOKEN,"0x"+a["address"][2:].lower().zfill(64),"0x"+hex(2000000)[2:].zfill(64))
        rpc(url,"evm_mine")
        assert int(call("balance","--address-id",a["address_id"])["balance"])==10**19
        assert call("balance","--address-id",b["address_id"])["balance"]=="0"
        assert call("balance","--address",a["address"],"--token",TOKEN)["balance"]=="2000000"
        # A second CLI data directory contains the same identity and no derivation receipts.
        old_home = agent_env["XDG_DATA_HOME"]
        fresh = root/"fresh"/"agent-wallet"
        fresh.mkdir(mode=0o700, parents=True)
        shutil.copy2(Path(old_home)/"agent-wallet/identity.json", fresh/"identity.json")
        agent_env["XDG_DATA_HOME"] = str(fresh.parent)
        try:
            trace = root/"discovery-calls"
            agent_env["TRACE_DISCOVERY"] = str(trace)
            listed = call("address","list","--wallet",wallet,"--chain","base",password=True)["addresses"]
            agent_env.pop("TRACE_DISCOVERY")
            assert trace.read_text().splitlines() == ["/v1/agent/discovery:challenge","/v1/agent/discovery:list"]
            assert {(r["address_id"], r["address"]) for r in listed} == {(r["address_id"],r["address"]) for r in (a,b)}
            for flag in ("address","address_id"):
                assert len(call("address","list","--"+flag.replace("_","-"),a[flag],password=True)["addresses"]) == 1
            for args, amount in [([],10**19),(["--token",TOKEN],2000000)]:
                assert int(call("balance","--address-id",a["address_id"],*args,password=True)["balance"]) == amount
            assert call("address","list",password=True)["addresses"] == listed
            assert call("address","list","--chain","ethereum",password=True,ok=False)["error"]["walletd_code"] == "AUTHORIZATION_DENIED"
        finally:
            agent_env["XDG_DATA_HOME"] = old_home
        if expired_refresh:
            from owner_refresh_payment import check_expired_refresh
            check_expired_refresh(d, wallet)
            return
        if refresh:
            from owner_refresh_payment import refresh_and_renew
            config = refresh_and_renew(d, wallet, task["nodes"][0]["commit"]["config"])
            unlock("after-renewal", config)
            assert call("address","derive","--business-key","D1")["address"] == a["address"]
            assert read_quota()[1] == initial_quota
        if handover:
            from owner_handover_payment import exercise
            wp = exercise(d, nodes, policy_node, mode, wallet, wp)
            unlock("after-handover")
            assert call("wallet","list")["wallets"] == [discovered]
            assert call("address","derive","--business-key","D1")["address"] == a["address"]
            after, remaining = read_quota()
            assert after["ledger_version"] == before["ledger_version"] and remaining == initial_quota
        if recovering:
            from recovery_payment import exercise
            exercise(d,root,nodes,old_node,agent_env,call,close_agent,rpc,url,wallet,keyref,spec,manifest,a,TARGET,backup_server)
            return
        if skill_examples:
            if ai_session:
                from agent_codex import exercise
                exercise(Path(agent[0]), agent_env, call, partial(rpc, url), wallet, a, TARGET, mode)
                return
            from agent_skill_examples import exercise
            exercise(Path(agent[0]), call, partial(rpc, url), proxy, root, wallet, a, TARGET, TOKEN, TRUSTED)
            return
        fees=["--from-address-id",a["address_id"]]
        if slow_prepare:
            payment = ["send","erc20","--to",TARGET,"--token",TOKEN,"--amount","2",*fees]
            proxy.measure = []
            started = time.monotonic()
            prepared = call(*payment,"--business-key","slow")
            elapsed = time.monotonic()-started
            methods,proxy.measure = proxy.measure,None
            assert prepared["state"] == "PREPARED"
            print("prepare benchmark",agent[0],call("--version")["cli_version"],d.walletd,len(methods),"calls",methods.count("eth_chainId"),"chain checks",round(elapsed,2),"seconds",flush=True)
            call("tx","cancel",prepared["request_id"])
            if os.environ.get("WALLET_BENCH_BASELINE"): return
            assert methods.count("eth_chainId") == 1 and methods.count("eth_getTransactionCount") == 2,methods
            too_large = call(*[("3" if s=="2" else s) for s in payment],"--business-key","over-amount",ok=False)["error"]
            assert too_large["walletd_code"] == "TOKEN_AMOUNT_LIMIT" and too_large["limit"] == "2000000",too_large
            low = call(*payment,"--business-key","low-gas","--gas-limit","21000","--max-fee-per-gas-wei","2000000000","--max-priority-fee-per-gas-wei","1000000000",ok=False)["error"]
            assert low["walletd_code"] == "GAS_LIMIT_TOO_LOW" and int(low["required"]) > int(low["limit"]),low
            proxy.revert_estimate = True
            failure = call(*payment,"--business-key","revert",ok=False)["error"]
            assert failure["walletd_code"] == "GAS_ESTIMATE_FAILED",failure
            proxy.revert_estimate = False
            # Lose the reply after A has persisted the plan. Retry from the journal by business key.
            assert call(*payment,"--business-key","lost-plan",drop=":prepare") is None
            saved, = [t for t in call("tx","list")["transactions"] if t["state"]=="PREPARED"]
            retry = call("tx","resume","--business-key","lost-plan")
            assert retry["request_id"] == saved["request_id"] and retry["plan_hash"].removeprefix("0x") == saved["plan_hash"].removeprefix("0x")

            # Settle that same recovered plan and compare the Owner's reservation and final charge.
            rpc(url,"evm_setAutomine",False)
            job = retry["request_id"]
            result = call("tx","confirm",job,"--plan-hash",retry["plan_hash"])
            until = time.monotonic()+65
            while "observation" not in result:
                assert time.monotonic()<until,result
                time.sleep(.4)
                result = call("tx","resume",job)
            def token_usage():
                v = owner_usage(True)
                entry, = [e for e in v["entries"] if e["request_id"] == job]
                asset, = [a for a in v["chains"][0]["assets"] if a["asset"] == TOKEN]
                return asset, entry
            held, entry = token_usage()
            assert held["reserved"] == "2000000" and held["used"] == "0" and held["available"] == "3000000",held
            rpc(url,"evm_mine")
            received = call("tx","status","--business-key","lost-plan","--chain","base","--chain-evidence")
            assert received["agent_rpc_observation"]["token_transfer_observed"] is True
            assert received["transaction"]["from"] == entry["address"]
            slots = received["quota_observation"]
            assert slots["state"] == "VERIFIED" and (int(slots["outstanding_slots_remaining"]),int(slots["outstanding_slots_limit"])) == (0,1)
            rpc(url,"evm_setAutomine",True)
            rpc(url,"evm_mine")
            until = time.monotonic()+65
            while True:
                call("tx","reconcile",job)
                asset, entry = token_usage()
                if entry["state"]=="SETTLED":break
                assert time.monotonic()<until,entry
                time.sleep(1)
            assert asset["used"]=="2000000" and asset["reserved"]=="0" and asset["available"]=="3000000",asset
            assert entry["transaction_hash"] == result["observation"]["transaction_hash"] and entry["agent_id"] == discovered["agent_id"]
            assert call("balance","--address",TARGET,"--token",TOKEN)["balance"] == "2000000"
            status = call("tx","status","--business-key","lost-plan","--chain","base","--chain-evidence")
            assert status["transaction"]["request_id"] == job and status["transaction"]["from"] == entry["address"]
            slots = status["quota_observation"]
            assert slots["state"] == "VERIFIED" and int(slots["outstanding_slots_remaining"]) == int(slots["outstanding_slots_limit"])
            print("Recovered and settled",job,entry["transaction_hash"],"received 2; available 3",flush=True)
            return
        market=call("gas","--chain","base")
        assert market["chain_id"]=="8453" and int(market["base_fee_per_gas_wei"])>0
        base=["send","native","--to",TARGET,"--amount","0.05","--business-key","invalid",*fees]
        assert call(*base,"--gas-limit","21000",ok=False)["error"]["code"]=="GAS_FIELDS_INCOMPLETE"
        invalid=call(*base,"--gas-limit","100001","--max-fee-per-gas-wei","2000000000","--max-priority-fee-per-gas-wei","1",ok=False)
        assert invalid["error"].get("walletd_code")=="GAS_LIMIT_ABOVE_POLICY", invalid
        low_fee = call("send","native","--to",TARGET,"--amount","0.05","--business-key","low-cap",*fees,
                       "--gas-limit","30000","--max-fee-per-gas-wei","1","--max-priority-fee-per-gas-wei","0",ok=False)
        assert low_fee["error"].get("walletd_code") == "FEE_CAP_BELOW_BASE_FEE", low_fee
        simulation=call("send","native","--to",TARGET,"--amount","0.05","--dry-run",*fees)
        assert simulation["state"]=="SIMULATED" and rpc(url,"eth_getTransactionCount",a["address"],"latest")=="0x9"
        abort_payment = ("send","native","--to",TARGET,"--amount","0.05","--business-key","abort-R9",*fees)
        assert call(*abort_payment,before_send=":prepare") is None
        wrong_chain = call("tx","resume","--business-key","abort-R9","--chain","ethereum",ok=False)
        assert not call("tx","list").get("transactions"), "Wrong-chain resume submitted the Base payment"
        assert wrong_chain["error"]["code"] == "REQUEST_CHAIN_MISMATCH", wrong_chain
        aborted = call("tx","resume","--business-key","abort-R9","--chain","base")
        abort_cmd = ("tx","cancel",aborted["request_id"])
        assert call(*abort_cmd,"--chain","ethereum",ok=False)["error"]["code"] == "REQUEST_CHAIN_MISMATCH"
        assert call("tx","reconcile",aborted["request_id"],"--chain","ethereum",ok=False)["error"]["code"] == "REQUEST_CHAIN_MISMATCH"
        assert call("tx","status",aborted["request_id"])["transaction"]["state"] == "PREPARED"
        owner_error("GRANT_SOURCE_NOT_EXPOSED","grant","inspect","unsigned","--local","A","--wallet",wallet,
                    "--binding","APP1","--request",aborted["request_id"])
        assert call(*abort_cmd,drop=":cancel") is None
        assert call(*abort_cmd)["state"] == call(*abort_cmd)["state"] == "CANCELLED"
        for retry in [("tx","resume",aborted["request_id"]), ("tx","resume","--business-key","abort-R9"), abort_payment]:
            stopped = call(*retry)
            assert stopped["state"] == "CANCELLED" and stopped["plan_hash"] == aborted["plan_hash"], stopped
        assert rpc(url,"eth_getTransactionCount",a["address"],"pending") == "0x9"
        for i,(cmd,args) in enumerate([(["send","native"],["--to",TARGET,"--amount","0.05"]),
                (["send","erc20"],["--to",TARGET,"--amount","0.1","--token",TOKEN]),
                (["contract","send"],["--contract",TRUSTED,"--amount","0","--calldata","0x1234"])]):
            key="R"+str(9+i)
            if i == 0:
                rpc(url, "evm_setAutomine", False)
            kind=["native","erc20","contract"][i]
            estimate=call("gas","estimate",kind,*args,*fees)
            assert int(estimate["gas_limit"])>=21000 and int(estimate["fee_quote"]["l1_data_fee"])==7 and int(estimate["fee_quote"]["operator_fee"])==7
            assert rpc(url,"eth_getTransactionCount",a["address"],"pending")==hex(9+i)
            payment=[*cmd,*args,"--idempotency-key",key,*fees]
            if (over_cap or over_window) and i == 0:
                payment.extend(["--gas-limit","21000","--max-fee-per-gas-wei","2000000000","--max-priority-fee-per-gas-wei","1000000000"])
            if i==2:
                # A must preserve all three values, including a gas limit larger than its estimate.
                exact=[int(estimate["gas_limit"])+1000,2000000000,1000000000]
                payment.extend(["--gas-limit",str(exact[0]),"--max-fee-per-gas-wei",str(exact[1]),"--max-priority-fee-per-gas-wei",str(exact[2])])
            until=time.monotonic()+90
            if i == 0:
                assert call(*payment,drop=":prepare") is None
                with ThreadPoolExecutor(2) as workers:
                    callers=[workers.submit(call,"tx","resume","--business-key",key) for _ in range(2)]
                    plan,other=[caller.result() for caller in callers]
                assert plan == other == call(*payment,"--prepare-only")
            elif i == 1:
                # The caller explicitly authorizes this invoice to proceed directly.
                result=call(*payment,"--auto-confirm",drop="eth_sendRawTransaction")
            else:
                plan=call(*payment)

            if i != 1:
                quote=plan["fee_quote"]
                assert int(quote["l1_data_fee"])==7 and int(quote["operator_fee"])==7 and int(quote["total_fee"])==int(quote["execution_fee"])+14
                if i==2:
                    assert [int(plan["transaction"][k]) for k in ("gas_limit","max_fee_per_gas_wei","max_priority_fee_per_gas_wei")]==exact
                job,digest=plan["request_id"],plan["plan_hash"]
                assert plan["state"]=="PREPARED" and "observation" not in plan and "deadline" in plan
                assert int(plan["nonce"])==9+i and plan["transaction"]["chain_id"]=="8453"
                assert plan["intent"]["recipient"]==(TARGET if i==0 else TRUSTED)
                assert plan["intent"]["amount_base_units"]==("50000000000000000" if i==0 else "0")
                wrong=("1" if digest[0]=="0" else "0")+digest[1:]
                assert call("tx","confirm",job,"--plan-hash",wrong,ok=False)["error"]["code"]=="PLAN_HASH_MISMATCH"
                assert call("tx","rebroadcast",job,"--observation","early",ok=False)["error"]["code"]=="CONFIRMATION_REQUIRED"
                assert call("tx","resume",job)==plan
                assert rpc(url,"eth_getTransactionCount",a["address"],"pending")==hex(9+i)
                status = call("tx","status",job)["transaction"]
                assert status["state"]=="PREPARED" and status["plan_hash"]=="0x"+digest
                drop=(":confirm-async" if mode=="mpc" else ":confirm") if i==0 else ":report-broadcast"
                result=call("tx","confirm",job,"--plan-hash",status["plan_hash"] if i==0 else digest,drop=drop)
            else:
                drop="eth_sendRawTransaction"

            # Async MPC may need more polls before reaching the selected cut.
            while result is not None:
                assert time.monotonic()<until and "observation" not in result,result
                time.sleep(.4)
                result=call("tx","resume","--business-key",key,drop=drop)
            if i==0:
                # Both entry points recover the same already-submitted confirmation.
                with ThreadPoolExecutor(2) as workers:
                    retry=workers.submit(call,"tx","confirm",job,"--plan-hash",digest)
                    resume=workers.submit(call,"tx","resume",job)
                    left,right=retry.result(),resume.result()
                assert left["request_id"]==right["request_id"]==job and left["plan_hash"]==right["plan_hash"]==digest
            result=call("tx","resume","--business-key",key)
            while "observation" not in result:
                assert time.monotonic()<until,result
                time.sleep(.4)
                result=call("tx","resume","--business-key",key)
            if i != 1:
                assert result["request_id"]==job and result["plan_hash"]==digest
            obs=result["observation"]
            assert obs["outcome"]=="SUBMITTED",result
            if i == 0:
                _, pending = read_quota()
                assert int(initial_quota["native_remaining"]) - int(pending["native_remaining"]) == 5 * 10**16
                assert int(pending["outstanding_slots_remaining"]) == int(initial_quota["outstanding_slots_remaining"]) - 1
                if replacement:
                    speedup = ("tx","speedup",job,"--idempotency-key","faster-R9")
                    if cancel:
                        speedup = ("tx","cancel",job,"--on-chain","--idempotency-key","cancel-R9")
                        if not own_cancel:
                            refused = call(*speedup,ok=False)
                            assert refused["error"]["next_action"] == "request_cancel_grant", refused
                            origin = call("tx","status",job)["transaction"]
                            inspect = ("grant","inspect","G1","--local","A","--wallet",wallet,"--binding","APP1","--request",job)
                            # A consumed the read sequence even for an unknown R9. The next read must work.
                            d.cli("grant","inspect","wrong-id","--local","A","--wallet",wallet,"--binding","APP1","--request","missing-R9",ok=False)
                            reviewed = json.loads(d.cli(*inspect))
                            assert reviewed == json.loads(d.cli(*inspect)) and reviewed["plan_hash"] == "0x"+digest
                            assert reviewed["from"] == a["address"].lower() and reviewed["nonce"] == "9" and reviewed["chain_id"] == "8453"
                            assert reviewed["value_wei"] == str(5*10**16) and reviewed["nonce_generation"] == int(origin["nonce_generation"])
                            assert reviewed["agent_id"] == discovered["agent_id"]
                            assert reviewed["asset_kind"] == "native" and reviewed["amount_base_units"] == str(5*10**16)
                            assert reviewed["recipient"] == TARGET and reviewed["calldata"] == "0x"
                            limits = ("--max-fee-per-gas-wei","5000000000","--max-priority-fee-per-gas-wei","2000000000",
                                      "--gas-budget-wei","200000000000000","--seconds","180")
                            d.cli("grant","cancel","G1","--plan-hash","0x"+"1"*64,*limits,ok=False)
                            issue = ("grant","cancel","G1","--plan-hash",digest,*limits)
                            # Keep the lower-level malformed proof, selector and wrong-node checks as well.
                            with ExitStack() as probe:
                                fd = secret_fd(probe,d.passwords["owner"])
                                subprocess.run(["node",Path(__file__).with_name("cancel_grant.mjs"),
                                    str(fd),root/"A/run/admin.sock",wallet,job,digest,str(origin["nonce_generation"]),
                                    discovered["agent_id"],public,str(discovered["credential_version"]),str(discovered["binding_version"])],
                                    env=dict(d.env,TEST_POLICY_HTTPS="1" if mode=="mpc" else ""),pass_fds=[fd],check=True,stdout=subprocess.PIPE)
                            # The signed packet never leaves the Owner computer. Once expired, release this slot only on A's evidence.
                            unused = tuple("G-absent" if x == "G1" else x for x in inspect)
                            d.cli(*unused)
                            hook = Path(__file__).with_name("drop_payment_reply.mjs").resolve()
                            with ExitStack() as passfiles:
                                fd = secret_fd(passfiles,d.passwords["owner"])
                                ignored = subprocess.run([d.owner,"grant","cancel","G-absent","--plan-hash",reviewed["plan_hash"],
                                    *limits[:-1],"3","--passphrase-fd",str(fd)],pass_fds=[fd],
                                    env=dict(d.env,NODE_OPTIONS="--import="+str(hook),DROP_BEFORE_SEND=":repair-grant"),capture_output=True,timeout=30)
                                assert ignored.returncode == 92, ignored.stderr
                            time.sleep(3.1)
                            with ExitStack() as passfiles:
                                fd = secret_fd(passfiles,d.passwords["owner"])
                                absent = subprocess.run([d.owner,"grant","status","G-absent","--passphrase-fd",str(fd)],
                                    env=d.env,pass_fds=[fd],capture_output=True)
                                assert absent.returncode == 1 and b"GRANT_NOT_REGISTERED" in absent.stderr, absent.stderr
                            print(mode,job,"G-absent expired before delivery; A verified absent",flush=True)
                            with ExitStack() as passfiles:
                                fd = secret_fd(passfiles,d.passwords["owner"])
                                lost = subprocess.run([d.owner,*issue,"--passphrase-fd",str(fd)],pass_fds=[fd],
                                    env=dict(d.env,NODE_OPTIONS="--import="+str(hook),DROP_PAYMENT_REPLY=":repair-grant"),
                                    capture_output=True,timeout=30)
                                assert lost.returncode == 91, lost.stderr
                            if mode == "mpc":
                                # Expire the submission proof while the Grant itself remains usable.
                                time.sleep(61)
                            grant = json.loads(d.cli(*issue))
                            assert grant["state"] == "REGISTERED" and grant["used_variants"] == 0
                            assert grant == json.loads(d.cli("grant","cancel","G1","--plan-hash",reviewed["plan_hash"],*limits))
                            assert grant == json.loads(d.cli("grant","status","G1"))
                            print(mode,job,"G1 registered after lost reply",grant["grant_hash"],flush=True)
                            d.cli(*issue,"--max-variants","2",ok=False)
                            speedup += ("--grant-id",grant["grant_id"],"--grant-hash",grant["grant_hash"])

                    if over_cap:
                        denied = call(*speedup,ok=False)
                        assert denied["error"]["walletd_code"] == "AUTHORIZATION_DENIED", denied
                        assert not call("tx","status",job)["transaction"]["nonce_finalized"]
                        assert int(rpc(url,"eth_getTransactionCount",a["address"],"pending"),16) == 10
                        print(mode, "cancel-own denied above fee cap", job, flush=True)
                        return
                    assert call(*speedup,drop=":cancel" if cancel else ":speedup") is None
                    child = call(*speedup)
                    assert child["source_request_id"] == job and child == call("tx","resume",child["request_id"])
                    assert call("tx","resume",child["request_id"],"--chain","ethereum",ok=False)["error"]["code"] == "REQUEST_CHAIN_MISMATCH"
                    assert child["nonce"] == plan["nonce"]
                    if cancel:
                        assert child["transaction"]["to"] == a["address"].lower() and child["transaction"]["calldata"] == "0x"
                        assert child["intent"]["amount_base_units"] == "0"
                    else:
                        assert child["intent"] == plan["intent"]
                    if cancel and not own_cancel:
                        spent = json.loads(d.cli("grant","status","G1"))
                        assert spent["state"] == "EXHAUSTED" and spent["used_variants"] == 1 and spent["grant_hash"] == grant["grant_hash"]
                        denied = call(*[("cancel-again" if x == "cancel-R9" else x) for x in speedup],ok=False)
                        assert denied["error"]["code"] == "OWNER_REQUIRED" and denied["error"]["walletd_code"] == "AUTHORIZATION_DENIED",denied
                    if rebind:
                        owner_error("GRANT_ORIGINAL_REQUIRED","grant","inspect","child","--local","A","--wallet",wallet,
                                    "--binding","APP1","--request",child["request_id"])
                        inspection = ("grant","inspect","old-K1","--local","A","--wallet",wallet,"--request",job,"--binding","APP1")
                        reviewed = json.loads(d.cli(*inspection))
                        issue_old = ("grant","cancel","old-K1","--plan-hash",reviewed["plan_hash"],
                            "--max-fee-per-gas-wei","5000000000","--max-priority-fee-per-gas-wei","2000000000",
                            "--gas-budget-wei","200000000000000","--seconds","180")
                        probe = ["node",Path(__file__).with_name("cancel_own_binding.mjs")]
                        old_body = subprocess.check_output([*probe,"read-body",child["request_id"]],env=agent_env,text=True).strip()
                        call("agent","lock")
                        agent_env["XDG_DATA_HOME"] = str(root/"k2-data")
                        key2 = call("agent","init",password=True)["public_key"]
                        spec.update(agentID="agent-2",agentPublicKey=key2,agentVersion="1",bindingVersion="2")
                        src.write_text(json.dumps(spec))
                        manifest2 = root/"k2.b64"
                        d.cli("policy","compile",wallet,"--local","A","--spec",src,"--previous",manifest,
                              "--manifest",manifest2)
                        d.cli("binding","draft","APP2","--local","A",*extra,"--wallet",wallet,"--manifest",manifest2)
                        call("agent","unlock",password=True)
                        call("agent","prove-binding","--application","APP2","--environment","test","--instance","A","--wallet",wallet)
                        d.cli("binding","draft","APP2","--wait-install")
                        current, = call("wallet","list")["wallets"]
                        assert current["agent_id"] == "agent-2" and int(current["binding_version"]) == 2 and "transaction.cancel-own" in current["actions"]
                        owner_error("GRANT_BINDING_MISMATCH",*issue_old)
                        owner_error("GRANT_NOT_SIGNED","grant","status","old-K1")
                        owner_error("GRANT_BINDING_MISMATCH",*inspection)
                        denied = call("tx","cancel",job,"--on-chain","--idempotency-key","k2-cancel-R9",ok=False)
                        assert denied["error"]["code"] == "REQUEST_EVIDENCE_MISSING", denied
                        denied = call("tx","status",job,ok=False)
                        assert denied["error"].get("walletd_code") in ("AUTHORIZATION_DENIED","SCOPE_MISMATCH"), denied
                        subprocess.run([*probe,"check-new-binding",old_body],env=agent_env,check=True)
                        assert rpc(url,"eth_getTransactionByHash",obs["transaction_hash"])["blockNumber"] is None
                        print(mode,"new binding denied on original request",job,flush=True)
                        return
                    # B groups authorized pure speedups by parent. Local HD and
                    # on-chain cancellations reserve the full fee for each version.
                    if over_window:
                        original_fee = int(plan["fee_quote"]["total_fee"])
                        child_fee = int(child["fee_quote"]["total_fee"])
                        free = int(pending["gas_remaining"])
                        assert free == int(initial_quota["gas_remaining"]) - original_fee
                        assert 0 < child_fee - original_fee <= free < child_fee
                    if over_window and (cancel or mode == "local"):
                        denied = call("tx","confirm",child["request_id"],"--plan-hash",child["plan_hash"],ok=False)
                        assert denied["error"]["walletd_code"] == "QUOTA_INSUFFICIENT", denied
                        assert rpc(url,"eth_getTransactionByHash",obs["transaction_hash"])["blockNumber"] is None
                        _, unchanged = read_quota()
                        assert unchanged["gas_remaining"] == pending["gas_remaining"]
                        print(mode,child["replacement"],"denied above window budget",job,flush=True)
                        return
                    confirmed = call("tx","confirm",child["request_id"],"--plan-hash",child["plan_hash"])
                    assert confirmed["observation"]["outcome"] == "SUBMITTED", confirmed
                    if over_window:
                        _, held = read_quota()
                        assert int(initial_quota["gas_remaining"]) - int(held["gas_remaining"]) == child_fee
                        assert held["native_remaining"] == pending["native_remaining"]
                    if original_wins:
                        rpc(url,"anvil_dropTransaction",confirmed["observation"]["transaction_hash"])
                        assert call("tx","rebroadcast",job,"--observation","original-wins")["observation"]["outcome"] == "SUBMITTED"
                    rpc(url,"evm_mine")
                    rpc(url,"evm_mine")
                    winner = obs["transaction_hash"] if original_wins else confirmed["observation"]["transaction_hash"]
                    until = time.monotonic()+65
                    while True:
                        v = call("tx","reconcile",job)["transaction"]
                        if v["nonce_finalized"]: break
                        if time.monotonic() >= until:
                            hashes = [obs["transaction_hash"], confirmed["observation"]["transaction_hash"]]
                            chain_evidence = {}
                            for candidate in hashes:
                                receipt = rpc(url, "eth_getTransactionReceipt", candidate)
                                tx = rpc(url, "eth_getTransactionByHash", candidate)
                                chain_evidence[candidate] = {
                                    "transaction_block": tx and tx.get("blockNumber"),
                                    "receipt_block": receipt and receipt.get("blockNumber"),
                                    "receipt_status": receipt and receipt.get("status"),
                                }
                            raise AssertionError({"original": v, "winner_expected": winner,
                                "chain_head": rpc(url, "eth_blockNumber"), "chain_evidence": chain_evidence})
                        time.sleep(1)
                    assert v["winner_hash"] == winner and v["execution_status"] == ("EXECUTED" if original_wins else "SUPERSEDED"),v
                    receipt = rpc(url,"eth_getTransactionReceipt",winner)
                    assert receipt["status"] == "0x1" and int(receipt["gasUsed"],16)>0
                    _, final = read_quota()
                    cost = 5 * 10**16 if original_wins or not cancel else 0
                    assert int(initial_quota["native_remaining"]) - int(final["native_remaining"]) == cost
                    assert int(final["gas_remaining"]) < int(initial_quota["gas_remaining"])
                    print(mode,child["replacement"],v["execution_status"],job,child["request_id"],winner,flush=True)
                    return
                rpc(url, "evm_mine")
                rpc(url, "evm_setAutomine", True)
            receipt=rpc(url,"eth_getTransactionReceipt",obs["transaction_hash"])
            assert receipt["status"]=="0x1",receipt["status"]
            assert int(result["nonce"])==9+i
            rpc(url,"evm_mine")
            view=call("tx","reconcile",result["request_id"])
            until=time.monotonic()+65
            while not view["transaction"]["nonce_finalized"]:
                assert time.monotonic()<until, (view, receipt.get("l1Fee"))
                time.sleep(1)
                view=call("tx","reconcile",result["request_id"])
            assert view["transaction"]["winner_hash"]==obs["transaction_hash"]
            assert view["transaction"]["receipt_success"] is True
            snapshot, remaining = read_quota()
            assert snapshot["policy_version"] == before["policy_version"]
            assert int(snapshot["ledger_version"]) > int(before["ledger_version"])
            assert int(initial_quota["native_remaining"]) - int(remaining["native_remaining"]) == 5 * 10**16
            token_spent = int(initial_quota["tokens_remaining"][TOKEN]) - int(remaining["tokens_remaining"][TOKEN])
            assert token_spent == (0 if i == 0 else 100000)
            assert int(remaining["transactions_remaining"]) == int(initial_quota["transactions_remaining"]) - i - 1
            assert remaining["outstanding_slots_remaining"] == initial_quota["outstanding_slots_remaining"]
            assert int(remaining["gas_remaining"]) < int(initial_quota["gas_remaining"])
            owner_view = owner_usage(True)
            owner_chain, = owner_view["chains"]
            entry, = [r for r in owner_view["entries"] if r["request_id"] == result["request_id"]]
            assert entry["transaction_hash"] == obs["transaction_hash"] and entry["state"] == "SETTLED" and entry["address"] == a["address"]
            asset, = [v for v in owner_chain["assets"] if v["asset"] == TOKEN]
            assert int(asset["used"]) == token_spent and asset["reserved"] == "0" and asset["available"] == remaining["tokens_remaining"][TOKEN]
            if i == 0:
                first_job = result["request_id"]
                signed = call("tx", "status", first_job)["transaction"]
                assert signed["request_id"] == first_job and signed["plan_hash"] == "0x" + digest
                assert signed["signing_attempt_id"] and signed["transaction_hash"] == obs["transaction_hash"]
                assert receipt["transactionHash"] == signed["transaction_hash"]
                events = call("events", "--limit", "100")["events"]
                signed_event, = [e for e in events if e["request_id"] == first_job and e["kind"] == "SIGNED"]
                onchain = rpc(url, "eth_getTransactionByHash", signed["transaction_hash"])
                assert onchain["from"].lower() == a["address"].lower() and onchain["to"].lower() == TARGET
                assert int(onchain["value"], 16) == 5 * 10**16 and int(onchain["nonce"], 16) == 9
                print("Owner 00.3", json.dumps(dict(
                    mode=mode, wallet=wallet, policy_version=before["policy_version"],
                    unlock=leases if mode == "mpc" else {"A": "lease_issued"},
                    request_id=first_job, nonce=int(result["nonce"]), plan_hash=digest,
                    signing_attempt=signed["signing_attempt_id"], signed_event=signed_event["event_id"],
                    tx_hash=obs["transaction_hash"],
                    chain_state=view["transaction"]["chain_state"], receipt_success=True,
                )), flush=True)
            print(mode,key,result["request_id"],obs["transaction_hash"],view["transaction"]["chain_state"],flush=True)
        assert call("balance","--address",TARGET,"--token",TOKEN)["balance"]=="100000"
        if multi_address:
            from second_address_payment import exercise
            exercise(call, partial(rpc, url), read_quota, wallet, a, b, TARGET, TOKEN)
        denied=call("send","native","--to","0x"+"3"*40,"--amount","0.01","--business-key","denied","--auto-confirm",*fees,ok=False)
        assert denied["error"]["walletd_code"]=="AUTHORIZATION_DENIED",denied
        assert rpc(url,"eth_getTransactionCount",a["address"],"latest")=="0xc"
        call("tx","list")
        call("events")
        call("agent","lock")
        assert call("tx","status",first_job,ok=False)["error"]["code"]=="UNLOCK_REQUIRED"
        assert owner_usage(True)["entries"]
        call("agent","unlock",password=True)
        assert call("tx","status",first_job)["transaction"]["nonce_finalized"]
        if mode == "mpc":
            policy_node.close()
            offline, = json.loads(d.cli("wallet","usage",wallet))["wallets"]
            assert offline["state"] == "UNCONFIRMED" and offline["last_verified_at"] and "chains" not in offline, offline
            print("B offline after settlement", offline["state"], flush=True)
        if multi_address and mode == "mpc":
            unavailable = call("quota", "--wallet", wallet, ok=False)
            assert unavailable["error"].get("walletd_code") in {
                "QUOTA_UNAVAILABLE", "AUTHENTICATION_UNAVAILABLE", "AUTHORIZATION_UNAVAILABLE"
            }, unavailable
            assert "chains" not in unavailable
            print("B offline", unavailable["error"]["walletd_code"], flush=True)
if __name__=="__main__":
    os.umask(0o077)
    for mode in sys.argv[1:] or ["local","mpc"]:
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            run(Path(root).resolve(),mode)
