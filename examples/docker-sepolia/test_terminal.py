from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import subprocess
import unittest
from unittest.mock import patch

import setup
import terminal


class TerminalTest(unittest.TestCase):
    def test_policy_shows_every_address_and_exact_limits(self):
        policy = setup.example("sepolia-eth-usdc")
        policy.update(notBefore="1797050000000",expiresAt="1797070000000")
        chain = policy["rules"]["chains"][0]
        chain.update(recipients=["0x"+"a"*40,"0x"+"b"*40],denied=["0x"+"c"*40],trusted=["0x"+"d"*40])
        with redirect_stdout(StringIO()) as output:
            terminal.policy_review("policy.json","W1",policy)
        text = output.getvalue()
        for detail in [*chain["recipients"],*chain["denied"],*chain["trusted"],chain["tokens"][0]["contract"],
                       "0.001 ETH", "5 USDC", "2 USDC", "5 gwei", "10 per 60 seconds", "Expires", "Concurrent slots"]:
            self.assertIn(detail,text)
        self.assertNotIn('{"',text)
        self.assertLessEqual(max(map(len,text.splitlines())),90)

    def test_quota_distinguishes_zero_from_a_missing_unit_or_slot_limit(self):
        chain = dict(chain_id="11155111",tokens_remaining={"0xabc":"2000000"},transactions_remaining=0,
                     gas_remaining="0",native_remaining="9007199254740993001",rate_remaining=0,
                     outstanding_slots_remaining=0,fee_policy={"window":"rolling_24h"})
        q = dict(policy_version="1",chains=[chain],asset_units=[dict(chain_id="11155111",native_unit={"decimals":18})])
        with redirect_stdout(StringIO()) as output:
            terminal.quota_summary("W1",q)
        text = output.getvalue()
        self.assertIn("9.007199254740993001 ETH",text)
        self.assertIn("0 (limit unavailable)",text)
        self.assertIn("2000000 base units",text)
        self.assertIn("0 ETH",text)
        self.assertNotIn('{"',text)

    def test_build_hides_file_lists_and_keeps_warnings_and_failures(self):
        with patch.object(setup,"command",return_value=b"npm notice dist/main.js\nnpm warn check packages\n") as command, \
                redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            setup.build_step("Package CLI","npm","pack")
            self.assertNotIn("dist/main.js",out.getvalue()+err.getvalue())
            self.assertIn("npm warn check packages",err.getvalue())
            command.side_effect = subprocess.CalledProcessError(1,["docker","build"],output=b"Registry timeout")
            with self.assertRaisesRegex(RuntimeError,"Build image failed"):
                setup.build_step("Build image","docker","build")
            self.assertIn("Registry timeout",err.getvalue())

    def test_config_check_keeps_actionable_codes_without_raw_json(self):
        report = b'{"instance_id":"A","role":"local","checks":{"rpc/11155111":"RPC_TLS_FAILED","peer/B":"TCP_REACHABLE"}}'
        with patch.object(setup,"check_recovery_mount"), patch.object(setup,"command",side_effect=[
                b"mount",subprocess.CalledProcessError(1,["docker","exec"],output=report)]), redirect_stdout(StringIO()) as out:
            with self.assertRaisesRegex(RuntimeError,"Configuration checks failed"):
                setup.node_check("A")
        self.assertIn("RPC_TLS_FAILED",out.getvalue())
        self.assertIn("TCP reachable",out.getvalue())
        self.assertNotIn('{"',out.getvalue())
