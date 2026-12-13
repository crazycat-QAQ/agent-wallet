from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import setup


class AddWalletTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = self.root = Path(work.name).resolve()
        self.data, self.config = root/"data", root/"config"
        setup.save(root/"cleanup-clients.json", dict(data=str(self.data), config=str(self.config)))
        setup.save(root/"wallet.json", dict(wallet="W1", mpc=True))
        setup.save(root/"installed.json", dict(wallet_id="W1", state="POLICY_INSTALLED"))
        setup.save(self.data/"wallet-owner/owner.sqlite", b"fixture")
        setup.save(self.config/"agent-wallet/config.json", {})
        for side, role in setup.ROLES.items():
            pin = dict(environment="sepolia", instance_id=side, role=role)
            setup.save(root/"registered"/side/"pin.json", pin)
            setup.save(self.config/"wallet-owner"/(side+".json"), dict(pin=pin))
        for binary in ("wallet-cli", "wallet-owner"):
            setup.save(root/"clients/node_modules/.bin"/binary, b"fixture", executable=True)
        with patch.object(setup, "command", return_value=b"24") as cmd, redirect_stdout(StringIO()):
            self.c = setup.Clients(root, existing=True)
            cmd.assert_called_once_with("node", "-p", "process.versions.node.split('.')[0]", capture=True)
        self.c.cli = Mock(return_value={"profiles":["personal","business"]})

    def test_existing_profiles_and_wallet_ids_are_reserved(self):
        for profile, wallet in [("personal","W2"), ("business","W2"), ("savings","W1"),
                                ("../other","W2"), ("savings","--wrong")]:
            with self.subTest(profile=profile, wallet=wallet), self.assertRaises(ValueError):
                setup.add_wallet(self.c, True, profile, wallet)
        self.assertFalse((self.root/"wallets").exists())
        self.assertTrue(all(c == call("wallet-cli","profile","list") for c in self.c.cli.call_args_list))

    def test_add_mpc_requires_b_but_local_hd_only_needs_a(self):
        (self.config/"wallet-owner/B.json").unlink()
        with self.assertRaisesRegex(ValueError, "Node B is not registered"):
            setup.add_wallet(self.c, True, "trading", "W2")
        self.c.cli.assert_not_called()
        setup.save(self.root/"wallet.json", dict(wallet="hd", mpc=False), replace=True)
        setup.save(self.root/"installed.json", dict(wallet={"wallet_id":"hd","state":"ACTIVE"}), replace=True)
        self.assertEqual(setup.check_deployment(self.c, False), "hd")

    def test_restart_requires_original_request_profile_and_key(self):
        names = ["personal","business"]
        req = setup.addition_request(self.c, True, "trading", "W2", names, "W1")
        self.assertEqual(setup.addition_request(self.c, True, "trading", None, names, "W1"), req)
        for mpc, name, wallet in [(False,"trading",None), (True,"trading","W3"), (True,"spare","W2")]:
            with self.assertRaises(ValueError):
                setup.addition_request(self.c, mpc, name, wallet, names, "W1")
        setup.save(self.root/"wallets/trading/agent-key.json", "key-1")
        with self.assertRaisesRegex(ValueError, "Restore the original identity"):
            setup.add_wallet(self.c, True, "trading")
        self.c.cli.side_effect = [
            {"profiles":names + ["trading"]},
            dict(name="trading", source="managed", data_home=str(self.data/"agent-wallet/profiles/trading"),
                 config_home=str(self.config), key_id="key-2"),
            {"state":"UNSEALED", "identity_ready":True},
        ]
        with self.assertRaisesRegex(ValueError, "identity differs"):
            setup.add_wallet(self.c, True, "trading")
        self.assertFalse((self.root/"wallets/trading/create-submitted.json").exists())

    def test_addition_does_not_switch_owner_or_the_original_agent(self):
        home = self.data/"agent-wallet/profiles/savings"
        self.c.cli.side_effect = [
            {"profiles":["personal","business"]},
            dict(name="savings",source="managed",data_home=str(home),config_home=str(self.config)),
            {"state":"UNSEALED","identity_ready":True},
            {"locked":True}, {}, {"locked":False,"public_key":"pub","key_id":"new"},
        ]
        with patch.object(setup.getpass, "getpass", return_value="fixture") as read, \
             patch.object(setup,"create_wallet",return_value={"wallet":"generated"}) as create, patch.object(setup,"bind") as bind:
            setup.add_wallet(self.c, False, "savings")
        scoped = create.call_args.args[0]
        self.assertEqual(scoped.data, home)
        self.assertEqual(scoped.root, self.root/"wallets/savings")
        self.assertEqual(scoped.env["XDG_DATA_HOME"], str(self.data))
        self.assertEqual(scoped.agent_prefix, ("--profile","savings"))
        self.assertEqual(self.c.agent_prefix, ())
        self.assertEqual(self.c.root, self.root)
        self.assertEqual(setup.load(self.root/"wallet.json")["wallet"], "W1")
        self.assertFalse((self.root/"env.sh").exists())
        self.assertEqual(read.call_args_list, [call("Agent passphrase > "), call("Confirm Agent passphrase > ")])
        self.assertEqual(self.c.cli.call_args_list[-2:], [
            call("wallet-cli","--profile","savings","agent",action,passphrase=bytearray(len("fixture")))
            for action in ("init","unlock")
        ])
        self.assertIs(bind.call_args.args[0], scoped)
        self.assertNotEqual(bind.call_args.kwargs["agent_id"], "agent-1")
