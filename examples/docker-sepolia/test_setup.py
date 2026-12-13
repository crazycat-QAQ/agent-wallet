from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import setup


class WizardTest(unittest.TestCase):
    def test_instance_password_retries_a_mismatch_without_trimming_or_echoing(self):
        messages = StringIO()
        inputs = ["fixture pass", "fixture pass ", " second pass ", " second pass "]
        with patch.object(setup.getpass, "getpass", side_effect=inputs) as read, redirect_stderr(messages):
            self.assertEqual(setup.confirmed_passphrase("S instance passphrase", limit=1024), b" second pass ")
        self.assertEqual(read.call_args_list, [call("S instance passphrase > "), call("Confirm S instance passphrase > ")] * 2)
        self.assertIn("do not match", messages.getvalue())
        self.assertNotIn("fixture pass", messages.getvalue())
        self.assertNotIn("second pass", messages.getvalue())

    def test_owner_and_agent_use_separate_confirmed_inputs_and_single_use_pipes(self):
        c = setup.Clients.__new__(setup.Clients)
        c.bin, c.env, c.owners, c.agent_prefix = Path("/bin"), {}, {}, ("--profile", "business")
        steps = []
        def run(cmd, *, pass_fds, **kwargs):
            fd, = pass_fds
            self.assertEqual(cmd[-2:], ["--passphrase-fd", str(fd)])
            steps.append((cmd[1:-3], os.read(fd, 4096)))
            self.assertEqual(os.read(fd, 1), b"")
            return subprocess.CompletedProcess(cmd, 0, b"{}")
        with patch.object(setup.subprocess, "run", run), patch.object(setup.getpass, "getpass",
                side_effect=["owner", "owner", "typo", "agent", "agent", "agent"]) as read, redirect_stderr(StringIO()):
            c.owner("init")
            c.start_agent(True)
            c.owner("init")
        self.assertEqual(read.call_count, 6)
        self.assertEqual(steps, [
            (["init"], b"owner"),
            (["--profile", "business", "agent", "init"], b"agent"),
            (["--profile", "business", "agent", "unlock"], b"agent"),
            (["init"], b"owner"),
        ])

    def test_cancelled_confirmation_never_invokes_a_cli(self):
        c = setup.Clients.__new__(setup.Clients)
        c.bin, c.env, c.owners = Path("/bin"), {}, {}
        with patch.object(setup.subprocess, "run") as run, patch.object(setup.getpass, "getpass",
                side_effect=["agent", KeyboardInterrupt, "owner", KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                c.start_agent(True)
            with self.assertRaises(KeyboardInterrupt):
                c.owner("init")
        run.assert_not_called()
        self.assertFalse(c.owners)

    def test_launcher_pins_node_and_identity_without_overwriting_another_deployment(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            node = home / "node 24"
            node.write_text('#!/bin/sh\nprintf "%s\\n" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$@"\n')
            node.chmod(0o700)
            env = {"HOME":str(home), "PATH":str(home/".local/bin"),
                   "XDG_CONFIG_HOME":"/other/config", "XDG_DATA_HOME":"/other/data"}
            with patch.dict(os.environ, env), patch.object(setup,"command",return_value=os.fsencode(node)):
                for name in ("first one's wallet", "second"):
                    root = home / name
                    entry = root / "clients/node_modules/wallet-cli/dist/main.js"
                    entry.parent.mkdir(parents=True)
                    entry.touch()
                    paths = {"config":str(root/"config"),"data":str(root/"data")}
                    (root/"cleanup-clients.json").write_text(json.dumps(paths))
                    setup.install_agent_launcher(root)
                    # Simulate an interruption between the launcher and its cleanup record.
                    (root/"cleanup-clients.json").write_text(json.dumps(paths))
                    setup.install_agent_launcher(root)
                    self.assertIn("launcher_sha256",setup.load(root/"cleanup-clients.json"))
                    if name == "second":
                        self.assertEqual(setup.agent_link().resolve(), home/"first one's wallet/clients/wallet-cli")
                    cmd = str(root/"clients/wallet-cli") if name == "second" else "wallet-cli"
                    args = ["agent","status","argument with spaces","$HOME"]
                    out = subprocess.check_output([cmd,*args],env=env,text=True)
                    self.assertEqual(out.splitlines(),[paths["config"],paths["data"],str(entry),*args])
                    self.assertEqual(os.environ["XDG_DATA_HOME"], "/other/data")
                (root/"clients/wallet-cli").write_text("modified")
                with self.assertRaisesRegex(ValueError, "not overwritten"):
                    setup.install_agent_launcher(root)
                self.assertEqual((root/"clients/wallet-cli").read_text(), "modified")

    def test_wizard_keeps_the_original_profile_and_never_switches_the_checkpoint(self):
        c = setup.Clients.__new__(setup.Clients)
        c.data, c.config = Path("/original/data"), Path("/original/config")
        personal = dict(name="personal", source="primary", data_home=str(c.data), config_home=str(c.config))
        c.cli = Mock(side_effect=[{"profiles":[]}, personal, {"locked":True}])
        c.select_agent("personal")
        c.agent("agent", "status")
        self.assertEqual(c.cli.call_args_list, [
            call("wallet-cli","profile","list"), call("wallet-cli","profile","add","personal"),
            call("wallet-cli","--profile","personal","agent","status"),
        ])
        multiple = {"profiles":["personal","business"]}
        c.cli = Mock(side_effect=[multiple, multiple, multiple, personal, {"wallets":[]}])
        for wrong in (None, "business"):
            with self.assertRaisesRegex(ValueError, "--profile personal"):
                c.select_agent(wrong)
        c.select_agent("personal")
        c.agent("wallet","list")
        c.cli.assert_called_with("wallet-cli","--profile","personal","wallet","list")
        c.cli = Mock(side_effect=[multiple, dict(personal, data_home="/other")])
        with self.assertRaisesRegex(ValueError, "directories do not match"):
            c.select_agent("personal")

    def test_existing_agent_only_needs_a_password_when_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = Mock(root=Path(tmp), data=Path(tmp)/"data", agent_prefix=())
            identity = client.data/"agent-wallet/identity.json"
            identity.parent.mkdir(parents=True)
            identity.touch()
            unlocked = {"locked":False, "public_key":"fixture", "lifetime":"until_locked_or_exit"}
            client.agent.side_effect = [{"locked":True}, unlocked]
            client.start_agent.return_value = unlocked
            self.assertEqual(setup.ensure_agent(client), unlocked)
            self.assertEqual(setup.ensure_agent(client), unlocked)
            client.start_agent.assert_called_once_with(False)
            self.assertEqual(client.agent.call_args_list, [call("agent","status")] * 2)

    def test_recovery_mount_is_private_persistent_and_writable(self):
        with patch.object(setup, "command", return_value=b""):
            with self.assertRaisesRegex(RuntimeError, "keep the original data volume"):
                setup.node_check("node-a")
        with patch.object(setup, "command", side_effect=[b"node-a-recovery true\n", b"31001:31003:755\n"]):
            with self.assertRaisesRegex(RuntimeError, "0700"):
                setup.check_recovery_mount("node-a")
        with patch.object(setup, "command", side_effect=[b"node-b-recovery true\n", b"31001:31003:700\n"]):
            setup.check_recovery_mount("node-b")

    def test_reentry_replays_original_inputs_once_during_reconciliation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(setup.time, "sleep"):
            client = Mock(root=Path(tmp))
            setup.save(client.root / "create-submitted.json", {"task":"CREATE1","delivery":"acknowledged"})
            def nodes(phase):
                return [{"alias":side,"phase":phase} for side in "AB"]
            pending = {"task_id":"CREATE1","wallet":"W1","state":"PENDING","nodes":nodes("RECONCILING")}
            client.owner.side_effect = [
                pending, {"task_id":"CREATE1","nodes":nodes("WALLET_CONFIRMED")}, pending,
                dict(pending, state="CREATE_COMMITTED",nodes=nodes("CREATE_COMMITTED"),key_ref="W1"),
            ]
            self.assertEqual(setup.create_wallet(client, True)["wallet"], "W1")
            status = call("task","status","CREATE1",partial=True)
            self.assertEqual(client.owner.call_args_list, [
                status, call("task","submit","CREATE1",partial=True), status, status,
            ])

    def test_reentry_keeps_original_identity_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "clients"
            bins = prefix / "node_modules/.bin"
            bins.mkdir(parents=True)
            for name in ("wallet-owner", "wallet-cli"):
                (bins / name).touch()
            setup.save(prefix / "source-revision.json", "test-head")
            original = {"XDG_CONFIG_HOME": str(root / "first config"), "XDG_DATA_HOME": str(root / "first data")}
            other = {"XDG_CONFIG_HOME": str(root / "other config"), "XDG_DATA_HOME": str(root / "other data")}

            def fixture_command(*args, **kwargs):
                if args[0] == "git":
                    return b"test-head"
                if args[:2] == ("node", "-p"):
                    return b"24"
                if args == ("node", "--version"):
                    return b"v24"
                self.fail(f"unexpected command {args}")

            with patch.object(setup, "command", fixture_command), redirect_stdout(StringIO()):
                with patch.dict(os.environ, original):
                    setup.Clients(root)
                for legacy in (False, True):
                    with self.subTest(legacy=legacy), patch.dict(os.environ, other):
                        if legacy:
                            (root / "cleanup-clients.json").unlink()
                        resumed = setup.Clients(root)
                        self.assertEqual(resumed.config, Path(original["XDG_CONFIG_HOME"]))
                        self.assertEqual(resumed.data, Path(original["XDG_DATA_HOME"]))
                        for key, path in original.items():
                            self.assertEqual(resumed.env[key], path)
                        self.assertEqual(setup.load(root / "cleanup-clients.json"),
                                         {"config": original["XDG_CONFIG_HOME"], "data": original["XDG_DATA_HOME"]})

    def test_configure_existing_socket_and_reenter(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket(socket.AF_UNIX) as listener:
            client = Mock(config=Path(tmp))
            sock = str(Path(tmp) / "agent.sock")
            listener.bind(sock)
            with patch.object(setup, "ask", side_effect=["socket", sock] * 2), patch.object(
                setup, "rpc_url", return_value="http://127.0.0.1:9"
            ) as rpc:
                setup.configure_agent(client, None, None)
                setup.configure_agent(client, None, None)
            cfg = setup.load(client.config / "agent-wallet/config.json")
            self.assertEqual(cfg["agentSocket"], sock)
            self.assertNotIn("agentHttps", cfg)
            rpc.assert_called_once()

    def test_connect_preserves_the_creation_receipt_across_reentry(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(setup.socket, "create_connection"), patch.object(
            setup.ssl, "create_default_context"
        ):
            client = Mock(root=Path(tmp))
            info = {"side": "B", "owner": "https://node.example", "pin": "fixture pin", "ca": "fixture CA"}
            receipt = client.root / "registered/B/registration-sha256.json"
            digest = "a" * 64
            created_file = {"device": "1", "inode": "2", "ctime_ns": "3"}
            reused = {"created": False, "registration_sha256": digest}
            client.owner.side_effect = [reused, {"created": True, "registration_sha256": digest},
                                        {"created": True, "registration_sha256": digest, "created_file": created_file}, reused]
            for _ in range(2):
                setup.connect(client, info)
                self.assertFalse(receipt.exists())
            for _ in range(2):
                setup.connect(client, info)
                self.assertEqual(setup.load(receipt), {"sha256": digest, "file": created_file})

    def test_old_mpc_checkpoint_checks_original_task_before_resubmitting(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = Mock(root=Path(tmp))
            marker = client.root / "create-submitted.json"
            setup.save(marker, "CREATE1")
            client.owner.return_value = {"task_id":"CREATE1", "wallet":"W1", "state": "PENDING", "nodes": [
                {"alias": "A", "phase": "AUTHORIZED"}, {"alias": "B", "phase": "UNCONFIRMED"},
            ]}
            with self.assertRaisesRegex(RuntimeError, "resubmit CREATE1"):
                setup.create_wallet(client, True)
            client.owner.assert_called_once_with("task", "status", "CREATE1", partial=True)
            self.assertEqual(setup.load(marker), {"task": "CREATE1", "delivery": "unconfirmed"})

    def test_additional_mpc_replays_its_own_task_and_rejects_other_wallets(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = Mock(root=Path(tmp))
            request = dict(wallet_id="W2", request_id="abc")
            reply = dict(task_id="CREATE-abc", wallet="W2")
            status = dict(reply, state="CREATE_COMMITTED", key_ref="key", nodes=[])
            client.owner.side_effect = [
                dict(reply, nodes=[{"alias":"B", "phase":"UNCONFIRMED"}]), dict(reply, nodes=[]),
                dict(status, wallet="W1"), status,
            ]
            with self.assertRaisesRegex(RuntimeError, "resubmit CREATE-abc"):
                setup.create_wallet(client, True, **request)
            with self.assertRaisesRegex(RuntimeError, "or wallet W2"):
                setup.create_wallet(client, True, **request)
            self.assertFalse((client.root/"wallet.json").exists())
            self.assertEqual(setup.create_wallet(client, True, **request)["wallet"], "W2")
            self.assertEqual(client.owner.call_args_list[:2], [
                call("mpc","create","W2","--task","CREATE-abc","--local","A","--policy","B",partial=True),
                call("task","submit","CREATE-abc",partial=True),
            ])
            with self.assertRaises(ValueError):
                setup.create_wallet(client, True)

    def test_local_hd_uses_returned_id_and_resumes_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = Mock(root=Path(tmp))
            created = {"phase":"COMPLETED", "result":{"wallet_id":"generated-wallet"}}
            client.owner.side_effect = [
                created, {"wallet":{"version":2}},
                setup.CLIError("wallet-owner", ["local","backup"], b'{"error":{"code":"UNLOCK_REQUIRED"}}'),
            ]
            with self.assertRaises(setup.CLIError):
                setup.create_wallet(client, False)
            client.owner.side_effect = [
                created, {"phase":"COMPLETED","result":{"package_hash":"backup"}},
                {"phase":"COMPLETED"}, {"wallet":{"version":3,"key_ref":"key"}},
            ]
            wallet = setup.create_wallet(client, False)
            self.assertEqual(wallet["wallet"], "generated-wallet")
            self.assertEqual(wallet, setup.create_wallet(client, False))
            self.assertEqual(client.owner.call_args_list[-3].args[-4:], ("--wallet","generated-wallet","--wallet-version",2))
            self.assertEqual(client.owner.call_args_list[0],call("local","create","C1","--local","A","--creation","creation-w1"))

    def test_additional_local_hd_keeps_creation_and_verification_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = Mock(root=Path(tmp))
            client.owner.side_effect = [
                {"phase":"COMPLETED","result":{"wallet_id":"new"}}, {"wallet":{"version":2}},
                {"phase":"COMPLETED","result":{"package_hash":"hash"}}, {"phase":"COMPLETED"},
                {"wallet":{"version":3,"key_ref":"key"}},
            ]
            wallet = setup.create_wallet(client, False, request_id="abc")
            self.assertEqual([c.args[2] for c in client.owner.call_args_list],
                             ["C1-abc","Q1-abc","P1-abc","V1-abc","Q2-abc"])
            self.assertEqual(client.owner.call_args_list[3].args[-2:], ("--backup-operation","P1-abc"))
            self.assertEqual(wallet["installation"][:4], ["--creation","creation-abc","--verification","verify-abc"])

    def test_running_container_requires_walletd_readiness(self):
        with patch.object(setup,"command",return_value=b'{"msg":"waiting"}\n'):
            self.assertFalse(setup.startup_ready("A"))
        with patch.object(setup,"command",return_value=b'{"msg":"instance running"}\n'):
            self.assertTrue(setup.startup_ready("A"))


if __name__ == "__main__":
    unittest.main()
