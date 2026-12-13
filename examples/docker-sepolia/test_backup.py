from pathlib import Path
import json
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch

import setup


class BackupTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        public = bytes(range(32))
        key_id = setup.fingerprint(b"agent-wallet/ed25519-key-id/v1\0"+public)
        device = dict(ID=key_id, InstanceID="S", NodeRole="backup", Environment="sepolia",
                      PublicKey=list(public), KeyID=list(bytes.fromhex(key_id)), CredentialVersion=1)
        self.info = dict(side="S",owner="https://127.0.0.1:9448",backup="https://walletd-s:9444",
                         pin=json.dumps(device),ca="test",certificate=ssl.DER_cert_to_PEM_cert(b"test"))
        self.server = setup.BackupServer(json.dumps(self.info).encode())

    def test_backup_has_no_rpc_peer_or_agent(self):
        cfg = setup.example("walletd-s")
        self.assertEqual((cfg["instance_id"],cfg["node_role"]), ("S","backup"))
        self.assertFalse({"evm_rpc_profiles","agent_https_listen_address","peer_listen_address","listen_address"} & cfg.keys())
        with patch.object(setup,"ask",side_effect=lambda label,default:default):
            self.assertEqual(setup.ports_for("S",True)["ports"], {"owner":9448})

    def test_existing_nodes_keep_their_settings_and_refuse_a_different_server(self):
        for side in "AB":
            path = self.root/side/"config.json"
            original = setup.example("walletd-"+side.lower())
            setup.save(path,original)
            with patch.object(setup,"docker_running",return_value=False):
                for _ in range(2):
                    setup.configure_backup_node(self.root,side,self.server,restart=True)
            current = setup.load(path)
            self.assertEqual(current.pop("backup_endpoints"),[self.server.endpoint,dict(self.server.endpoint,LocalAlso=False)])
            self.assertEqual(current,original)
            changed = setup.BackupServer(json.dumps(dict(self.info,backup="https://other.invalid")).encode())
            with self.assertRaisesRegex(ValueError,"not overwritten"):
                changed.configure(setup.load(path))
        setup.remember_backup(self.root,self.server)
        f = setup.backup_file(self.root)
        f.write_text(json.dumps(dict(self.info,owner="https://other.invalid")))
        with self.assertRaisesRegex(ValueError,"fingerprint"):
            setup.backup_file(self.root)

    def test_running_node_needs_explicit_confirmation_and_owned_volumes(self):
        config = setup.example("walletd-a")
        path = self.root/"A/config.json"
        setup.save(path,config)
        prefix = setup.resource_name(self.root)
        name = prefix+"-a"
        info = {"Config":{"Labels":{"walletd.sepolia.deployment":prefix,"walletd.sepolia.role":"A"}},
                "HostConfig":{"AutoRemove":True},"Id":"A-temp","Mounts":[]}
        with patch.object(setup,"docker_running",return_value=True), patch.object(setup,"command") as run:
            run.side_effect=[json.dumps(config),json.dumps([info])]
            with self.assertRaisesRegex(ValueError,"ownership"):
                setup.configure_backup_node(self.root,"A",self.server,restart=True)
            for dest,suffix in [("/etc/walletd","-config"),("/var/lib/walletd","-data"),(setup.RECOVERY_DIR,"-recovery")]:
                info["Mounts"].append({"Destination":dest,"Name":name+suffix})
            run.side_effect=[json.dumps(config),json.dumps([info])]
            with patch.object(setup,"ask",return_value="NO"), self.assertRaisesRegex(ValueError,"not confirmed"):
                setup.configure_backup_node(self.root,"A",self.server,restart=True)
            self.assertFalse(any(c.args[:2]==("docker","stop") for c in run.call_args_list))
            self.assertEqual(setup.load(path),config)

    def test_failed_registration_never_starts_keygen_or_falls_back_to_local(self):
        unavailable = setup.CLIError("wallet-owner",["backup","register"],'{"error":{"code":"BACKUP_SERVER_UNAVAILABLE"}}')
        self.assertIn("restart-s",str(unavailable))
        self.assertIsNone(setup.backup_file(self.root))
        setup.save(self.root/"S.init.json",{})
        with self.assertRaisesRegex(ValueError,"connecting the backup node"):
            setup.backup_file(self.root)
        setup.remember_backup(self.root,self.server)
        c = Mock(root=self.root)
        c.owner.side_effect=[dict(state="BACKUP_REGISTERED",wallet_id="W1",instance_id="A",server="S",
                                  profile=self.server.profile),RuntimeError("offline")]
        with patch.object(setup,"ask",return_value="yes"), self.assertRaisesRegex(RuntimeError,"offline"):
            setup.create_wallet(c,True,server_file=setup.backup_file(self.root))
        self.assertEqual([a.args[:2] for a in c.owner.call_args_list],[("backup","register")]*2)
        with self.assertRaisesRegex(ValueError,"backup destination"):
            setup.create_wallet(c,True)
        self.assertFalse((self.root/"create-submitted.json").exists())

    def test_remote_choice_is_signed_by_both_nodes_and_reused_after_interruption(self):
        setup.remember_backup(self.root,self.server)
        path = setup.backup_file(self.root)
        remote = setup.BackupServer(self.server.raw,local_copy=False)
        self.assertNotEqual(remote.profile,self.server.profile)
        c = Mock(root=self.root)
        c.owner.side_effect = [dict(state="BACKUP_REGISTERED",wallet_id="W1",instance_id=side,server="S",
                                    profile=remote.profile) for side in "AB"] + [RuntimeError("offline")]
        with patch.object(setup,"ask",side_effect=["typo","n"]), self.assertRaisesRegex(RuntimeError,"offline"):
            setup.create_wallet(c,True,server_file=path)
        for call in c.owner.call_args_list[:2]:
            self.assertEqual(call.args[-2:],("--local-copy","no"))
        self.assertEqual(c.owner.call_args.args[-4:],("--backup-a",remote.profile,"--backup-b",remote.profile))
        with patch.object(setup,"ask",side_effect=AssertionError("must not prompt twice")):
            self.assertEqual(setup.backup_destination(self.root,path,None).profile,remote.profile)
            with self.assertRaisesRegex(ValueError,"original backup destination"):
                setup.backup_destination(self.root,path,"yes")
        self.assertEqual(setup.load(self.root/"backup-location.json"),remote.profile)

    def test_unconfigured_and_legacy_destinations(self):
        with self.assertRaisesRegex(ValueError,"requires S"):
            setup.backup_destination(self.root,None,"no")
        folder = self.root/"registered/S"
        setup.save(folder/"connection.json",self.server.raw)
        setup.save(folder/"sha256.json",self.server.digest)
        with self.assertRaisesRegex(ValueError,"add-backup"):
            setup.backup_destination(self.root,setup.backup_file(self.root),"no")
        self.assertFalse((self.root/"backup-location.json").exists())
        with patch.object(setup,"ask",return_value="yes") as prompt:
            self.assertEqual(setup.backup_destination(self.root,setup.backup_file(self.root),None).profile,self.server.profile)
            prompt.assert_called_once()
        setup.remember_backup(self.root,self.server)
        self.assertEqual(setup.backup_destination(self.root,setup.backup_file(self.root),None).profile,self.server.profile)

    def test_legacy_s_only_request_pauses_before_creating_an_additional_identity(self):
        folder = self.root/"registered/S"
        setup.save(folder/"connection.json",self.server.raw)
        setup.save(folder/"sha256.json",self.server.digest)
        c = Mock(root=self.root,data=self.root/"data")
        c.cli.return_value = {"profiles":["personal"]}
        with patch.object(setup,"check_deployment",return_value="W1"), patch.object(setup,"ask",return_value="no"):
            with self.assertRaisesRegex(ValueError,"add-backup"):
                setup.add_wallet(c,False,"savings")
        c.cli.assert_called_once_with("wallet-cli","profile","list")
        c.owner.assert_not_called()
        self.assertFalse((self.root/"wallets/savings/backup-location.json").exists())

    def test_old_cli_only_retries_interactive_export_passphrase_errors(self):
        target = self.root/"offline.bin"
        c = Mock()
        def failure(code):
            return setup.CLIError("wallet-owner",["recovery-keys","export"],json.dumps({"error":{"code":code}}))
        same = failure("SEPARATE_ARCHIVE_PASSPHRASE_REQUIRED")
        mismatch = failure("ARCHIVE_PASSPHRASE_MISMATCH")
        success = dict(count=2,not_in_archive=0,missing_locally=0,digest="digest")
        with patch.object(setup.sys.stdin,"isatty",return_value=True), patch.object(setup.sys.stderr,"isatty",return_value=True):
            c.owner.side_effect = [same,mismatch,{},success]
            setup.offline_archive(c,target)
            self.assertEqual([a.args[1] for a in c.owner.call_args_list],["export","export","export","check"])
            c.owner.side_effect = [failure("RECOVERY_ARCHIVE_EXISTS")]
            with self.assertRaisesRegex(setup.CLIError,"RECOVERY_ARCHIVE_EXISTS"):
                setup.offline_archive(c,target)
        with patch.object(setup.sys.stdin,"isatty",return_value=False):
            c.owner.side_effect = [same]
            with self.assertRaisesRegex(setup.CLIError,"SEPARATE_ARCHIVE_PASSPHRASE_REQUIRED"):
                setup.offline_archive(c,target)

    def test_archive_is_checked_without_overwriting_an_existing_copy(self):
        c = Mock()
        c.owner.return_value = dict(count=2,not_in_archive=0,missing_locally=0,digest="digest")
        target = self.root/"offline.bin"
        setup.offline_archive(c,target)
        self.assertEqual([a.args[:2] for a in c.owner.call_args_list],
                         [("recovery-keys","export"),("recovery-keys","check")])
        target.write_bytes(b"original")
        c.owner.reset_mock()
        c.owner.return_value["not_in_archive"]=1
        with self.assertRaisesRegex(ValueError,"do not match"):
            setup.offline_archive(c,target)
        c.owner.assert_called_once_with("recovery-keys","check","--archive",target)
        self.assertEqual(target.read_bytes(),b"original")
