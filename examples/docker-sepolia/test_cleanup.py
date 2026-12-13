import contextlib
import hashlib
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

import cleanup


def mount(name, destination):
    return {"Name":name,"Type":"volume","Destination":destination,"Source":"/volume/"+name}


def row(name, *mounts):
    return dict(id=name+"-id",name=name,running=True,auto=False,mounts=list(mounts),image="test")


class FixtureEngine:
    id = "test-engine"
    context = "test"
    endpoint = "unix:///test"
    def __init__(self):
        self.rows = [row("wallet-agent",mount("client","/client"),mount("a-data","/run/a")),
                     row("walletd-a",mount("a-data","/var/lib/walletd"))]
        self.vols = {name:["test-time","local","local","",""] for name in ("a-data","client")}
        self.calls = []

    def containers(self):
        return self.rows

    def volume(self, name):
        return self.vols[name]

    def volumes(self):
        return set(self.vols)

    def call(self, *args):
        self.calls.append(args)
        if args[0]=="stop":
            next(c for c in self.rows if c["id"]==args[1])["running"]=False
        elif args[0]=="rm":
            self.rows=[c for c in self.rows if c["id"]!=args[1]]
        elif args[:2]==("volume","rm"):
            del self.vols[args[2]]
        else:
            raise AssertionError(args)


class CleanupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)/"deployment"
        self.engine = FixtureEngine()
        self.base=["--dir",str(self.dir),"--manual"]
        env = patch.dict(os.environ,{"XDG_DATA_HOME":self.tmp.name+"/data",
                                     "XDG_CONFIG_HOME":self.tmp.name+"/config"})
        env.start()
        self.addCleanup(env.stop)

    def invoke(self, args, answers=(), real=False):
        opts=cleanup.parser().parse_args(args+self.base)
        stream=io.StringIO()
        with contextlib.ExitStack() as stack:
            if not real:
                stack.enter_context(patch.object(cleanup,"Engine",return_value=self.engine))
                stack.enter_context(patch.object(cleanup.shutil,"which",return_value=None))
            stack.enter_context(contextlib.redirect_stdout(stream))
            stack.enter_context(patch.object(cleanup.sys.stdin,"isatty",return_value=True))
            stack.enter_context(patch("builtins.input",side_effect=answers))
            cleanup.clean(opts)
        return stream.getvalue()

    def test_preview_and_role_selection(self):
        out=self.invoke(["purge","--roles","a","--docker-only"])
        self.assertIn("Preview only",out)
        self.assertIn("Review removal plan",out)
        self.assertIn("Erase permanently",out)
        self.assertIn("Node A · Local",out)
        self.assertIn("Keeping shared volume a-data. Still in use by wallet-agent",out)
        self.assertFalse(self.dir.exists())
        self.assertEqual(self.engine.calls,[])
        with self.assertRaisesRegex(ValueError,"Confirmation did not match"):
            self.invoke(["purge","--roles","agent","--docker-only","--apply"],["UNINSTALL agent","NO"])
        self.assertEqual(self.engine.calls,[])

    def test_profiles_check_all_signers_and_only_purge_managed_identity_files(self):
        data = Path(os.environ["XDG_DATA_HOME"])/"agent-wallet"
        managed = data/"profiles/business/agent-wallet"
        outside = Path(self.tmp.name)/"other"/"agent-wallet"
        for folder in (data,managed,outside):
            folder.mkdir(parents=True,mode=0o700)
            for filename in ("identity.json","requests.sqlite","backup"):
                (folder/filename).touch()
        registry = data/"profiles.json"
        cleanup.save(registry, {"version":1, "profiles":[
            {"name":"personal", "source":"primary"},
            {"name":"business", "source":"managed"},
            {"name":"old", "source":"existing","data_home":str(outside.parent),"key_id":"a"*64},
        ]})
        args = ["--host-only","--roles","agent"]
        preview = self.invoke(["purge",*args])
        self.assertIn("Agent Profile business",preview)
        self.assertIn("external profile, original data retained",preview)
        self.assertNotIn(str(outside/"identity.json"),preview)
        self.assertIn(str(managed/"requests.sqlite"),preview)
        self.invoke(["uninstall",*args,"--apply"])
        self.assertTrue(registry.exists())
        with patch.object(cleanup,"signer_stopped",side_effect=[None,None,ValueError("active")]) as guard:
            with self.assertRaisesRegex(ValueError,"active"):
                self.invoke(["purge",*args,"--apply"],["ERASE agent"])
            guard.assert_called_with(outside,"old")
        self.assertTrue((managed/"identity.json").exists())
        self.invoke(["purge",*args,"--apply"],["ERASE agent"])
        self.assertFalse(registry.exists())
        for folder in (data,managed,outside):
            self.assertEqual((folder/"identity.json").exists(),folder==outside)
            self.assertEqual((folder/"requests.sqlite").exists(),folder==outside)
            self.assertTrue((folder/"backup").exists())

    def test_invalid_profile_never_expands_purge_scope(self):
        data = Path(os.environ["XDG_DATA_HOME"])/"agent-wallet"
        cleanup.save(data/"profiles.json", {"version":1, "profiles":[
            {"name":"personal","source":"primary"}, {"name":"../../other","source":"managed"}]})
        with self.assertRaisesRegex(ValueError,"Invalid profile"):
            self.invoke(["purge","--host-only","--roles","agent","--apply"])

    def test_manual_uninstall_purge_and_retry(self):
        args=["--roles","agent","--docker-only","--apply"]
        out=self.invoke(["uninstall",*args],["UNINSTALL agent"])
        self.assertIn("Cleanup complete",out)
        self.assertIn("[1/1]",out)
        self.assertEqual(self.engine.volumes(),{"client","a-data"})
        out=self.invoke(["purge",*args,"--verbose"],["ERASE agent"])
        self.assertIn("Removed agent volume client",out)
        self.assertEqual(self.engine.volumes(),{"a-data"})
        self.assertEqual([c["name"] for c in self.engine.rows],["walletd-a"])
        self.assertIn("No recognized resources",self.invoke(["purge",*args]))

    def test_recreated_volume_and_external_bind_are_preserved(self):
        conf=Path(self.tmp.name)/"config.json"
        conf.write_text("{}")
        self.engine.rows[1]["mounts"].append({"Type":"bind","Destination":"/etc/walletd/config.json","Source":str(conf)})
        self.invoke(["uninstall","--roles","a","--apply"],["UNINSTALL a"])
        self.engine.vols["a-data"][0]="replacement"
        out=self.invoke(["purge","--roles","a","--bind-root",self.tmp.name,"--apply"],["ERASE a"])
        self.assertIn("Could not verify the origin of a-data",out)
        self.assertFalse(conf.exists())
        self.assertIn("a-data",self.engine.volumes())

    def test_owner_purge_preserves_other_files_and_agent(self):
        base=Path(os.environ["XDG_DATA_HOME"])
        owner=base/"wallet-owner"
        owner.mkdir(parents=True)
        (owner/"owner.sqlite").write_text("test fixture")
        (owner/"exported-backup").touch()
        agent=base/"agent-wallet"
        agent.mkdir()
        (agent/"identity.json").touch()
        self.invoke(["purge","--host-only","--roles","owner","--apply"],["ERASE owner"])
        self.assertFalse((owner/"owner.sqlite").exists())
        self.assertTrue((owner/"exported-backup").exists())
        self.assertTrue((agent/"identity.json").exists())

    def test_owner_purge_only_includes_verified_additions(self):
        self.base = ["--dir",str(self.dir)]
        cleanup.save(self.dir/"cleanup-clients.json", {"config":os.environ["XDG_CONFIG_HOME"],
                                                      "data":os.environ["XDG_DATA_HOME"]})
        parent = self.dir/"wallets"
        request = dict(version=1, profile="trading", request_id="a"*32, mpc=True, wallet_id="W2")
        folder = parent/"trading"
        cleanup.save(folder/"request.json",request)
        cleanup.save(folder/"backup-location.json","a"*64)
        cleanup.save(folder/"policy.json",{})
        cleanup.save(folder/"installed.json",{})
        cleanup.save(folder/"manual-backup.json",{})
        cleanup.save(parent/"savings/request.json",dict(request,profile="savings",mpc=False,wallet_id=None))
        cleanup.save(parent/"savings/local-backup-input.json",2)
        cleanup.save(parent/"other/request.json",request)
        cleanup.save(parent/"other/wallet.json",{})
        cleanup.save(parent/"unmanaged/policy.json",{})
        external = Path(self.tmp.name)/"external"
        cleanup.save(external/"request.json",dict(request,profile="external"))
        cleanup.save(external/"wallet.json",{})
        (parent/"external").symlink_to(external, target_is_directory=True)
        (folder/"manifest.b64").symlink_to(external/"wallet.json")
        args = ["--host-only","--roles","owner"]
        preview = self.invoke(["list",*args])
        self.assertIn("wallets/trading/policy.json", preview)
        self.assertIn("wallets/savings/local-backup-input.json", preview)
        self.assertNotIn("wallets/other/wallet.json",preview)
        self.assertNotIn("wallets/trading/policy.json", self.invoke(["list","--host-only","--roles","agent"]))
        self.invoke(["uninstall",*args,"--apply"])
        self.assertTrue((folder/"installed.json").exists())
        self.invoke(["purge",*args,"--apply"],["ERASE owner"])
        for relative in ("trading/request.json","trading/policy.json","trading/installed.json","trading/backup-location.json",
                         "savings/request.json","savings/local-backup-input.json"):
            self.assertFalse((parent/relative).exists(),relative)
        for relative in ("trading/manual-backup.json","trading/manifest.b64","external/wallet.json",
                         "other/request.json","other/wallet.json","unmanaged/policy.json"):
            self.assertTrue((parent/relative).exists(),relative)

    def test_unknown_wizard_directory_does_not_select_legacy_nodes(self):
        self.base=["--dir",str(self.dir)]
        self.engine.call=lambda *args: "" if args[:2]==("network","ls") else self.fail(args)
        result=self.invoke(["purge","--roles","a","--docker-only"])
        self.assertIn("No recognized resources",result)
        self.assertNotIn("walletd-a",result)
        self.assertFalse(self.dir.exists())

    def test_owner_purge_only_removes_registrations_that_match_the_deployment(self):
        self.base = ["--dir", str(self.dir)]
        config = Path(os.environ["XDG_CONFIG_HOME"])
        registrations = config / "wallet-owner"
        registrations.mkdir(parents=True)
        self.dir.mkdir(mode=0o700)
        cleanup.save(self.dir / "cleanup-clients.json", {"config": str(config), "data": os.environ["XDG_DATA_HOME"]})
        args = ["purge", "--host-only", "--roles", "owner"]
        for side, role in (("A", "local"), ("B", "policy")):
            folder = self.dir / "registered" / side
            pin = {"environment": "sepolia", "role": role, "instance_id": side, "device_id": side + "-fixture"}
            cleanup.save(folder / "pin.json", pin)
            (folder / "ca.pem").write_text("deployment CA")
            data = (folder / "pin.json").read_bytes()
            registration = registrations / (side + ".json")
            record = {"pin": pin, "fingerprint": hashlib.sha256(data).hexdigest(), "ca": "deployment CA",
                      "endpoint": "https://node.example/"}
            cleanup.save(registration, record)
            digest = hashlib.sha256(registration.read_bytes()).hexdigest()
            receipt = folder / "registration-sha256.json"
            self.assertNotIn(str(registration), self.invoke(args))
            cleanup.save(receipt, digest)
            self.assertNotIn(str(registration), self.invoke(args))
            st = registration.stat()
            file_id = {"device": str(st.st_dev), "inode": str(st.st_ino), "ctime_ns": str(st.st_ctime_ns)}
            cleanup.save(receipt, {"sha256": digest, "file": file_id}, replace=True)
            if side == "B":
                opts = cleanup.parser().parse_args(args + self.base)
                items, _ = cleanup.local_items(opts, ["owner"], True, [])
                approved = next(item for item in items if item.target == str(registration))
                registration.write_text(json.dumps({**record, "endpoint": "https://another.example/"}))
                with self.assertRaisesRegex(ValueError, "file has changed"):
                    cleanup.execute(approved, None)
                self.assertNotIn(str(registration), self.invoke(args))
                # An independent registration at the same path can have exactly the original bytes.
                cleanup.save(registration, record, replace=True)
                self.assertEqual(hashlib.sha256(registration.read_bytes()).hexdigest(), digest)
                self.assertNotEqual(registration.stat().st_ino, st.st_ino)
                self.assertNotIn(str(registration), self.invoke(args))
        other = registrations / "personal.json"
        other.touch()

        self.assertIn(str(registrations / "A.json"), self.invoke(args))
        self.assertTrue((registrations / "A.json").exists())
        self.invoke([*args, "--apply"], ["ERASE owner"])
        self.assertFalse((registrations / "A.json").exists())
        self.assertTrue((registrations / "B.json").is_file())
        self.assertTrue(other.is_file())

    def test_wizard_can_identify_its_detached_labelled_volume(self):
        self.base=["--dir",str(self.dir)]
        name=cleanup.resource_name(self.dir.resolve())
        volumes=[name+"-a-data",name+"-a-recovery"]
        for vol in volumes:
            self.engine.vols[vol]=["stamp","local","local",name,"A"]
        self.engine.vols[name+"-b-recovery"]=["stamp","local","local",name,"B"]
        self.engine.call=lambda *args: "" if args[:2]==("network","ls") else self.fail(args)
        result=self.invoke(["purge","--roles","a","--docker-only"])
        for vol in volumes:
            self.assertIn("Remove  volume  "+vol,result)
        self.assertNotIn(name+"-b-recovery",result)
        preview=self.invoke(["uninstall","--roles","a","--docker-only"])
        self.assertIn("Keep  volume  "+name+"-a-recovery",preview)
        self.assertNotIn("walletd-a",result)

    def test_backup_is_independent_of_wallet_nodes_and_owner_archives(self):
        self.dir=self.dir.resolve()
        self.base=["--dir",str(self.dir)]
        name=cleanup.resource_name(self.dir)
        for role in ("a","b","s"):
            self.engine.vols[name+"-"+role+"-recovery"]=["stamp","local","local",name,role.upper()]
        self.engine.vols[name+"-s-data"]=["stamp","local","local",name,"S"]
        def network(*args):
            if args[:2]==("network","ls"):
                return name
            if args[:2]==("network","inspect"):
                return "id\t"+name+"\t{}"
            self.fail(args)
        self.engine.call=network
        cleanup.save(self.dir/"S/init.json",{})
        cleanup.save(self.dir/"S/connection.json",{})
        cleanup.save(self.dir/"cleanup-clients.json", {"config":os.environ["XDG_CONFIG_HOME"],
                                                      "data":os.environ["XDG_DATA_HOME"]})
        for file in ("S.init.json","registered/S/connection.json","registered/S/sha256.json","registered/S/profiles.json","backup-location.json"):
            cleanup.save(self.dir/file,{})
        cleanup.save(self.dir/"offline.bin",b"offline")
        ab=self.invoke(["purge","--roles","a","b"])
        self.assertNotIn(name+"-s-",ab)
        self.assertNotIn("Remove  network",ab)
        self.assertNotIn("S/connection.json",ab)
        preview=self.invoke(["uninstall","--roles","s"])
        self.assertIn("Keep  volume  "+name+"-s-recovery",preview)
        server=self.invoke(["purge","--roles","s"])
        self.assertIn("Remove  volume  "+name+"-s-recovery",server)
        self.assertIn(str(self.dir/"S/init.json"),server)
        self.assertNotIn(name+"-a-recovery",server)
        self.assertNotIn("registered/S",server)
        self.assertNotIn("offline.bin",server)
        owner=self.invoke(["purge","--roles","owner","--host-only","--apply"],["ERASE owner"])
        self.assertIn("registered/S/connection.json",owner)
        self.assertIn("registered/S/profiles.json",owner)
        self.assertTrue((self.dir/"S/connection.json").exists())
        self.assertTrue((self.dir/"offline.bin").exists())
        self.assertFalse((self.dir/"backup-location.json").exists())

    def test_agent_uninstall_only_removes_its_own_launcher_and_link(self):
        self.dir = self.dir.resolve()
        self.base = ["--dir",str(self.dir)]
        script = self.dir/"clients/wallet-cli"
        script.parent.mkdir(parents=True)
        script.write_bytes(b"launcher")
        data = self.dir/"data"
        (self.dir/"cleanup-clients.json").write_text(json.dumps({
            "data":str(data),"config":str(self.dir/"config"),
            "launcher_sha256":hashlib.sha256(script.read_bytes()).hexdigest(),
        }))
        with patch.dict(os.environ,{"HOME":self.tmp.name}):
            link = cleanup.agent_link()
            link.parent.mkdir(parents=True)
            link.symlink_to(script)
            args = ["uninstall","--host-only","--roles","agent"]
            self.assertIn(str(link),self.invoke(args))
            self.assertTrue(link.is_symlink())
            self.assertNotIn(str(link),self.invoke(["uninstall","--host-only","--roles","owner"]))
            self.invoke([*args,"--apply"],["UNINSTALL agent"])
            self.assertFalse(link.is_symlink())
            self.assertFalse(script.exists())
            script.write_bytes(b"launcher")
            link.symlink_to(self.dir/"other-wallet")
            self.invoke([*args,"--apply"],["UNINSTALL agent"])
            self.assertTrue(link.is_symlink())
            self.assertFalse(script.exists())

    @unittest.skipUnless(shutil.which("npm"),"npm unavailable")
    def test_wizard_uninstalls_one_package_offline(self):
        prefix=self.dir/"clients"
        prefix.mkdir(parents=True)
        (prefix/"source-revision.json").write_text('"fixture"')
        cache=str(self.dir/"test-npm-cache")
        with patch.dict(os.environ,{"npm_config_cache":cache}):
            artifacts=[]
            for package in ("wallet-owner","wallet-cli"):
                folder=self.dir/(package+"-source")
                folder.mkdir()
                (folder/"package.json").write_text(json.dumps({"name":package,"version":"1.0.0"}))
                archive=subprocess.check_output(["npm","pack","--offline","--silent"],cwd=folder,text=True).strip()
                artifacts.append(str(folder/archive))
            subprocess.run(["npm","install","--prefix",str(prefix),"--offline","--ignore-scripts","--no-audit","--no-fund",*artifacts],
                           check=True,capture_output=True)
            self.base=["--dir",str(self.dir)]
            self.invoke(["uninstall","--host-only","--roles","owner","--apply"],["UNINSTALL owner"])
            self.assertFalse((prefix/"node_modules/wallet-owner").exists())
            self.assertTrue((prefix/"node_modules/wallet-cli/package.json").exists())

    @unittest.skipUnless(os.environ.get("WALLET_CLEANUP_DOCKER_TEST")=="1","optional local Docker fixture")
    def test_real_docker_keeps_node_and_shared_volume(self):
        engine=cleanup.Engine()
        prefix="wallet-cleanup-test-"+uuid.uuid4().hex[:12]
        a,client=prefix+"-a",prefix+"-agent"
        vol_a,vol_client=prefix+"-a-data",prefix+"-client"
        image="node:24-bookworm-slim"
        with contextlib.ExitStack() as resources:
            def discard(*args):
                try:
                    engine.call(*args)
                except subprocess.CalledProcessError:
                    pass
            for vol in (vol_a,vol_client):
                engine.call("volume","create",vol)
                resources.callback(lambda name=vol: discard("volume","rm",name) if name in engine.volumes() else None)
            for name, mounts in ((a,[vol_a+":/var/lib/walletd"]),
                                 (client,[vol_a+":/run/walletd-a",vol_client+":/client"])):
                args=["run","--pull","never","-d","--network","none","--name",name]
                for spec in mounts:
                    args+=["-v",spec]
                cid=engine.call(*args,image,"sleep","120")
                resources.callback(lambda c=cid: discard("rm","-f",c) if any(r["id"]==c for r in engine.containers()) else None)
            args=["--docker-only","--roles","agent","--container","agent="+client,"--container","a="+a,"--apply"]
            self.invoke(["uninstall",*args],["UNINSTALL agent"],real=True)
            self.assertIn(vol_client,engine.volumes())
            self.invoke(["purge",*args],["ERASE agent"],real=True)
            self.assertNotIn(vol_client,engine.volumes())
            self.assertIn(vol_a,engine.volumes())
            self.assertTrue(any(c["name"]==a and c["running"] for c in engine.containers()))


if __name__=="__main__":
    unittest.main()
