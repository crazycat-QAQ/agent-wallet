#!/usr/bin/env python3
"""Preview, uninstall or erase selected roles in a local Sepolia test deployment."""
import argparse
from dataclasses import dataclass
import fcntl
import hashlib
from itertools import chain, groupby
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from typing import Optional

from setup import RECOVERY_DIR, agent_link, fingerprint, read_addition, resource_name, save, xdg_paths
from terminal import field, heading

NODE_ROLES = ("a", "b", "s")
ROLES = ("agent", *NODE_ROLES, "owner")
PACKAGES = {"agent": "wallet-cli", "owner": "wallet-owner"}
PROGRAMS = {"npm package", "launcher", "command link"}
UNINSTALLABLE = PROGRAMS | {"container"}
DEFAULT_DIR = Path.home() / ".local/share/agent-wallet-sepolia-setup"
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")


def run(*args):
    return subprocess.check_output(args, text=True, stdin=subprocess.DEVNULL).rstrip("\r\n")


def read(path):
    return json.loads(path.read_text())


def under(path, parent):
    return path == parent or parent in path.parents


def overlap(p, q):
    return under(p, q) or under(q, p)


def hostpath(source):
    # Docker Desktop can return the VM spelling of a macOS bind mount.
    if sys.platform == "darwin" and source.startswith("/host_mnt/"):
        source = source[len("/host_mnt"):]
    return Path(source).resolve()


class Engine:
    def __init__(self):
        self.context = run("docker", "context", "show")
        endpoint = run("docker", "context", "inspect", self.context, "--format", "{{.Endpoints.docker.Host}}")
        if not os.environ.get("DOCKER_CONTEXT"):
            endpoint = os.environ.get("DOCKER_HOST") or endpoint
        if not endpoint.startswith("unix:///"):
            raise ValueError("Docker points to a remote engine. Select local Docker on the node host or use --host-only for local clients.")
        self.endpoint = endpoint
        self.id = self.call("info", "--format", "{{.ID}}")
        if not self.id:
            raise ValueError("Could not verify the local Docker engine ID.")

    def call(self, *args):
        # Pin every command to the endpoint inspected above.
        env = dict(os.environ)
        for key in ("DOCKER_CONTEXT","DOCKER_HOST","DOCKER_TLS_VERIFY","DOCKER_CERT_PATH"):
            env.pop(key,None)
        return subprocess.check_output(["docker","--host",self.endpoint,*args],text=True,
                                       env=env,stdin=subprocess.DEVNULL).rstrip("\r\n")

    def containers(self):
        ids = self.call("ps", "-aq", "--no-trunc").split()
        if not ids:
            return []
        fmt = ('{{.Id}}\t{{.Name}}\t{{.State.Running}}\t{{.HostConfig.AutoRemove}}'
               '\t{{json .Mounts}}\t{{index .Config.Labels "walletd.sepolia.deployment"}}'
               '\t{{index .Config.Labels "walletd.sepolia.role"}}')
        rows = []
        for line in self.call("container", "inspect", "--format", fmt, *ids).splitlines():
            cid, name, running, auto, mounts, deployment, role = line.split("\t")
            rows.append(dict(id=cid, name=name.lstrip("/"), running=running=="true",
                             auto=auto=="true", mounts=json.loads(mounts), deployment=deployment, role=role))
        return rows

    def volumes(self):
        return set(self.call("volume", "ls", "-q").splitlines())

    def volume(self, name):
        # Driver options can point a volume at external storage. Do not print their values.
        fmt = ('{{.CreatedAt}}\t{{.Driver}}\t{{if .Options}}external{{else}}local{{end}}'
               '\t{{index .Labels "walletd.sepolia.deployment"}}\t{{index .Labels "walletd.sepolia.role"}}')
        return self.call("volume", "inspect", "--format", fmt, name).split("\t")


@dataclass(frozen=True)
class Item:
    role: str
    kind: str
    target: str
    stamp: tuple = ()
    registration_ctime_ns: Optional[int] = None


def container_names(opts, wizard):
    prefix = resource_name(opts.dir)
    names = {role: (prefix if wizard else "walletd")+"-"+role for role in NODE_ROLES}
    if not wizard:
        names["agent"] = "wallet-agent"
    for value in opts.container:
        role, sep, name = value.partition("=")
        if not sep or role not in (*NODE_ROLES,"agent") or not NAME.fullmatch(name):
            raise ValueError("Use --container a=NAME, b=NAME, s=NAME or agent=NAME.")
        names[role] = name
    if len(set(names.values())) != len(names):
        raise ValueError("A container cannot belong to two roles.")
    return names


def inventory_docker(engine, containers, names, roles, root, wizard, saved):
    by_name = {c["name"]:c for c in containers}
    selected = set()
    items, notes, candidates = [], [], {}
    volumes = engine.volumes()
    prefix = resource_name(root)
    for role in roles:
        name = names.get(role)
        if not name:
            continue
        c = by_name.get(name)
        owned = ("/client",) if role == "agent" else ("/var/lib/walletd", "/etc/walletd")
        if c:
            if c.get("deployment") not in (None,"","<no value>","<nil>") and (
                not wizard or c["deployment"] != prefix or c.get("role") != role.upper()
            ):
                notes.append(f"Keeping container {name}. It belongs to another deployment or role.")
                continue
            if not any(m["Destination"] == owned[0] for m in c["mounts"]):
                notes.append(f"Skipping {name}. Its mounts do not match role {role}.")
                continue
            selected.add(c["id"])
            items.append(Item(role,"container",name,(c["id"],c["running"],c["auto"])))
            for m in c["mounts"]:
                if m["Type"] == "volume" and m["Destination"] in owned:
                    candidates[m["Name"]] = (role,name,True)
                else:
                    notes.append(f"{name} mounts {m.get('Name') or m['Source']} at {m['Destination']}")
            if c["auto"] and any(re.fullmatch("[a-f0-9]{64}", m.get("Name","")) for m in c["mounts"]):
                raise ValueError(f"Docker may delete anonymous volumes when {name} stops. Migrate them first.")
        for vol, record in saved.items():
            if record["role"] == role and record["container"] == name and vol in volumes:
                candidates.setdefault(vol,(role,name,False))
        if wizard and role in NODE_ROLES:
            for vol in (name+"-data",name+"-config",name+"-recovery"):
                if vol in volumes:
                    candidates.setdefault(vol,(role,name,False))
    records = {}
    for vol,(role,name,live) in sorted(candidates.items()):
        meta = engine.volume(vol)
        # Never promote an Agent mount of A's data into an Agent-owned volume.
        owners = {m["Destination"] for c in containers for m in c["mounts"]
                  if m.get("Name") == vol}
        if role == "agent" and (owners.intersection({"/var/lib/walletd", RECOVERY_DIR}) or
                                any(vol == names.get(side,"")+suffix for side in NODE_ROLES
                                    for suffix in ("-data","-recovery"))):
            notes.append(f"Keeping node data volume {vol}.")
            continue
        deployment, label_role = meta[-2:]
        if deployment not in ("","<no value>","<nil>") and (
            not wizard or deployment != prefix or label_role != role.upper()
        ):
            notes.append(f"Keeping volume {vol}. It belongs to another deployment or role.")
            continue
        previous = saved.get(vol,{})
        if not live and not (previous.get("stamp") == meta and previous.get("container") == name
                             or meta[-2:] == [prefix,role.upper()]):
            notes.append(f"Could not verify the origin of {vol}. Keeping it.")
            continue
        if meta[1:3] != ["local","local"]:
            notes.append(f"Keeping volume {vol} because it uses an external driver or a custom mount.")
            continue
        records[vol] = dict(role=role,container=name,stamp=meta)
        users = [c["name"] for c in containers if c["id"] not in selected and
                 any(m.get("Name")==vol for m in c["mounts"])]
        if users:
            notes.append(f"Keeping shared volume {vol}. Still in use by {', '.join(users)}.")
        else:
            items.append(Item(role,"volume",vol,tuple(meta)))
    if wizard and any(role in NODE_ROLES for role in roles):
        if prefix in engine.call("network","ls","--format","{{.Name}}").splitlines():
            fmt = '{{.Id}}\t{{index .Labels "walletd.sepolia.deployment"}}\t{{json .Containers}}'
            nid,label,attached = engine.call("network","inspect","--format",fmt,prefix).split("\t")
            other_node = any(side not in roles and (
                names[side] in by_name or names[side]+"-data" in volumes or (root/side.upper()/"deployment.json").exists()
            ) for side in NODE_ROLES)
            if label==prefix and not other_node and not set(json.loads(attached) or {})-selected:
                items.append(Item("nodes","network",prefix,(nid,)))
            else:
                notes.append(f"Keeping shared or unregistered network {prefix}.")
    binds = [hostpath(m["Source"]) for c in containers for m in c["mounts"] if m["Type"]=="bind"]
    return items, notes, records, binds


def bind_files(opts, containers, names, roles, selected, previous):
    # The agent container mounts checkout paths. Import only these specific
    # node configuration file destinations, never a directory or a code mount.
    records = {}
    for c in containers:
        for role in NODE_ROLES:
            if role not in roles or c["name"]!=names.get(role) or c["id"] not in selected:
                continue
            for m in c["mounts"]:
                if m["Type"]!="bind" or m["Destination"] not in (
                    "/etc/walletd/config.json","/var/lib/walletd/tls/cert.pem","/var/lib/walletd/tls/key.pem"
                ):
                    continue
                path = hostpath(m["Source"])
                if path.is_file():
                    st = path.stat()
                    records[str(path)] = dict(role=role,container=c["name"],stamp=[st.st_dev,st.st_ino])
    items, notes = [], []
    if opts.bind_root:
        for raw,record in {**previous,**records}.items():
            role = record["role"]
            path = Path(raw)
            if role not in roles or names.get(role)!=record["container"] or not under(path,opts.bind_root):
                continue
            if path.resolve()!=path or not path.is_file() or under(path,Path(__file__).resolve().parents[2]):
                continue
            st = path.stat()
            if st.st_nlink!=1 or st.st_uid!=os.getuid() or [st.st_dev,st.st_ino]!=record["stamp"]:
                notes.append(f"Keeping modified or shared file {path}.")
                continue
            if any(c["id"] not in selected and any(m["Type"]=="bind" and overlap(path,hostpath(m["Source"]))
                   for m in c["mounts"]) for c in containers):
                notes.append(f"Keeping file {path} because another container uses it.")
                continue
            items.append(Item(role,"node mount file",raw,(raw,st.st_dev,st.st_ino)))
    return items, notes, records


def wizard_owner_registrations(root, config):
    for side, role in (("A", "local"), ("B", "policy")):
        folder = root / "registered" / side
        pin, ca = folder / "pin.json", folder / "ca.pem"
        registration = config / "wallet-owner" / (side + ".json")
        receipt = folder / "registration-sha256.json"
        files = ((root, pin), (root, ca), (root, receipt), (config, registration))
        if any(not p.is_file() or p.resolve() != base.resolve() / p.relative_to(base) for base, p in files):
            continue
        try:
            raw = pin.read_bytes()
            with registration.open("rb") as f:
                contents = f.read()
                st = os.fstat(f.fileno())
            file_id = {"device": str(st.st_dev), "inode": str(st.st_ino), "ctime_ns": str(st.st_ctime_ns)}
            identity, record = json.loads(raw), json.loads(contents)
            if (isinstance(identity, dict) and isinstance(record, dict)
                    and identity.get("environment") == "sepolia" and identity.get("instance_id") == side
                    and identity.get("role") == role and record.get("pin") == identity
                    and read(receipt) == {"sha256": hashlib.sha256(contents).hexdigest(), "file": file_id}
                    and record.get("fingerprint") == hashlib.sha256(raw).hexdigest()
                    and record.get("ca") == ca.read_bytes().decode("utf-8")):
                yield registration, st
        except (ValueError, OSError):
            continue


def agent_profiles(data):
    """Only directories created under this data root can expand the purge scope."""
    registry = data/"profiles.json"
    if registry.is_symlink() or (data/"profiles.json.pending").exists():
        raise ValueError("Profile registration is in progress or the registry path is invalid. Check before retrying.")
    if not registry.exists():
        return []
    st = registry.stat()
    if (not registry.is_file() or st.st_uid != os.getuid() or st.st_nlink != 1 or
            st.st_mode & 0o077 or st.st_size > 65536 or data.is_symlink()):
        raise ValueError("Could not safely read the profile registry.")
    doc = read(registry)
    rows = doc.get("profiles") if isinstance(doc,dict) and doc.get("version")==1 else None
    if not isinstance(rows,list) or not rows:
        raise ValueError("Invalid profile registry.")
    result = {}
    for row in rows:
        name = row.get("name") if isinstance(row,dict) else None
        if not isinstance(name,str) or not re.fullmatch("[a-z0-9][a-z0-9_-]{0,47}",name) or name in result:
            raise ValueError("Invalid profile name.")
        source = row.get("source")
        if source=="primary" and not result and "data_home" not in row:
            folder = data
        elif source=="managed" and result and "data_home" not in row:
            folder = data/"profiles"/name/"agent-wallet"
        elif source=="existing" and result and isinstance(row.get("data_home"),str) and Path(row["data_home"]).is_absolute():
            folder = Path(row["data_home"])/"agent-wallet"
        else:
            raise ValueError("Invalid profile data directory.")
        result[name] = (source, folder)
    return [(name, *entry) for name,entry in result.items()]


def additional_wallet_files(root):
    """An addition may have stopped at any step. Only its request identifies the directory."""
    parent = root/"wallets"
    if parent.is_symlink() or not parent.is_dir():
        return
    for folder in sorted(parent.iterdir()):
        if folder.is_symlink() or not folder.is_dir():
            continue
        marker = folder/"request.json"
        try:
            st = marker.lstat()
            if st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077 or st.st_size > 4096:
                continue
            read_addition(folder)
        except (OSError, ValueError):
            continue
        # Leave the marker until last so a partially completed purge can be resumed.
        for file in ("create-submitted.json","local-backup-input.json","backup-location.json","wallet.json","agent-key.json",
                     "policy.json","manifest.b64","application.json","install-attempt.json","installed.json",
                     "request.json"):
            yield folder/file


def known_files(role, root, wizard, xdg, profiles):
    if role in ("owner","agent"):
        app = "wallet-owner" if role=="owner" else "agent-wallet"
        data = xdg["data"]/app
        db = "owner.sqlite" if role=="owner" else "requests.sqlite"
        for suffix in ("","-wal","-shm","-journal"):
            yield data/(db+suffix)
        if role=="agent":
            yield data/"identity.json"
            yield xdg["config"]/app/"config.json"
            for _, source, folder in profiles:
                if source=="managed":
                    yield folder/"identity.json"
                    for suffix in ("","-wal","-shm","-journal"):
                        yield folder/(db+suffix)
            if profiles:
                yield data/"profiles.json"
    if not wizard:
        return
    if role in NODE_ROLES:
        for file in ("config.json","deployment.json","connection.json","tls/cert.pem","tls/key.pem","tls/ca.pem"):
            yield root/role.upper()/file
        if role=="s":
            yield root/"S/init.json"
    if role=="owner":
        for file in ("A.init.json","B.init.json","S.init.json","W1.policy.json","W1.manifest.b64","wallet.json",
                     "create-submitted.json","local-backup-input.json","application.json","installed.json",
                     "backup-location.json","registered/S/connection.json","registered/S/sha256.json","registered/S/profiles.json",
                     "install-attempt.json","registered/A/pin.json","registered/A/ca.pem",
                     "registered/B/pin.json","registered/B/ca.pem",
                     "registered/A/registration-sha256.json","registered/B/registration-sha256.json"):
            yield root/file
        yield from additional_wallet_files(root)
    if role=="agent":
        for file in ("cert.pem","key.pem"):
            yield root/"client-tls"/file


def launcher_items(root, binds, notes):
    record = root / "cleanup-clients.json"
    script = root / "clients/wallet-cli"
    link = agent_link()
    if not record.is_file() or record.is_symlink():
        return []
    digest = read(record).get("launcher_sha256")
    if not digest:
        return []
    if any(overlap(script, p) for p in binds):
        notes.append(f"Keeping launcher {script} because a container mounts it.")
        return []
    items = []
    if script.exists() or script.is_symlink():
        st = script.lstat()
        if (script.resolve() != script or not script.is_file() or st.st_uid != os.getuid()
                or st.st_nlink != 1 or fingerprint(script.read_bytes()) != digest):
            notes.append(f"The launcher has changed. Keeping {script} and its link.")
            return []
        items.append(Item("agent", "launcher", str(script), (str(script),st.st_dev,st.st_ino), st.st_ctime_ns))
    if link.is_symlink() and os.readlink(link) == str(script):
        st = link.lstat()
        if st.st_uid == os.getuid():
            items.insert(0, Item("agent", "command link", str(link), (str(script),st.st_dev,st.st_ino,st.st_ctime_ns)))
    return items


def local_items(opts, roles, wizard, binds):
    items, notes = [], []
    xdg = xdg_paths(opts.dir,wizard)
    wizard_prefix = opts.dir/"clients"
    for role in roles:
        if opts.docker_only or (wizard and role in PACKAGES and not (
            (opts.dir/"cleanup-clients.json").is_file() or (opts.dir/"env.sh").is_file() or (wizard_prefix/"source-revision.json").is_file()
        )):
            continue
        if role in PACKAGES:
            package = PACKAGES[role]
            prefixes = []
            if wizard:
                prefixes.append(("prefix",opts.dir/"clients"))
            if opts.npm_prefix:
                prefixes.append(("prefix",opts.npm_prefix))
            npm = shutil.which("npm")
            if npm and not wizard:
                global_root = Path(run(npm,"root","-g"))
                prefixes.append(("global",global_root.parent.parent))
            found = shutil.which(package)
            if found:
                notes.append(f"{role.title()} command on PATH\n    {found}")
            for mode, prefix in dict.fromkeys(prefixes):
                folder = (global_root if mode=="global" else prefix/"node_modules")/package
                manifest = folder/"package.json"
                if manifest.is_file() and not folder.is_symlink() and read(manifest).get("name")==package:
                    if any(overlap(folder.resolve(),p) for p in binds) or under(folder.resolve(),Path(__file__).resolve().parents[2]):
                        notes.append(f"Keeping {folder} because it is inside the source tree or mounted by a container.")
                    else:
                        items.append(Item(role,"npm package",str(folder),(mode,str(prefix),package)))
            app = "wallet-owner" if role=="owner" else "agent-wallet"
            for base in set(xdg.values()):
                if (base/app).is_dir():
                    notes.append(f"{role.title()} local directory (other deployments may share it)\n    {base/app}")
        if wizard and role == "agent":
            items.extend(launcher_items(opts.dir, binds, notes))
        registrations = dict(wizard_owner_registrations(opts.dir, xdg["config"])) if wizard and role == "owner" else {}
        profiles = agent_profiles(xdg["data"]/"agent-wallet") if role=="agent" else []
        for name, source, folder in profiles:
            scope = "external profile, original data retained" if source=="existing" else "this deployment"
            notes.append(f"Agent Profile {name} · {scope}\n    {folder}")
        for path in chain(registrations, known_files(role,opts.dir,wizard,xdg,profiles)):
            anchors = [p for p in (opts.dir,*xdg.values()) if under(path,p)]
            base = max(anchors,key=lambda p:len(p.parts))
            if path.resolve() != base.resolve()/path.relative_to(base):
                notes.append(f"Keeping path {path} because it resolves through a symbolic link.")
                continue
            if not path.is_file() or path.is_symlink():
                continue
            resolved = path.resolve()
            if any(overlap(resolved,p) for p in binds) or under(resolved,Path(__file__).resolve().parents[2]):
                notes.append(f"Keeping mounted or source file {path}.")
                continue
            st = registrations.get(path) or path.lstat()
            if st.st_uid != os.getuid() or st.st_nlink != 1:
                notes.append(f"Keeping shared file or file owned by another user at {path}.")
                continue
            registration_ctime = st.st_ctime_ns if path in registrations or path.name in ("profiles.json","request.json") else None
            items.append(Item(role,"file",str(path),(str(resolved),st.st_dev,st.st_ino),registration_ctime))
    return items, notes


def signer_stopped(data, profile=None):
    path = data/"sign.sock"
    if len(os.fsencode(str(data))) >= 80:
        key = hashlib.sha256(os.fsencode(str(data))).hexdigest()[:24]
        path = Path("/tmp")/f"wallet-cli-{os.getuid()}-{key}"/"sign.sock"
    if not path.exists():
        return
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(1)
        try:
            conn.connect(str(path))
        except (ConnectionRefusedError, FileNotFoundError):
            return
    flag = f" --profile {profile}" if profile else ""
    raise ValueError(f"An Agent signing session is still running at {path}. Run wallet-cli{flag} agent lock in the same XDG environment and retry.")


def execute(item, engine):
    if item.kind=="container":
        cid,running,auto = item.stamp
        if running:
            engine.call("stop",cid)
        if not (running and auto):
            engine.call("rm",cid)
    elif item.kind=="volume":
        if tuple(engine.volume(item.target)) != item.stamp:
            raise ValueError(f"The volume has changed. Preview {item.target} again.")
        engine.call("volume","rm",item.target)
    elif item.kind=="network":
        engine.call("network","rm",item.stamp[0])
    elif item.kind=="npm package":
        mode,prefix,package = item.stamp
        args = ["npm","uninstall","--ignore-scripts","--offline","--no-audit","--no-fund","--prefix",prefix]
        if mode=="global":
            args.append("--global")
        run(*args,package)
        if Path(item.target).exists():
            raise ValueError(f"The npm package still exists. Check how {item.target} was installed.")
    elif item.kind=="command link":
        p = Path(item.target)
        st = p.lstat()
        if not p.is_symlink() or (os.readlink(p),st.st_dev,st.st_ino,st.st_ctime_ns) != item.stamp:
            raise ValueError(f"The command link has changed. Preview {p} again.")
        p.unlink()
    elif item.kind in ("file","node mount file","launcher"):
        p = Path(item.target)
        st = p.lstat()
        if (p.is_symlink() or (str(p.resolve()),st.st_dev,st.st_ino)!=item.stamp
                or (item.registration_ctime_ns is not None and st.st_ctime_ns != item.registration_ctime_ns)):
            raise ValueError(f"The file has changed. Preview {p} again.")
        p.unlink()
    else:
        raise ValueError("Unknown resource type.")


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["list","uninstall","purge"],nargs="?",default="list",
                   help="List resources, uninstall programs and containers, or purge identified data. The default is list.")
    p.add_argument("--roles",choices=ROLES,nargs="+",help="Select one or more roles on this machine.")
    p.add_argument("--dir",type=Path,help="Wizard deployment directory. For manual installations this stores the uninstall records.")
    p.add_argument("--manual",action="store_true",help="Use container names for a manual installation.")
    p.add_argument("--container",action="append",default=[],metavar="ROLE=NAME",help="Set a custom container name. Repeat for each role.")
    p.add_argument("--npm-prefix",type=Path,help="Dedicated npm prefix for packages installed manually.")
    p.add_argument("--bind-root",type=Path,help="Also erase verified node configuration and TLS files mounted from this dedicated directory.")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--docker-only",action="store_true",help="Only process local Docker containers, volumes and networks.")
    group.add_argument("--host-only",action="store_true",help="Only process local Owner and Agent clients without connecting to Docker.")
    p.add_argument("--apply",action="store_true",help="Apply the plan after interactive confirmation.")
    p.add_argument("--verbose",action="store_true",help="Repeat each full path as it is removed, in addition to the complete preview.")
    return p


def confirm(message, phrase):
    if input(f"\n{message}\nType {phrase} > ") != phrase:
        raise ValueError("Confirmation did not match. Cancelled.")


def display_plan(items, targets, action, root, verbose):
    labels = {"a":"Node A · Local", "b":"Node B · Policy", "s":"Node S · Backup",
              "agent":"Agent CLI", "owner":"Owner CLI", "nodes":"Shared network"}
    uninstall = sum(i.kind in UNINSTALLABLE for i in targets)
    if action == "list":
        heading("Resource inventory")
        field("Can uninstall",uninstall)
        field("Purge only",len(targets)-uninstall)
    else:
        heading("Review removal plan")
        field("Uninstall",uninstall)
        field("Erase permanently",len(targets)-uninstall)
        field("Keep",len(items)-len(targets))
    relative = not verbose and sys.stdout.isatty() and any(under(Path(i.target),root) for i in items)
    if relative:
        print("\n  Paths starting with ./ are relative to this deployment")
        print("  "+str(root))
    # Show every target, including kept volumes, before asking for confirmation.
    for role in dict.fromkeys(i.role for i in items):
        group = [i for i in items if i.role == role]
        print(f"\n  {labels.get(role,role)} ({len(group)})")
        for i in group:
            effect = ("Can uninstall" if i.kind in UNINSTALLABLE else "Purge only") if action=="list" else (
                "Remove" if i in targets else "Keep")
            target = i.target
            if relative and under(Path(target),root):
                target = "./"+str(Path(target).relative_to(root))
            print(f"    {effect:>13}  {i.kind}  {target}")
    print()


def clean(opts):
    explicit_dir = opts.dir is not None
    opts.dir = (opts.dir or DEFAULT_DIR).expanduser().resolve()
    if opts.npm_prefix:
        opts.npm_prefix = opts.npm_prefix.expanduser().resolve()
    if opts.apply and (not opts.roles or opts.action=="list"):
        raise ValueError("To apply changes, specify uninstall or purge and select --roles explicitly.")
    if opts.docker_only and "owner" in (opts.roles or []):
        raise ValueError("Owner runs on the host. Remove --docker-only.")
    if opts.bind_root:
        opts.bind_root = opts.bind_root.expanduser().resolve()
        if under(Path.home(),opts.bind_root) or opts.host_only or opts.docker_only:
            raise ValueError("--bind-root requires a dedicated node directory and cannot be combined with --docker-only or --host-only.")
    if opts.host_only and (opts.container or set(opts.roles or [])-set(PACKAGES)):
        raise ValueError("--host-only supports only owner and agent.")
    roles = [r for r in ROLES if r in (opts.roles or (PACKAGES if opts.host_only else (*NODE_ROLES,"agent") if opts.docker_only else ROLES))]
    root = opts.dir
    wizard = not opts.manual and (explicit_dir or any((root/p).exists() for p in
        ("clients/source-revision.json","cleanup-clients.json","A/deployment.json","B/deployment.json","S/deployment.json",
         "A/connection.json","B/connection.json","S/connection.json")))
    names = container_names(opts,wizard)
    engine = None
    if not opts.host_only:
        try:
            engine = Engine()
        except (FileNotFoundError,subprocess.CalledProcessError,ValueError) as err:
            if opts.apply:
                raise ValueError("Could not verify local Docker. To manage only local clients, use --host-only.") from err
            print(f"Could not verify Docker resources. {err}",file=sys.stderr)
    heading("Sepolia cleanup · "+("Confirmation required" if opts.apply else "Preview only"))
    field("Action",opts.action)
    field("Host",socket.gethostname())
    field("Deployment","Wizard" if wizard else "Manual")
    field("Directory",root)
    field("Roles",", ".join(roles))
    if engine:
        field("Docker context",engine.context)
        field("Docker endpoint",engine.endpoint)
    elif opts.host_only:
        print("Scope limited to local clients.")
    history = root/"cleanup-volumes.json"
    bind_history = root/"cleanup-bind-files.json"

    def inspect():
        docker_items, notes, binds, records, files = [], [], [], {}, {}
        if engine:
            previous = read(history).get(engine.id,{}) if history.exists() else {}
            containers = engine.containers()
            docker_items, notes, records, binds = inventory_docker(engine,containers,names,roles,root,wizard,previous)
            selected = {i.stamp[0] for i in docker_items if i.kind=="container"}
            previous_files = read(bind_history).get(engine.id,{}) if bind_history.exists() else {}
            extra, messages, files = bind_files(opts,containers,names,roles,selected,previous_files)
            docker_items.extend(extra)
            notes.extend(messages)
        clients, messages = local_items(opts,roles,wizard,binds)
        imported = {i.target for i in docker_items if i.kind=="node mount file"}
        return docker_items+[i for i in clients if i.target not in imported], notes+messages, (records,files)

    items,notes,records = inspect()
    if notes:
        heading("Detected paths and exclusions")
    for note in sorted(set(notes)):
        print("  ·",note)
    targets = items if opts.action!="uninstall" else [i for i in items if i.kind in UNINSTALLABLE]
    display_plan(items,targets,opts.action,root,opts.verbose)
    if not targets:
        print("No recognized resources to process in this scope.")
    if not opts.apply or not targets:
        print("Preview complete. No changes made." if not opts.apply else "Nothing left to do.")
        return
    if sys.stdin.isatty() is False:
        raise ValueError("Review the list and confirm in an interactive terminal.")
    phrase = ",".join(roles)
    remove = [i for i in targets if i.kind in UNINSTALLABLE]
    erase = [i for i in targets if i not in remove]
    if remove:
        confirm("Uninstall the selected containers and client programs listed above.", "UNINSTALL "+phrase)
    if erase:
        confirm("Close the clients and verify that you can restore your wallet shares and identities.\n"
                "Check requests, balances and unsettled payments.\n"
                "Erasing the listed data permanently removes these recovery copies.", "ERASE "+phrase)

    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.is_symlink() or root.stat().st_uid!=os.getuid() or root.stat().st_mode & 0o022:
        raise ValueError("The records directory must belong to the current user and must not be writable by others.")
    # Share the setup lock. Re-read the live inventory after the operator confirms.
    fd = os.open(root/"setup.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"r+") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        current,_,records_now = inspect()
        if set(items)!=set(current) or records_now!=records:
            raise ValueError("Resources or mounts have changed. Review the plan again.")
        if "agent" in roles and any(i.role=="agent" and i.kind in PROGRAMS | {"file"} for i in targets):
            data = xdg_paths(root,wizard)["data"]/"agent-wallet"
            profiles = agent_profiles(data)
            if not profiles:
                signer_stopped(data)
            for name, _, folder in profiles:
                signer_stopped(folder, name)
        ledgers = {}
        if engine:
            for receipt, entries in zip((history,bind_history),records):
                ledger = read(receipt) if receipt.exists() else {}
                ledger.setdefault(engine.id,{}).update(entries)
                if entries:
                    save(receipt,ledger,replace=True)
                ledgers[receipt] = ledger
        if engine and any(i.kind in PROGRAMS | {"file"} for i in erase+remove):
            live_binds = [hostpath(m["Source"]) for c in engine.containers() for m in c["mounts"] if m["Type"]=="bind"]
            if any(overlap(Path(i.target).resolve(),src) for i in targets if i.kind in PROGRAMS | {"file"} for src in live_binds):
                raise ValueError("A container now mounts a local path. Run the preview again.")
        heading("Applying confirmed plan")
        removed = 0
        # Only group adjacent items so the original removal order is unchanged.
        for (role,kind), group in groupby(remove+erase,key=lambda i:(i.role,i.kind)):
            batch = list(group)
            for i in batch:
                if i.kind=="node mount file" and any(overlap(Path(i.target),hostpath(m["Source"]))
                        for c in engine.containers() for m in c["mounts"] if m["Type"]=="bind"):
                    raise ValueError(f"A container still uses {i.target}. Run the preview again.")
                execute(i,engine)
                if i.kind in ("volume","node mount file"):
                    receipt = history if i.kind=="volume" else bind_history
                    ledgers[receipt][engine.id].pop(i.target,None)
                    save(receipt,ledgers[receipt],replace=True)
                removed += 1
                if opts.verbose:
                    print(f"  Removed {i.role} {i.kind} {i.target}")
            print(f"  [{removed}/{len(targets)}]  {role.upper()} · {kind} · Removed {len(batch)}",flush=True)
        print(f"\n✓ Cleanup complete · Removed {removed} · Kept {len(items)-removed} listed resources")


if __name__=="__main__":
    os.umask(0o077)
    try:
        clean(parser().parse_args())
    except (ValueError,KeyError,OSError,subprocess.CalledProcessError,KeyboardInterrupt,EOFError) as error:
        sys.exit(f"Cleanup stopped. {error}")
