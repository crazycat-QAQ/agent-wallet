#!/usr/bin/env python3
"""Deploy Sepolia nodes, add wallets to an existing deployment, or resume an interrupted setup."""
import argparse
import contextlib
from copy import copy
import fcntl
import getpass
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit
import uuid
import warnings
from backup import BackupServer
from terminal import action as show_command, config_report, field, heading, local_time, policy_review, quota_summary

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
ROLES = {"A": "local", "B": "policy", "S": "backup"}
IMAGE = "agent-wallet-sepolia-setup"
VERBOSE = False
RECOVERY_DIR = "/var/lib/walletd.recovery-packages"
ADD_ROLES = ("add-mpc", "add-hd")
PROFILE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
WALLET_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}")


def ask(label, default=None):
    value = input(label + (f" [{default}]" if default else "") + " > ").strip() or default
    if not value:
        raise ValueError("Missing input for " + label)
    return value


def confirmed_passphrase(label, limit=4096):
    # Refuse getpass's fallback to visible input when a terminal is unavailable.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            while True:
                first = getpass.getpass(label + " > ")
                if not first or len(first.encode()) > limit:
                    print(f"Enter a passphrase of 1 to {limit} bytes.", file=sys.stderr)
                    continue
                if first == getpass.getpass("Confirm " + label + " > "):
                    return bytearray(first, "utf-8")
                print("The entries do not match. Please enter both again.", file=sys.stderr)
        except getpass.GetPassWarning as exc:
            raise ValueError("Use an interactive terminal with hidden passphrase input.") from exc


def command(*args, capture=False, **kwargs):
    return subprocess.run(list(map(str, args)), stdout=subprocess.PIPE if capture else None,
                          check=True, **kwargs).stdout


def build_step(label, *args, **kwargs):
    """Keep routine package lists and Docker progress out of the interactive path."""
    print(f"  {label}…", flush=True)
    if VERBOSE:
        command(*args, **kwargs)
    else:
        try:
            log = command(*args, capture=True, stderr=subprocess.STDOUT, **kwargs)
        except subprocess.CalledProcessError as exc:
            if exc.output:
                print(exc.output.decode(errors="replace").rstrip(), file=sys.stderr)
            raise RuntimeError(f"{label} failed (exit {exc.returncode}). Rerun with --verbose for live build output.") from exc
        for line in log.decode(errors="replace").splitlines():
            if re.match(r"(npm warn|warn(?:ing)?:|\d+ (?:moderate|high|critical|low|vulnerabil))", line.strip(), re.I):
                print("    "+line, file=sys.stderr)
    print(f"  ✓ {label}", flush=True)


def node_diagnostics(raw):
    for line in raw.decode(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        if not isinstance(event, dict) or "msg" not in event:
            print(line, file=sys.stderr)
            continue
        context = [str(event[k]) for k in ("instance","worker","reason","stage") if event.get(k)]
        print("  " + " · ".join([event.get("level","Node"),event["msg"],*context]), file=sys.stderr)


def save(path, data, *, replace=False, executable=False):
    raw = data if isinstance(data, bytes) else (json.dumps(data, indent=2) + "\n").encode()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"Choose a regular file instead of a symbolic link at {path}.")
    if path.exists() and not replace:
        if path.read_bytes() != raw:
            raise ValueError(f"An existing configuration differs. Check {path} before continuing.")
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(raw)
            f.flush()
            if executable:
                os.fchmod(f.fileno(), 0o700)
            os.fsync(f.fileno())
            if replace:
                os.replace(tmp, path)
            else:
                os.link(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def load(path):
    return json.loads(path.read_bytes())


def xdg_paths(root, wizard):
    record = root / "cleanup-clients.json"
    envfile = root / "env.sh"
    if wizard and record.is_symlink():
        raise ValueError(f"Choose a regular file instead of a symbolic link at {record}.")
    if wizard and record.is_file():
        saved = load(record)
        if not isinstance(saved, dict) or not all(
            isinstance(saved.get(k), str) and Path(saved[k]).is_absolute() for k in ("config", "data")
        ):
            raise ValueError("Invalid client directory record for this deployment.")
        return {k: Path(saved[k]) for k in ("config", "data")}
    if wizard and envfile.is_symlink():
        raise ValueError(f"Could not verify the identity directories in the old env.sh. Check the deployment directory.")
    if wizard and envfile.is_file():
        # Older deployments recorded both paths as quoted exports. Read them without executing the file.
        result = {}
        for line in envfile.read_text().splitlines():
            for key in ("config", "data"):
                prefix = "export XDG_" + key.upper() + "_HOME="
                if line.startswith(prefix):
                    words = shlex.split(line[len(prefix):])
                    if len(words) == 1 and Path(words[0]).is_absolute():
                        result[key] = Path(words[0])
        if set(result) != {"config", "data"}:
            raise ValueError("Could not verify the identity directories in the old env.sh. Check the deployment directory first.")
        return result

    def base(variable, default):
        path = Path(os.environ.get(variable) or default)
        return path if path.is_absolute() else default

    return {"config": base("XDG_CONFIG_HOME", Path.home() / ".config"),
            "data": base("XDG_DATA_HOME", Path.home() / ".local/share")}


def example(name):
    return load(HERE / (name + ".example.json"))


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def agent_link():
    return Path.home() / ".local/bin/wallet-cli"


def install_agent_launcher(root):
    prefix = root / "clients"
    entry = prefix / "node_modules/wallet-cli/dist/main.js"
    record = root / "cleanup-clients.json"
    if not entry.is_file() or entry.resolve() != entry or not record.is_file():
        raise ValueError("Select the deployment directory where the wizard installed wallet-cli.")
    paths = xdg_paths(root, wizard=True)
    meta = load(record)
    # Pin the actual runtime even when installation used a version manager's shim.
    node = command("node", "-p", "process.versions.node.split('.')[0] === '24' ? process.execPath : ''",
                   capture=True).decode().strip()
    if not Path(node).is_absolute():
        raise ValueError("Switch to Node.js 24 before creating the launcher.")
    script = prefix / "wallet-cli"
    raw = (f"#!/bin/sh\n"
           f"export XDG_CONFIG_HOME={shlex.quote(str(paths['config']))}\n"
           f"export XDG_DATA_HOME={shlex.quote(str(paths['data']))}\n"
           f'exec {shlex.quote(node)} {shlex.quote(str(entry))} "$@"\n').encode()
    exists = script.exists()
    if script.is_symlink() or (exists and not script.is_file()):
        raise ValueError(f"The existing file was not overwritten. Check {script}.")
    # An interrupted install may have written the exact script before recording its digest.
    previous = script.read_bytes() if exists else None
    if exists and previous != raw and fingerprint(previous) != meta.get("launcher_sha256"):
        raise ValueError(f"The existing file was not overwritten. Check {script}.")
    if previous != raw or not os.access(script, os.X_OK):
        save(script, raw, replace=exists, executable=True)
    digest = fingerprint(raw)
    if meta.get("launcher_sha256") != digest:
        save(record, dict(meta, launcher_sha256=digest), replace=True)
    print("Agent launcher for this deployment", shlex.quote(str(script)))
    link = agent_link()
    # Ignore this deployment's npm bin if the operator previously sourced env.sh.
    search = os.pathsep.join(p for p in os.get_exec_path() if Path(p) != prefix / "node_modules/.bin")
    current = shutil.which("wallet-cli", path=search)
    if current and Path(current) != link:
        print(f"Kept the existing command at {current}. Use the full path above for this deployment.")
        return
    try:
        link.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        link.symlink_to(script)
    except FileExistsError:
        if not link.is_symlink() or os.readlink(link) != str(script):
            print(f"Kept the existing launcher at {link}. Use the full path above for this deployment.")
            return
    except OSError as exc:
        print(f"Could not create {link} ({exc}). Use the full path above for this deployment.")
        return
    if shutil.which("wallet-cli", path=search) == str(link):
        print(f"In a new terminal, run wallet-cli profile list · Launcher {link}")
    else:
        print(f"{link.parent} is not on PATH. Run {shlex.quote(str(link))} profile list instead.")


def tls_identity(folder, host=None, *, docker_backup=False):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    cert, key = folder / "cert.pem", folder / "key.pem"
    if cert.exists() and key.exists():
        return cert, key
    if key.exists() or cert.exists():
        raise ValueError(f"The certificate and private key do not match. Check {folder}.")
    cn = "agent-client" if host is None else host
    alt = ""
    if host is not None:
        try:
            ipaddress.ip_address(host)
            kind = "IP"
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host):
                raise ValueError("Enter an IP address or DNS name for the node.")
            kind = "DNS"
        alt = f"subjectAltName={kind}:{host}" + (",DNS:walletd-s" if docker_backup else "") + "\n"
    usage = "clientAuth" if host is None else "serverAuth"
    config = f"[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN={cn}\n[ext]\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage={usage}\n{alt}"
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        tmp = Path(tmp)
        (tmp / "req.cnf").write_text(config)
        command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                "-config", tmp / "req.cnf", "-keyout", tmp / "key", "-out", tmp / "cert", stderr=subprocess.DEVNULL)
        save(key, (tmp / "key").read_bytes())
        save(cert, (tmp / "cert").read_bytes())
    return cert, key


def rpc_url(*, node=False):
    url = getpass.getpass("Sepolia HTTPS RPC URL (hidden input, saved locally) > ").strip()
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.fragment:
        raise ValueError("Enter the full HTTPS RPC URL.")
    if node and (parsed.username or parsed.password or parsed.query):
        raise ValueError("The node RPC URL must use HTTPS without a query string or user credentials. Provider tokens may appear in the path.")
    return url


def server_identity(folder, host, local, *, docker_backup=False):
    cert, key, trust = folder / "cert.pem", folder / "key.pem", folder / "ca.pem"
    if not local and not cert.exists() and ask("Server certificate (generate / import)", "generate") == "import":
        pem = Path(ask("Server certificate PEM file")).expanduser().read_bytes()
        secret = Path(ask("Matching server private key PEM file")).expanduser().read_bytes()
        ca = verified_file("Trusted CA for the server certificate")
        with tempfile.TemporaryDirectory() as tmp:
            leaf, private = Path(tmp)/"cert", Path(tmp)/"key"
            save(leaf, pem)
            save(private, secret)
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(leaf, private)
            anchors = Path(tmp)/"ca"
            save(anchors, ca)
            try:
                ipaddress.ip_address(host)
                flag = "-verify_ip"
            except ValueError:
                flag = "-verify_hostname"
            command("openssl", "verify", flag, host, "-purpose", "sslserver", "-CAfile", anchors, leaf)
        save(trust, ca)
        save(cert, pem)
        save(key, secret)
    cert, key = tls_identity(folder, host, docker_backup=docker_backup)
    return cert, key, trust if trust.exists() else cert


def build_images():
    heading("Build Docker images")
    build_step("Build walletd", "docker", "build", "-f", REPO / "walletd/Dockerfile", "-t", "agent-wallet-sepolia-core", REPO)
    build_step("Build setup image", "docker", "build", "-t", IMAGE, "-", input=(HERE / "Dockerfile").read_bytes())


def config_volume(volume, files):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.uid, entry.gid, entry.mode, entry.size = 31001, 31003, 0o600, len(data)
            tar.addfile(entry, io.BytesIO(data))
    command("docker", "run", "--rm", "-i", "--network", "none", "--user", "0:0",
            "-v", volume + ":/etc/walletd", "--entrypoint", "tar", IMAGE,
            "-xpf", "-", "-C", "/etc/walletd", input=archive.getvalue())


def verified_file(label):
    path = Path(ask(label)).expanduser()
    data = path.read_bytes()
    field("File", path)
    field("SHA-256", fingerprint(data))
    if ask("SHA-256 confirmed separately with the sender").lower() != fingerprint(data):
        raise ValueError("File fingerprint mismatch.")
    return data


def resource_name(root):
    return "walletd-sepolia-" + fingerprint(str(root).encode())[:12]


def docker_running(name):
    # Listing also distinguishes an unavailable daemon from an absent container.
    names = command("docker", "ps", "--format", "{{.Names}}", capture=True).decode().splitlines()
    return name in names


def ports_for(side, local):
    host = "127.0.0.1" if local else ask("IP address or DNS name that other machines use to reach this node")
    bind = "127.0.0.1" if local else ask("Local IP address for published ports")
    ipaddress.ip_address(bind)
    ports = {}
    defaults = {"A":[("owner", 9444), ("agent", 9445)],
                "B":[("owner", 9447 if local else 9444), ("peer", 9446)],
                "S":[("owner", 9448 if local else 9444)]}
    for key, default in defaults[side]:
        value = int(ask(f"{side} {key} port", str(default)))
        if not 1 <= value <= 65535:
            raise ValueError("Choose a port between 1 and 65535.")
        ports[key] = value
    return {"host": host, "bind": bind, "ports": ports}


def url(host, port):
    return f"https://[{host}]:{port}" if ":" in host else f"https://{host}:{port}"


def check_recovery_mount(name):
    fmt = '{{range .Mounts}}{{if eq .Destination "' + RECOVERY_DIR + '"}}{{.Name}} {{.RW}}{{end}}{{end}}'
    mount = command("docker", "inspect", "-f", fmt, name, capture=True).decode().strip()
    if mount != name + "-recovery true":
        raise RuntimeError(f"{name} is missing its writable recovery package volume. Check the mounts, keep the original data volume, stop the old container and rerun setup with the original directory.")
    mode = command("docker", "exec", name, "stat", "-c", "%u:%g:%a", RECOVERY_DIR, capture=True).strip()
    if mode != b"31001:31003:700":
        raise RuntimeError(f"The recovery package directory for {name} must be owned by 31001:31003 with permissions 0700.")


def node_check(name):
    check_recovery_mount(name)
    mount = command("docker", "inspect", "-f", '{{range .Mounts}}{{if eq .Destination "/etc/walletd"}}{{.Name}} {{.Source}}{{end}}{{end}}', name, capture=True).decode().strip()
    if VERBOSE:
        field("Active config mount", mount)
    try:
        raw = command("docker", "exec", name, "/usr/local/bin/walletd", "config-check", "--config", "/etc/walletd/config.json", capture=True)
    except subprocess.CalledProcessError as exc:
        if exc.output:
            config_report(json.loads(exc.output))
        raise RuntimeError(f"Configuration checks failed for {name}. Review the reported checks before retrying.") from exc
    config_report(json.loads(raw))


def startup_ready(name):
    logs = command("docker", "logs", name, capture=True, stderr=subprocess.STDOUT)
    for line in logs.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row,dict) and row.get("msg") == "instance running":
            return True
    return False


def stop_for_restart(network, side, name):
    info = json.loads(command("docker","inspect",name,capture=True))[0]
    labels = info["Config"]["Labels"]
    mounts = {m["Destination"]:m.get("Name") for m in info["Mounts"]}
    if (labels.get("walletd.sepolia.deployment") != network or labels.get("walletd.sepolia.role") != side
            or not info["HostConfig"]["AutoRemove"] or mounts.get("/etc/walletd") != name+"-config"
            or mounts.get("/var/lib/walletd") != name+"-data" or mounts.get(RECOVERY_DIR) != name+"-recovery"):
        raise ValueError(f"Could not verify deployment ownership and persistent volumes for {name}. The container was left running.")
    print(f"Restarting {name} will preserve its data volumes. Check for operations in progress before continuing.")
    if side != "S":
        print("Restarting this node will end its current wallet unlock sessions.")
    if ask(f"To confirm the restart, type RESTART {side}") != "RESTART " + side:
        raise ValueError("Restart not confirmed. Rerun the same command to resume.")
    command("docker","stop",info["Id"],capture=True)


def configure_backup_node(root, side, backup, *, restart):
    """Update only the original A/B config. A running container has a read-only config volume."""
    path = root/side/"config.json"
    if not path.is_file():
        return
    config = load(path)
    if config.get("node_role") != ROLES[side] or config.get("instance_id") != side or config.get("environment") != "sepolia":
        raise ValueError(f"The configuration for {side} does not match the original deployment.")
    # A normal resume on a legacy deployment must not require a node restart.
    legacy = backup.endpoint in config.get("backup_endpoints", [])
    changed = backup.configure(config)
    if changed and legacy and not restart:
        return
    network = resource_name(root)
    name = network + "-" + side.lower()
    if docker_running(name):
        mounted = command("docker","exec",name,"cat","/etc/walletd/config.json",capture=True)
        if json.loads(mounted) != load(path):
            raise ValueError(f"The running configuration on {side} differs from the original file. Check the mount.")
        if changed:
            if not restart:
                raise ValueError("A node is already running. Use add-backup to connect S.")
            stop_for_restart(network,side,name)
    if changed:
        save(path, config, replace=True)
        print(f"{side} is configured for S at {backup.endpoint['URL']}. The Owner selects local copies per wallet.")


def setup_node(root, side, init, *, local, mpc, client_ca=None, peer_url=None, backup=None, restart=False):
    heading(f"Node {side} · {ROLES[side].title()}")
    folder = root / side
    folder.mkdir(mode=0o700, exist_ok=True)
    name = resource_name(root) + "-" + side.lower()
    network = resource_name(root)
    bundle = folder / "connection.json"
    if init.get("node_role") != ROLES[side] or init.get("environment") != "sepolia" or init.get("instance_id") != side:
        raise ValueError("The initialization request does not match this node.")
    if side == "S" and not bundle.exists():
        save(folder/"init.json",init,replace=True)
    if bundle.exists() and (backup or side=="S"):
        volumes = set(command("docker","volume","ls","-q",capture=True).decode().splitlines())
        if not {name+"-data",name+"-recovery"}.issubset(volumes):
            raise ValueError(f"An original data or recovery volume is missing for {side}. Check the deployment and Docker context.")
    if backup:
        configure_backup_node(root,side,backup,restart=restart)
    if docker_running(name) and bundle.exists() and startup_ready(name):
        node_check(name)
        field("Status", "Running")
        field("Connection file", bundle)
        return load(bundle)
    settings = folder / "deployment.json"
    if not settings.exists():
        save(settings, ports_for(side, local))
    deployment = load(settings)
    host, ports = deployment["host"], deployment["ports"]
    cert, key, ca = server_identity(folder / "tls", host, local, docker_backup=side=="S" and local)
    config = folder / "config.json"
    if not config.exists():
        cfg = example("walletd-" + side.lower())
        if side != "S":
            cfg["evm_rpc_profiles"][0]["endpoint"] = rpc_url(node=True)
        if backup:
            backup.configure(cfg)
        if side == "A":
            if mpc:
                if peer_url is None and ask("Source of the peer address for B (file / manual)", "file") == "file":
                    peer = json.loads(verified_file("Public connection file for B"))
                    if peer.get("side") != "B":
                        raise ValueError("Select the connection file for B.")
                    peer_url = peer["peer"]
                cfg["peer_endpoints"]["B"] = peer_url or ask("Peer HTTPS URL for B as seen from A")
            else:
                del cfg["peer_endpoints"]
        save(config, cfg)
    field("Configuration", config)
    field("Data volume", name+"-data")
    field("Recovery volume", name+"-recovery")
    files = {"config.json": config.read_bytes(), "server.pem": cert.read_bytes(), "server.key": key.read_bytes(),
             "init.json": json.dumps(init).encode()}
    if side == "A":
        files["agent-ca.pem"] = client_ca or verified_file("Trusted client certificate from the Agent machine")
    if not docker_running(name):
        for suffix in ("-config", "-data", "-recovery"):
            command("docker", "volume", "create", "--label", "walletd.sepolia.deployment=" + network,
                    "--label", "walletd.sepolia.role=" + side, name + suffix, capture=True)
        config_volume(name + "-config", files)
    mounts = ["-v", name + "-data:/var/lib/walletd", "-v", name + "-recovery:" + RECOVERY_DIR,
              "-v", name + "-config:/etc/walletd:ro"]
    cfg_args = ["--config", "/etc/walletd/config.json", "--password-fd", "0"]
    pw = confirmed_passphrase(f"{side} instance passphrase", limit=1024)
    def once(action, *extra):
        with tempfile.TemporaryFile() as diagnostics:
            try:
                return command("docker", "run", "--rm", "-i", *mounts, IMAGE, action, *cfg_args, *extra,
                               input=pw, capture=True, stderr=diagnostics)
            finally:
                diagnostics.seek(0)
                node_diagnostics(diagnostics.read())
    if not bundle.exists():
        once("init", "--request", "/etc/walletd/init.json")
        pin = once("owner-pin")
        info = {"side":side, "owner":url(host, ports["owner"]), "pin":pin.decode(), "ca":ca.read_text()}
        if side == "S":
            info.update(backup="https://walletd-s:9444" if local else info["owner"],
                        certificate=cert.read_text().split("-----END CERTIFICATE-----")[0]+"-----END CERTIFICATE-----")
        elif side == "A":
            info["agent"] = url(host, ports["agent"])
        else:
            info["peer"] = url(host, ports["peer"])
        save(bundle, info)
    if network not in command("docker", "network", "ls", "--format", "{{.Name}}", capture=True).decode().splitlines():
        command("docker", "network", "create", "--label", "walletd.sepolia.deployment=" + network, network, capture=True)
    publish = []
    internal = {"owner": 9444, "agent": 9445, "peer": 9446}
    bind = deployment["bind"]
    if ":" in bind:
        bind = "[" + bind + "]"
    for k, port in ports.items():
        publish.extend(["-p", f"{bind}:{port}:{internal[k]}"])
    # A tmpfs FIFO supplies the startup FD once. Neither Docker config nor a volume holds the password.
    startup = 'umask 077; mkfifo /run/unseal/input && exec 3</run/unseal/input && rm /run/unseal/input && exec /usr/local/bin/walletd run --config /etc/walletd/config.json --password-fd 3'
    if not docker_running(name):
        command("docker", "run", "--rm", "-d", "--name", name, "--label", "walletd.sepolia.deployment=" + network,
                "--label", "walletd.sepolia.role=" + side, "--network", network, "--network-alias",
                "walletd-" + side.lower(), "--tmpfs", "/run/unseal:uid=31001,gid=31003,mode=0700",
                *mounts, *publish, "--entrypoint", "/bin/sh", IMAGE, "-ec", startup, capture=True)
    command("docker", "exec", "-i", name, "sh", "-ec",
            'while [ ! -p /run/unseal/input ]; do sleep 0.1; done; cat >/run/unseal/input', input=pw, timeout=15)
    for _ in range(60):
        if not docker_running(name):
            raise RuntimeError(f"{side} failed to start. Check the node configuration.")
        if startup_ready(name):
            break
        time.sleep(0.5)
    else:
        raise RuntimeError(f"Could not confirm startup for {side}. Run docker logs {name}")
    node_check(name)
    field("Status", "Ready")
    field("Connection file", bundle)
    field("SHA-256", fingerprint(bundle.read_bytes()))
    return load(bundle)


class CLIError(RuntimeError):
    def __init__(self, which, args, output):
        try:
            self.code = json.loads(output)["error"]["code"]
        except (ValueError, KeyError, TypeError):
            self.code = "COMMAND_FAILED"
        hints = {
            "BACKUP_SERVER_UNAVAILABLE": "Check whether S is sealed. If its session expired, run restart-s on the S host with the original directory, then retry the original command.",
            "BACKUP_GRANT_CONFLICT": "S already has a different device grant. Check the wallet, node identity and grant version.",
            "BACKUP_REGISTRATION_REJECTED": "Check the Owner identity on S, the node registration and the system clock.",
        }
        hint = hints.get(self.code)
        super().__init__(f"{which} {' '.join(args[:2])} failed ({self.code})" + (" · " + hint if hint else ""))


class Clients:
    agent_prefix = ()

    def __init__(self, root, *, existing=False):
        self.root = root
        if command("node", "-p", "process.versions.node.split('.')[0]", capture=True).strip() != b"24":
            raise ValueError("Switch to Node.js 24 (see cli/.nvmrc) and rerun the same command.")
        prefix = root / "clients"
        self.bin = prefix / "node_modules/.bin"
        self.env = dict(os.environ)
        self.owners = {}
        record = root / "cleanup-clients.json"
        envfile = root / "env.sh"
        if existing and not (record.is_file() or envfile.is_file()):
            raise ValueError("No client directory record found for the original deployment. Check --dir.")
        paths = xdg_paths(root, wizard=True)
        self.config, self.data = paths["config"], paths["data"]
        self.env.update(XDG_CONFIG_HOME=str(self.config), XDG_DATA_HOME=str(self.data))
        installed = all((self.bin / app).is_file() for app in ("wallet-cli", "wallet-owner"))
        if existing:
            if not installed:
                raise ValueError("Restore the missing wallet-cli or wallet-owner in the original deployment before continuing.")
            heading("Installed clients")
            field("Commands", self.bin)
            field("Configuration", self.config)
            field("Data", self.data)
            return
        rev = command("git", "-C", REPO, "rev-parse", "HEAD", capture=True).decode().strip()
        stamp = prefix / "source-revision.json"
        if not stamp.exists() or load(stamp) != rev or not installed:
            prefix.mkdir(mode=0o700, parents=True, exist_ok=True)
            heading("Install CLI tools")
            build_step("Install dependencies", "npm", "ci", cwd=REPO / "cli")
            with tempfile.TemporaryDirectory(dir=prefix) as build:
                for package in ["agent", "owner"]:
                    build_step(f"Package {package} CLI", "npm", "pack", "--pack-destination", build, cwd=REPO / "cli" / package)
                build_step("Install wallet-cli and wallet-owner", "npm", "install", "--prefix", prefix, *sorted(Path(build).glob("*.tgz")))
            save(stamp, rev, replace=True)
        if not record.exists():
            save(record, {"config": str(self.config), "data": str(self.data)})
        save(envfile, (f"export PATH={shlex.quote(str(self.bin))}:{shlex.quote(str(Path(shutil.which('node')).parent))}:\"$PATH\"\n"
                       f"export XDG_CONFIG_HOME={shlex.quote(str(self.config))}\n"
                       f"export XDG_DATA_HOME={shlex.quote(str(self.data))}\n").encode(), replace=True)
        heading("Client environment")
        field("Node.js", command("node", "--version", capture=True).decode().strip())
        field("Commands", self.bin)
        field("Configuration", self.config)
        field("Data", self.data)
        show_command("In a new terminal, load this deployment", "source "+shlex.quote(str(envfile)))

    def cli(self, which, *args, partial=False, passphrase=None):
        cmd = [self.bin / which, *map(str,args), "--json"]
        # Each CLI invocation gets its own single-use pipe, never a secret in argv or env.
        with contextlib.ExitStack() as stack:
            fds = []
            if which == "wallet-owner":
                if "password" not in self.owners:
                    self.owners["password"] = confirmed_passphrase("Local Owner passphrase")
                passphrase = self.owners["password"]
            if passphrase is not None:
                r, w = os.pipe()
                stack.callback(os.close, r)
                with os.fdopen(w, "wb") as sink:
                    sink.write(passphrase)
                fds.append(r)
                cmd.extend(["--passphrase-fd", str(r)])
            p = subprocess.run(cmd, env=self.env, stdout=subprocess.PIPE, pass_fds=fds)
        if p.returncode and not (partial and p.returncode == 2):
            raise CLIError(which, args, p.stdout)
        return json.loads(p.stdout)

    def owner(self, *args, **kwargs):
        return self.cli("wallet-owner", *args, **kwargs)

    def agent(self, *args):
        return self.cli("wallet-cli", *self.agent_prefix, *args)

    def start_agent(self, create):
        password = confirmed_passphrase("Agent passphrase")
        try:
            if create:
                self.cli("wallet-cli", *self.agent_prefix, "agent", "init", passphrase=password)
            return self.cli("wallet-cli", *self.agent_prefix, "agent", "unlock", passphrase=password)
        finally:
            password[:] = bytes(len(password))

    def select_agent(self, name, *, names=None):
        # First-run and node restart must always use the original Agent.
        if names is None:
            names = self.cli("wallet-cli", "profile", "list")["profiles"]
        if not names and not name:
            return
        if names and ((not name and len(names) > 1) or (name and name != names[0])):
            raise ValueError(f"To resume the first wallet, add --profile {names[0]}. To add a wallet, use add-mpc or add-hd.")
        selected = self.cli("wallet-cli", "profile", "show" if names else "add", name or names[0])
        if (selected["source"] != "primary" or Path(selected["data_home"]) != self.data or
                Path(selected["config_home"]) != self.config):
            raise ValueError("The profile and the original identity or configuration directories do not match.")
        self.agent_prefix = ("--profile", selected["name"])
        print("Using Agent profile", selected["name"])


def prepare_owner(clients, sides, renew=None):
    owner = clients.owner("init")
    if getattr(clients, "displayed_owner", None) != owner["key_id"]:
        heading("Owner identity")
        field("Public key",owner["public_key"])
        field("Fingerprint",owner["key_id"])
        clients.displayed_owner = owner["key_id"]
    pub, _ = tls_identity(clients.root / "client-tls")
    requests = {}
    for side in sides:
        action = "renew-init-request" if side == renew else "init-request"
        req = clients.owner("node", action, side, "--instance", side, "--role", ROLES[side], "--environment", "sepolia")
        path = clients.root / (side + ".init.json")
        save(path, req, replace=True)
        requests[side] = req
        validity = clients.owner("node","init-status",side)
        heading(f"Initialization request for {side}")
        field("File", path)
        field("Authorization ends", local_time(validity["expires_at_ms"]))
        field("SHA-256", fingerprint(path.read_bytes()))
    if "A" in sides:
        field("Client trust for A", pub)
        field("SHA-256", fingerprint(pub.read_bytes()))
    return requests


def connect(clients, info):
    side = info["side"]
    if side not in ("A","B"):
        raise ValueError("Unknown node role.")
    folder = clients.root / "registered" / side
    pin, ca = folder / "pin.json", folder / "ca.pem"
    save(pin, info["pin"].encode())
    save(ca, info["ca"].encode())
    endpoint = urlsplit(info["owner"])
    if endpoint.scheme != "https" or not endpoint.hostname:
        raise ValueError("The Owner endpoint must use HTTPS.")
    try:
        with socket.create_connection((endpoint.hostname, endpoint.port or 443), timeout=5) as sock:
            with ssl.create_default_context(cafile=ca).wrap_socket(sock, server_hostname=endpoint.hostname):
                pass
    except OSError as exc:
        raise RuntimeError(f"The Owner could not connect to {side} or verify its certificate. Check the address, port and CA.") from exc
    registration = clients.owner("node", "register", side, "--instance", side, "--role", ROLES[side], "--environment", "sepolia",
                                 "--pin", pin, "--fingerprint", fingerprint(pin.read_bytes()), "--endpoint", info["owner"], "--ca", ca)
    if registration.get("created") is True and registration.get("created_file"):
        receipt = {"sha256": registration["registration_sha256"], "file": registration["created_file"]}
        save(folder / "registration-sha256.json", receipt, replace=True)
    if side == "A":
        configure_agent(clients, info.get("agent"), ca)
        clients.agent("status")
        clients.agent("config","check","--chain","sepolia")


def configure_agent(clients, agent_url, ca):
    path = clients.config / "agent-wallet/config.json"
    current = load(path) if path.exists() else None
    default = "socket" if current and "agentSocket" in current else "https"
    mode = ask("How should the Agent on this machine connect to A? (https / socket)", default)
    if mode == "socket":
        sock = Path(ask("Absolute path to the Agent socket on A, accessible from this machine",
                        (current or {}).get("agentSocket", "/run/walletd/agent.sock"))).expanduser()
        if not sock.is_absolute() or not sock.is_socket():
            raise ValueError("Run setup where the Agent socket on A is accessible, or choose HTTPS.")
        endpoint = {"agentSocket": str(sock)}
    elif mode == "https":
        url = agent_url or ask("Agent HTTPS URL for A")
        cert, key = tls_identity(clients.root / "client-tls")
        endpoint = {"agentHttps": dict(example("wallet-cli")["agentHttps"], url=url,
                        certificateFile=str(cert), privateKeyFile=str(key), caFile=str(ca))}
    else:
        raise ValueError("Choose https or socket for the Agent connection.")
    if current is not None:
        matches = (current.get("agentSocket") == endpoint["agentSocket"] if mode == "socket"
                   else current.get("agentHttps", {}).get("url") == url)
        if not matches or "sepolia" not in current.get("chains", {}):
            raise ValueError(f"A different Agent configuration exists at {path}. Review and migrate it or use a separate XDG_CONFIG_HOME.")
        return
    cfg = example("wallet-cli")
    del cfg["agentHttps"]
    cfg.update(endpoint)
    cfg["chains"]["sepolia"]["rpcUrl"] = rpc_url()
    save(path, cfg)


def backup_file(root):
    path = root/"registered/S/connection.json"
    checksum = path.with_name("sha256.json")
    profiles = path.with_name("profiles.json")
    if any(p.is_symlink() for p in (root/"registered",path.parent,path,checksum,profiles)):
        raise ValueError("The registration files and directories for S cannot be symbolic links.")
    if path.is_file():
        server = BackupServer(path.read_bytes())
        if not checksum.is_file() or load(checksum) != server.digest:
            raise ValueError("The public connection file for S has changed. Check the original fingerprint.")
        if profiles.exists() and load(profiles) != backup_profiles(server.raw):
            raise ValueError("The backup profiles do not match the verified S connection.")
        return path
    if (root/"S.init.json").exists() or (root/"S/connection.json").exists() or checksum.exists() or profiles.exists():
        raise ValueError("The configuration for S is unverified. Finish connecting the backup node first.")
    return None


def backup_profiles(raw):
    return {answer: BackupServer(raw, local_copy=answer=="yes").profile for answer in ("yes", "no")}


def remember_backup(root, server):
    folder = root/"registered/S"
    if folder.is_symlink() or folder.parent.is_symlink():
        raise ValueError("The registration directory for S cannot be a symbolic link.")
    save(folder/"connection.json",server.raw)
    save(folder/"sha256.json",server.digest)
    for side in ("A", "B"):
        config = root/side/"config.json"
        if config.is_file() and server.configure(load(config)):
            print("This deployment requires a local copy. Run add-backup to enable both choices for new wallets.")
            return
    save(folder/"profiles.json",backup_profiles(server.raw))
    print("S is connected. Choose whether to keep a local copy when creating each wallet.")


def backup_destination(root, server_file, local_copy):
    location = root/"backup-location.json"
    raw = server_file.read_bytes() if server_file else None
    profiles = backup_profiles(raw) if raw else {}
    if location.exists():
        profile = load(location)
    elif (root/"create-submitted.json").exists() or (root/"local-backup-input.json").exists() or (root/"wallet.json").exists():
        # Before the wizard supported S, no location file was needed.
        profile = "local"
    elif not raw:
        profile = "local"
    else:
        can_choose = server_file.with_name("profiles.json").is_file()
        if local_copy is None:
            heading("Backup destination")
            print("Each source node will upload its encrypted recovery package to S and verify it by reading it back.")
            print("  Yes   Also keep a verified copy on each source node.")
            print("  No    Store the recovery package on S only. Wallet data stays on the source node.")
            if not can_choose:
                print("  This older installation needs a configuration update for S only.")
                print("  Choosing no will pause setup before creating the new Agent or wallet.")
            while True:
                answer = ask("Keep a local backup as well? (yes / no)", "yes").lower()
                if answer in ("y","yes","n","no"):
                    local_copy = "yes" if answer.startswith("y") else "no"
                    break
                print("Enter yes or no.")
        if local_copy == "no" and not can_choose:
            deployment = server_file.parents[2]
            if (deployment/"A/deployment.json").is_file():
                show_command("Enable S-only backups for new wallets, then resume setup",
                             shlex.join(["python3","-B",str(HERE/"setup.py"),"add-backup","--dir",str(deployment)]))
                raise ValueError("Run add-backup first. Review the restart prompts for the source nodes.")
            raise ValueError("Run add-backup first on local deployments. On separate hosts, update the source nodes and owner with --with-backup.")
        profile = profiles[local_copy]
    if profile != "local" and profile not in profiles.values():
        raise ValueError("The backup destination differs from the original wallet setup. Restore the configuration for S.")
    if local_copy is not None and profiles.get(local_copy) != profile:
        raise ValueError("--local-copy requires S and must match the original backup destination. No changes were made to the wallet.")
    if not (root/"wallet.json").exists():
        save(location,profile)
    if profile == "local":
        return None
    return BackupServer(raw, local_copy=profile==profiles["yes"])


def create_wallet(c, mpc, *, wallet_id="W1", request_id=None, server_file=None, local_copy=None):
    # The first wallet keeps the exact operation IDs issued by older wizards.
    checkpoint = c.root / "wallet.json"
    if checkpoint.exists():
        saved = load(checkpoint)
        if saved["mpc"] != mpc or (mpc and saved["wallet"] != wallet_id):
            raise ValueError("The saved wallet mode or ID differs from this request. Check the directory.")
        if local_copy is not None:
            backup_destination(c.root,server_file,local_copy)
        return saved
    # The destination is part of the signed request. Never change it on retry,
    # including for a local-only creation started before S was attached.
    server = backup_destination(c.root,server_file,local_copy)
    if server:
        profile = server.profile
        field("Required copies",server.destinations)
    if mpc:
        task = "CREATE-" + request_id if request_id else "CREATE1"
        submitted = c.root / "create-submitted.json"
        previous = load(submitted) if submitted.exists() else None
        pending = {"task": task, "delivery": "unconfirmed"}
        acknowledged = {"task": task, "delivery": "acknowledged"}
        if previous is None or previous == pending:
            if previous is None:
                destinations = []
                if server:
                    for side in ("A","B"):
                        server.register(c,server_file,side,wallet_id,wallet_id)
                    destinations = ["--backup-a",profile,"--backup-b",profile]
                reply = c.owner("mpc","create",wallet_id,"--task",task,"--local","A","--policy","B",*destinations,partial=True)
            else:
                reply = c.owner("task","submit",task,partial=True)
            if reply.get("task_id") != task or reply.get("wallet", wallet_id) != wallet_id:
                raise RuntimeError(f"The key generation receipt does not match task {task} or wallet {wallet_id}.")
            # An exact replay may return the Owner's completed result instead of delivery details.
            nodes = [] if "result" in reply else reply["nodes"]
            missing = [n["alias"] for n in nodes if n["phase"] == "UNCONFIRMED"]
            if missing:
                save(submitted,pending,replace=True)
                raise RuntimeError(f"Key generation acceptance is unconfirmed on {', '.join(missing)}. Restore connectivity and rerun setup to resubmit {task}.")
            save(submitted,acknowledged,replace=True)
        elif previous not in (task, acknowledged):
            raise ValueError("The key generation task does not match the saved setup record.")
        resume = previous in (task, acknowledged)
        last_progress = None
        for _ in range(75):
            view = c.owner("task","status",task,partial=True)
            if view.get("task_id") != task or view.get("wallet") != wallet_id:
                raise RuntimeError(f"The key generation status does not match task {task} or wallet {wallet_id}.")
            progress = " · ".join(str(n["alias"]) + " " + n["phase"] for n in view["nodes"])
            if progress != last_progress:
                field("Key generation",progress)
                last_progress = progress
            if view["state"] == "CREATE_COMMITTED":
                break
            if previous == task:
                # Older wizards recorded only the ID even when one submission failed.
                if any(n["phase"] == "UNCONFIRMED" and not n.get("last_verified_phase") for n in view["nodes"]):
                    save(submitted,pending,replace=True)
                    raise RuntimeError(f"The previous record does not confirm acceptance on both nodes. Reconnect and rerun setup to resubmit {task}.")
                if all(n["phase"] != "UNCONFIRMED" for n in view["nodes"]):
                    save(submitted,acknowledged,replace=True)
                    previous = acknowledged
            if any(n["phase"] in {"UNCONFIRMED","AUTHORIZATION_EXPIRED","OWNER_REAUTH_REQUIRED"} for n in view["nodes"]):
                raise RuntimeError(f"Check node status and authorization for {task} before resuming setup.")
            if resume and any(n["phase"] == "RECONCILING" for n in view["nodes"]):
                # A restart drops the in-memory protection lease for a staged candidate.
                # Replay the signed task and its sealed inputs once, never authorize a new session.
                resume = False
                print(f"Checking {task}. Resending the original signature and encrypted inputs once to resume backup verification.")
                reply = c.owner("task", "submit", task, partial=True)
                if reply.get("task_id") != task or any(n["phase"] == "UNCONFIRMED" for n in reply["nodes"]):
                    raise RuntimeError(f"Could not confirm resubmission of {task}. Check the logs and recovery volumes on A and B before continuing.")
            time.sleep(2)
        else:
            raise RuntimeError(f"{task} is still running. Rerun setup to check the same task.")
        saved = dict(wallet=wallet_id, key_ref=view["key_ref"], installation=[], mpc=True)
    else:
        def local(action, op, *args):
            reply = c.owner("local",action,op,"--local","A",*args)
            if action != "show" and reply.get("phase") != "COMPLETED":
                raise RuntimeError(f"Local HD {action} operation {op} is incomplete. Check the original operation before resuming setup.")
            return reply
        suffix = "-" + request_id if request_id else ""
        creation, verification = "creation-" + (request_id or "w1"), "verify-" + (request_id or "w1")
        wallet = local("create","C1"+suffix,"--creation",creation)["result"]["wallet_id"]
        original = c.root / "local-backup-input.json"
        if not original.exists():
            initial = local("show","Q1"+suffix,"--wallet",wallet)["wallet"]
            if server:
                server.register(c,server_file,"A",wallet,initial["key_ref"])
            save(original, initial["version"])
        at = ["--wallet",wallet,"--wallet-version",load(original)]
        destination = ["--destination",profile] if server else []
        backup = local("backup","P1"+suffix,*at,*destination)["result"]["package_hash"]
        local("verify","V1"+suffix,*at,"--creation",creation,"--verification",verification,"--backup-operation","P1"+suffix)
        ready = local("show","Q2"+suffix,"--wallet",wallet)["wallet"]
        saved = dict(wallet=wallet,key_ref=ready["key_ref"],mpc=False,
                     installation=["--creation",creation,"--verification",verification,"--wallet-version",
                                   str(ready["version"]),"--package-hash",backup])
    if server:
        field("Verified backups",server.destinations)
    save(checkpoint,saved)
    return saved


def ensure_agent(c, policy="W1.policy.json"):
    heading("Agent identity")
    agent = c.agent("agent", "status")
    if agent["locked"]:
        create = not (c.data / "agent-wallet/identity.json").exists()
        if create:
            if (c.root / policy).exists() or (c.root / "agent-key.json").exists():
                raise RuntimeError("An Agent record exists but the original identity is missing. Check the data directory.")
            print("Choose and confirm a passphrase to create and unlock the new local Agent identity.")
        else:
            print("Enter and confirm the original passphrase for this Agent identity to unlock it.")
        print("The signer stays active until you lock it or the process exits.")
        agent = c.start_agent(create)
    else:
        print("Using the active signing session for the local Agent.")
    field("Agent public key",agent["public_key"])
    if agent.get("expires_at"):
        print("This older signing session has an expiry time. To switch, lock the Agent and run wallet-cli agent unlock with the updated CLI.")
    show_command("Stop local signing",shlex.join(["wallet-cli",*getattr(c,"agent_prefix",()),"agent","lock"]))
    return agent


def bind(c, wallet, *, agent=None, agent_id=None):
    wid = wallet["wallet"]
    spec_file = c.root / ("policy.json" if agent_id else "W1.policy.json")
    manifest = c.root / ("manifest.b64" if agent_id else "W1.manifest.b64")
    if (manifest.exists() and not spec_file.is_file()) or ((c.root/"application.json").exists() and not manifest.is_file()):
        raise ValueError("Restore the original policy and manifest files before resuming setup.")
    if agent is None:
        agent = ensure_agent(c, spec_file.name)
    if not spec_file.exists():
        kind = ask("Authorized assets (eth-only / eth-usdc)","eth-only")
        if kind not in ("eth-only","eth-usdc"):
            raise ValueError("Unknown policy template.")
        spec = example("sepolia-" + kind)
        if agent_id:
            spec["agentID"] = agent_id
        recipient = ask("Full recipient address to allow")
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}",recipient):
            raise ValueError("Invalid recipient address.")
        days = int(ask("Policy validity in days","1"))
        if days < 1:
            raise ValueError("Policy validity must be greater than zero.")
        now = int(time.time() * 1000)
        spec.update(agentPublicKey=agent["public_key"],keyRef=wallet["key_ref"],notBefore=str(now-1000),expiresAt=str(now+days*86400000))
        spec["rules"]["chains"][0]["recipients"] = [recipient]
        save(spec_file,spec)
    spec = load(spec_file)
    if (spec["agentPublicKey"] != agent["public_key"] or spec["keyRef"] != wallet["key_ref"]
            or (agent_id and spec["agentID"] != agent_id)):
        raise ValueError("The Agent or wallet in the policy file does not match this setup.")
    if not (c.root/"installed.json").exists():
        policy_review(spec_file,wid,spec)
    if not manifest.exists():
        if ask("Review the policy, then type INSTALL") != "INSTALL":
            raise ValueError("Policy installation not confirmed.")
        c.owner("policy","compile",wid,"--local","A","--spec",spec_file,"--manifest",manifest,"--require-cancel-grant")
    application = c.root / "application.json"
    if not application.exists():
        save(application,"APP-"+uuid.uuid4().hex)
    app = load(application)
    extra = ["--policy","B"] if wallet["mpc"] else []
    done = c.root / "installed.json"
    if not done.exists():
        attempting = c.root / "install-attempt.json"
        if attempting.exists() and load(attempting) == app:
            try:
                save(done, c.owner("binding","install",app))
            except CLIError as exc:
                if exc.code not in {"AGENT_PROOF_REQUIRED","AGENT_PROOF_EXPIRED"}:
                    raise
                if exc.code == "AGENT_PROOF_EXPIRED":
                    c.owner("binding","retry-proof",app)
    if not done.exists():
        c.owner("binding","draft",app,"--local","A","--wallet",wid,"--manifest",manifest,*extra)
        try:
            response = c.owner("binding","read",app)
        except CLIError as exc:
            if exc.code != "AGENT_PROOF_EXPIRED":
                raise
            c.owner("binding","retry-proof",app)
            response = {"state":"DRAFT"}
        if response["state"] == "EXPIRED":
            save(application,"APP-"+uuid.uuid4().hex,replace=True)
            raise ValueError("The old draft expired. A new application ID was assigned to the same wallet. Rerun setup to continue.")
        if response["state"] not in {"PROVED","INSTALLED"}:
            heading("Verify Agent key ownership on A")
            field("Wallet",wid)
            field("Application",app)
            c.agent("agent","prove-binding","--application",app,"--environment","sepolia","--instance","A","--wallet",wid)
        # Read the signed proof into the Owner journal before attempting installation.
        if response["state"] != "PROVED":
            response = c.owner("binding","read",app)
        if response["state"] != "PROVED":
            raise RuntimeError("Proof of key ownership is unverified. Rerun setup to check the original application.")
        if wallet["installation"]:
            c.owner("binding","prepare",app,*wallet["installation"])
        save(attempting,app,replace=True)
        receipt = c.owner("binding","install",app)
        save(done,receipt)
    for attempt in range(6):
        try:
            visible = c.agent("wallet","list")["wallets"]
            if len(visible) != 1 or visible[0]["wallet_id"] != wid or visible[0]["agent_id"] != spec["agentID"]:
                raise RuntimeError("The wallet or identity reported by the Agent does not match this binding. Check the profile.")
            break
        except CLIError as exc:
            if exc.code != "POLICY_SYNC_PENDING" or attempt == 5:
                raise
            if attempt == 0:
                print("Policy installed. Waiting for A to sync.")
            time.sleep(2)
    q = c.agent("quota","--wallet",wid)
    view = c.agent("wallet","show","--wallet",wid)["wallet"]
    quota_summary(wid,q)
    heading("Wallet status")
    unlocks = []
    for side,lease in view["leases"].items():
        alias = "A" if side == "local" else "B"
        label = "Wallet share" if wallet["mpc"] else "Wallet"
        field("Node "+alias, f'Instance {lease["instance_state"]} · {label} {lease["wallet_state"]}')
        if lease.get("wallet_expires_at_ms"):
            field("Unlock expires",local_time(lease["wallet_expires_at_ms"]))
        if lease["wallet_state"] == "LOCKED":
            if wallet["mpc"]:
                unlocks.append(f"wallet-owner wallet unlock {wid} --node {alias} --operation U-{uuid.uuid4().hex[:10]} --seconds 1800")
            else:
                query = "Q-" + uuid.uuid4().hex[:10]
                unlocks.append(f"wallet-owner local show {query} --wallet {wid} --local A")
    if unlocks:
        prompt = ("Owner · Unlock locked shares for 30 minutes when needed" if wallet["mpc"]
                  else "Owner · Check the current version before local unlock")
        show_command(prompt,"\n  ".join(unlocks))
    prefix = ["wallet-cli",*getattr(c,"agent_prefix",())]
    show_command("Agent · Read-only wallet and quota checks",shlex.join([*prefix,"wallet","show","--wallet",wid]))
    print("  "+shlex.join([*prefix,"quota","--wallet",wid]))
    print("  In your AI session, load the agent-wallet Skill for this profile.")


def check_deployment(c, mpc):
    for path in (c.root/"wallet.json", c.root/"installed.json", c.data/"wallet-owner/owner.sqlite",
                 c.config/"agent-wallet/config.json"):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Missing deployment file {path}. Check --dir and complete the first wallet setup and binding.")
    first = load(c.root/"wallet.json")
    receipt = load(c.root/"installed.json")
    if not isinstance(first, dict) or not isinstance(first.get("mpc"), bool) or not isinstance(receipt, dict):
        raise ValueError("Invalid setup record for the first wallet. Check --dir.")
    installed = receipt if first["mpc"] else receipt.get("wallet")
    state = "POLICY_INSTALLED" if first["mpc"] else "ACTIVE"
    if (not isinstance(installed, dict) or installed.get("state") != state
            or not installed.get("wallet_id") or installed["wallet_id"] != first.get("wallet")):
        raise ValueError("The first wallet does not match the binding receipt. Check --dir.")
    for side in ("A", "B") if mpc else ("A",):
        pin = c.root/"registered"/side/"pin.json"
        registration = c.config/"wallet-owner"/(side + ".json")
        if not pin.is_file() or not registration.is_file():
            raise ValueError(f"Node {side} is not registered. MPC requires both A and B. Local HD requires only A.")
        identity = load(pin)
        record = load(registration)
        if (not isinstance(identity, dict) or not isinstance(record, dict)
                or identity.get("environment") != "sepolia" or identity.get("instance_id") != side
                or identity.get("role") != ROLES[side] or record.get("pin") != identity):
            raise ValueError(f"The registered identity of {side} differs from the original deployment.")
    return installed["wallet_id"]


def read_addition(folder):
    path = folder/"request.json"
    if folder.is_symlink() or path.is_symlink() or not path.is_file():
        raise ValueError(f"Check the wallet addition record at {path}.")
    req = load(path)
    if not isinstance(req, dict) or set(req) != {"version","profile","mpc","request_id","wallet_id"}:
        raise ValueError(f"Invalid wallet addition record at {path}.")
    wid = req["wallet_id"]
    if (req["version"] != 1 or req["profile"] != folder.name or not PROFILE_NAME.fullmatch(folder.name)
            or not isinstance(req["request_id"], str) or not re.fullmatch("[a-f0-9]{32}", req["request_id"])
            or not isinstance(req["mpc"], bool) or req["mpc"] != (wid is not None)
            or (wid is not None and (not isinstance(wid, str) or not WALLET_ID.fullmatch(wid)))):
        raise ValueError(f"Invalid wallet addition record at {path}.")
    return req


def addition_request(c, mpc, name, wallet_id, names, first):
    parent = c.root/"wallets"
    folder = parent/name
    if parent.is_symlink() or folder.is_symlink():
        raise ValueError("The wallet directory cannot be a symbolic link.")
    if folder.exists() and any(folder.iterdir()):
        req = read_addition(folder)
        if req["mpc"] != mpc or (wallet_id is not None and req["wallet_id"] != wallet_id):
            raise ValueError("This profile already has a record for another wallet or mode. Resume with the original command.")
        if name not in names and (folder/"agent-key.json").exists():
            raise ValueError("The original profile for this wallet is missing. Restore the original identity first.")
        return req
    data = c.data/"agent-wallet/profiles"/name
    if data.is_symlink() or data.parent.is_symlink() or (data/"agent-wallet").is_symlink():
        raise ValueError("The new wallet's Agent directory cannot be a symbolic link.")
    if name in names or ((data/"agent-wallet").exists() and any((data/"agent-wallet").iterdir())):
        raise ValueError(f"Profile {name} already exists. Choose an unused name for the new wallet.")
    request_id = uuid.uuid4().hex
    if mpc:
        if wallet_id is None:
            wallet_id = ask("New MPC wallet ID", "W-" + request_id[:12])
        if not WALLET_ID.fullmatch(wallet_id):
            raise ValueError("A wallet ID must start with a letter or digit and contain at most 128 letters, digits, dots, underscores, colons or hyphens.")
        if wallet_id == first:
            raise ValueError(f"Wallet {wallet_id} already exists.")
        for sibling in parent.glob("*/request.json"):
            other = read_addition(sibling.parent)
            created = sibling.parent/"wallet.json"
            if other["wallet_id"] == wallet_id or (created.exists() and load(created)["wallet"] == wallet_id):
                raise ValueError(f"Wallet {wallet_id} is already in use by profile {other['profile']}.")
    req = dict(version=1, profile=name, mpc=mpc, request_id=request_id, wallet_id=wallet_id)
    # Reserve the IDs before registering the new profile or sending any creation request.
    save(folder/"request.json", req)
    return req


def add_wallet(c, mpc, name, wallet_id=None, *, local_copy=None):
    if not PROFILE_NAME.fullmatch(name):
        raise ValueError("A profile name must start with a lowercase letter or digit. Use up to 48 lowercase letters, digits, underscores or hyphens.")
    first = check_deployment(c, mpc)
    server_file = backup_file(c.root)
    if local_copy is not None and not server_file:
        raise ValueError("--local-copy requires an attached S backup server.")
    try:
        names = c.cli("wallet-cli", "profile", "list")["profiles"]
    except CLIError as exc:
        if exc.code == "USAGE":
            raise ValueError("Update wallet-cli in the original deployment to a version that supports profiles.") from exc
        raise
    if not names:
        primary = ask(f"Name the Agent for the original wallet {first}", "primary")
        if primary == name or not PROFILE_NAME.fullmatch(primary):
            raise ValueError("Choose different valid profile names for the original and new identities.")
        c.select_agent(primary, names=names)
        names = [primary]
    req = addition_request(c, mpc, name, wallet_id, names, first)
    heading("Additional wallet")
    field("Original wallet",f"{first} · Profile {names[0]}")
    field("Wallet type","MPC" if mpc else "Local HD")
    field("Agent profile",name)
    field("Progress directory",c.root/"wallets"/name)
    role = "add-mpc" if mpc else "add-hd"
    show_command("Resume after an interruption",shlex.join(["python3","-B",str(HERE/"setup.py"),role,"--dir",str(c.root),"--profile",name]))
    # Decide before creating or unlocking the additional Agent. create_wallet
    # rechecks the saved choice immediately before the signed wallet operations.
    if server_file:
        backup_destination(c.root/"wallets"/name,server_file,local_copy)
    selected = c.cli("wallet-cli", "profile", "show" if name in names else "add", name)
    data = c.data/"agent-wallet/profiles"/name
    if (selected["name"] != name or selected["source"] != "managed" or Path(selected["data_home"]) != data
            or Path(selected["config_home"]) != c.config or data.is_symlink() or data.parent.is_symlink()):
        raise ValueError("Additional wallets require an independent Agent directory managed by this deployment and the original connection configuration.")
    # Keep the Owner vault and registry anchored at the original XDG roots.
    scoped = copy(c)
    scoped.root, scoped.data = c.root/"wallets"/name, data
    scoped.agent_prefix = ("--profile", name)
    status = scoped.agent("status")
    if status["state"] != "UNSEALED" or not status["identity_ready"]:
        raise ValueError("Unseal A in the original deployment before adding a wallet.")
    key = scoped.root/"agent-key.json"
    if key.exists() and load(key) != selected.get("key_id"):
        raise ValueError("The Agent identity differs from the one saved for this profile. Restore the original identity first.")
    agent = ensure_agent(scoped, "policy.json")
    save(key, agent["key_id"])
    request_id = req["request_id"]
    if (scoped.root/"installed.json").exists():
        print("Installation receipt saved. Checking the original wallet and quota.")
    elif not (scoped.root/"wallet.json").exists():
        if mpc:
            print("Submitting or checking the MPC key generation task on A and B", "CREATE-" + request_id, "· Wallet", req["wallet_id"])
        else:
            print("Creating or resuming a Local HD wallet on A and verifying its backup.")
    wallet = create_wallet(scoped, mpc, wallet_id=req["wallet_id"], request_id=request_id,server_file=server_file,local_copy=local_copy)
    print("Current wallet", wallet["wallet"], "· Profile", name)
    bind(scoped, wallet, agent=agent, agent_id="agent-" + request_id)


def local_backup(c, renew=None):
    if renew == "S" and (c.root/"S/connection.json").exists():
        raise ValueError("S is already initialized. Keep its identity and use restart-s to unseal it again.")
    req = prepare_owner(c,["S"],renew)
    setup_node(c.root,"S",req["S"],local=True,mpc=False)
    server = BackupServer((c.root/"S/connection.json").read_bytes())
    print("S stores encrypted recovery packages. Its default unseal session lasts one hour. When it expires, run restart-s on the S host.")
    return server


def restart_backup(root):
    folder = root/"S"
    for file in ("config.json","init.json","connection.json","deployment.json","tls/cert.pem","tls/key.pem"):
        if not (folder/file).is_file():
            raise ValueError(f"Missing original deployment file for S at {folder/file}.")
    server = BackupServer((folder/"connection.json").read_bytes())
    network = resource_name(root)
    name = network+"-s"
    command("docker","image","inspect",IMAGE,capture=True)
    if docker_running(name):
        stop_for_restart(network,"S",name)
    setup_node(root,"S",load(folder/"init.json"),local=server.endpoint["URL"]=="https://walletd-s:9444",mpc=False)


def attach_backup(root, renew):
    # Validate the existing deployment before installing updated clients or bootstrapping S.
    if not (root/"wallet.json").is_file() or not (root/"A/deployment.json").is_file():
        raise ValueError("add-backup requires an existing local wizard deployment. On separate hosts, run node-s, node-b, node-a and owner in that order.")
    existing = Clients(root,existing=True)
    mpc = load(root/"wallet.json")["mpc"]
    check_deployment(existing,mpc)
    sides = ["B","A"] if mpc else ["A"]
    for side in sides:
        for path in (root/(side+".init.json"),root/side/"config.json",root/side/"connection.json",
                     root/side/"deployment.json",root/"client-tls/cert.pem"):
            if not path.is_file():
                raise ValueError(f"Check the original deployment file {path} before connecting S.")
    c = Clients(root)
    build_images()
    server = local_backup(c,renew)
    for side in sides:
        setup_node(root,side,load(root/(side+".init.json")),local=True,mpc=mpc,backup=server,
                   restart=True,client_ca=(root/"client-tls/cert.pem").read_bytes())
    remember_backup(root,server)
    print("S connected. Existing backups stay in their original locations. New wallets will register each source node.")
    return c


def offline_archive(c, archive):
    heading("Offline recovery keys")
    if not archive:
        print('Back up your recovery keys on the Owner machine. Use a different passphrase from your Owner passphrase.')
        print('  wallet-owner recovery-keys export --archive "$HOME/wallet-keys-01.bin"')
        return
    path = archive.expanduser().absolute()
    if not path.exists():
        field("New archive",path)
        print("Choose an archive passphrase different from your Owner passphrase.",flush=True)
        # add-hd and add-mpc can reuse an older CLI that exits on a typing mistake.
        retry = {
            "SEPARATE_ARCHIVE_PASSPHRASE_REQUIRED": "That matches your Owner passphrase. Choose a different archive passphrase.",
            "ARCHIVE_PASSPHRASE_MISMATCH": "The archive passphrases do not match. Please try again.",
        }
        while True:
            try:
                c.owner("recovery-keys","export","--archive",path)
                break
            except CLIError as exc:
                if exc.code not in retry or not sys.stdin.isatty() or not sys.stderr.isatty():
                    raise
                print(retry[exc.code],file=sys.stderr)
    print("Enter the archive passphrase to verify the saved file.",flush=True)
    check = c.owner("recovery-keys","check","--archive",path)
    if check["not_in_archive"] or check["missing_locally"]:
        raise ValueError("The archive and local recovery keys do not match. The file was preserved. Review the differences and export to a new filename.")
    print("\n✓ Offline archive verified")
    field("Recovery keys",check["count"])
    field("Archive",path)
    field("SHA-256",check["digest"])
    print("  Store the archive and passphrase separately.")


def main():
    global VERBOSE
    parser = argparse.ArgumentParser(description=__doc__)
    roles = ("local-hd","local-mpc",*ADD_ROLES,"add-backup","restart-s","prepare","node-s","node-a","node-b","owner","launcher")
    parser.add_argument("role",nargs="?",choices=roles,help="Use add-mpc or add-hd to add a wallet or resume a previous request.")
    parser.add_argument("--renew-uninitialized", choices=ROLES, help="Reissue an expired initialization request after the operator confirms the node has never been initialized.")
    parser.add_argument("--with-backup", action="store_true",help="Deploy or connect S. Choose local copies when creating a wallet.")
    parser.add_argument("--local-copy",choices=("yes","no"),help="With S, also keep a local backup on each source node (yes) or use S only (no).")
    parser.add_argument("--recovery-archive",type=Path,help="Save and verify recovery keys with a passphrase different from the Owner passphrase. Existing files are never overwritten.")
    parser.add_argument("--dir",type=Path,default=Path.home()/".local/share/agent-wallet-sepolia-setup",
                        help="Deployment directory. Use the original directory to resume setup.")
    parser.add_argument("--profile", help="Name the first Agent or select a new profile for an additional wallet. Use the original name when resuming.")
    parser.add_argument("--verbose", action="store_true",help="Show full npm and Docker build output and active configuration mounts.")
    parser.add_argument("--wallet", help="New wallet ID for add-mpc. A assigns Local HD wallet IDs.")
    args = parser.parse_args()
    VERBOSE = args.verbose
    role = args.role or ask("Select this machine's role · " + " / ".join(roles))
    if role not in roles:
        parser.error("Unknown role.")
    if args.renew_uninitialized and role not in {"prepare","local-mpc","local-hd","add-backup"}:
        parser.error("This role cannot sign initialization requests.")
    if args.with_backup and role not in {"prepare","node-a","node-b","owner","local-mpc","local-hd"}:
        parser.error("This role does not use --with-backup. Additional wallets automatically use the configured S.")
    if args.recovery_archive and role not in {"local-mpc","local-hd","owner","add-backup",*ADD_ROLES}:
        parser.error("Use --recovery-archive on the Owner machine when creating a wallet or connecting S.")
    if role=="add-backup" and args.renew_uninitialized not in (None,"S"):
        parser.error("add-backup can only reissue the initialization request for S.")
    if args.renew_uninitialized=="S" and role!="add-backup" and not args.with_backup:
        parser.error("Add --with-backup to reissue the initialization request for S.")
    if args.profile is not None and (not args.profile or role not in {"local-mpc", "local-hd", "owner", *ADD_ROLES}):
        parser.error("--profile requires a name and is only available when creating or resuming a wallet.")
    if args.wallet is not None and role != "add-mpc":
        parser.error("--wallet is only available with add-mpc. A assigns Local HD wallet IDs.")
    root = args.dir.expanduser().resolve()
    if args.local_copy is not None and (role not in {"local-mpc","local-hd","owner",*ADD_ROLES} or
            not (args.with_backup or (root/"registered/S/connection.json").is_file() or (role in {"local-mpc","local-hd"} and (root/"S/connection.json").is_file()))):
        parser.error("--local-copy applies when creating a wallet with an attached S backup server.")
    if role in ("launcher","add-backup","restart-s", *ADD_ROLES) and not root.is_dir():
        parser.error("Use --dir to select an existing deployment directory.")
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    st = root.stat()
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("The deployment directory must belong to the current user and have permissions 0700.")
    with (root / "setup.lock").open("a+") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        heading("Sepolia setup")
        field("Task",role)
        field("Directory",root)
        if role == "launcher":
            install_agent_launcher(root)
            return
        if role == "restart-s":
            restart_backup(root)
            return
        if role in ADD_ROLES:
            name = args.profile or ask("New Agent profile name (use the original name to resume)")
            c = Clients(root, existing=True)
            add_wallet(c, role == "add-mpc", name, args.wallet,local_copy=args.local_copy)
            offline_archive(c,args.recovery_archive)
            return
        if role == "add-backup":
            c = attach_backup(root,args.renew_uninitialized)
            offline_archive(c,args.recovery_archive)
            return
        if role.startswith("node-"):
            side = role[-1].upper()
            build_images()
            raw = verified_file(f"Owner initialization request for {side}")
            init = json.loads(raw)
            owner_id = fingerprint(b"agent-wallet/ed25519-key-id/v1\0" + bytes.fromhex(init["owner_public_key"]))
            print("Owner fingerprint in the request",owner_id)
            if ask("Owner fingerprint displayed on the management machine").lower() != owner_id:
                raise ValueError("Owner identity mismatch.")
            server = BackupServer(verified_file("Public connection file for S")) if args.with_backup else None
            mpc = side=="B" or (side=="A" and ask("Wallet mode (mpc / local-hd)","mpc")=="mpc")
            setup_node(root,side,init,local=False,mpc=mpc,backup=server,restart=args.with_backup)
            return
        c = Clients(root)
        if role != "prepare":
            c.select_agent(args.profile)
        server = None
        if role in {"local-hd","local-mpc","prepare"}:
            sides = ["A"] if role=="local-hd" else ["B","A"]
            if role!="prepare":
                build_images()
            if role=="prepare":
                prepare_owner(c,(["S"] if args.with_backup else [])+sides,args.renew_uninitialized)
                return
            if args.with_backup or (root/"S/connection.json").exists():
                server = local_backup(c,args.renew_uninitialized)
            for side in sides:
                req = prepare_owner(c,[side],args.renew_uninitialized)
                info = setup_node(root,side,req[side],local=True,mpc=len(sides)>1,backup=server,
                                  client_ca=(root/"client-tls/cert.pem").read_bytes(),peer_url="https://walletd-b:9446")
                connect(c,info)
            mpc=len(sides)>1
        else:
            print("Current Owner fingerprint",c.owner("init")["key_id"])
            if args.with_backup:
                server = BackupServer(verified_file("Public connection file for S"))
            mode = ask("Wallet mode (mpc / local-hd)","mpc")
            if mode not in {"mpc","local-hd"}:
                raise ValueError("Unknown wallet mode.")
            mpc = mode == "mpc"
            for side in (["A","B"] if mpc else ["A"]):
                if ask(side+" connection details (file / manual)","file")=="manual":
                    info = {"side":side,"owner":ask(side+" Owner HTTPS URL"),"pin":verified_file("owner-pin file").decode(),
                            "ca":verified_file("Trusted CA").decode()}
                else:
                    info=json.loads(verified_file(side+" public connection file"))
                if info["side"]!=side:
                    raise ValueError("The node role in the connection file does not match.")
                connect(c,info)
        if server:
            remember_backup(root,server)
        install_agent_launcher(root)
        bind(c,create_wallet(c,mpc,server_file=backup_file(root),local_copy=args.local_copy))
        offline_archive(c,args.recovery_archive)


if __name__=="__main__":
    os.umask(0o077)
    try:
        main()
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError,KeyboardInterrupt,EOFError) as exc:
        sys.exit(f"Setup paused. {exc}")
