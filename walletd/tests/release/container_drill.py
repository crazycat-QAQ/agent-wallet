"""Run the W1 release drill using a local image and two Linux Go test binaries."""
import argparse
import json
from pathlib import Path
import subprocess
import time
import uuid

BUILDER = "golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff"
ROLES = ("backup", "policy", "local")


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("composition_test", type=Path)
    parser.add_argument("permissions_test", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    prefix = "aw-rc-" + uuid.uuid4().hex[:10]
    anchor, driver = prefix + "-net", prefix + "-driver"
    volumes, containers, processes = [], [], []
    mounts = []
    # Resolve the local tag once. Container creation selects the arm64 platform.
    image = docker("image", "inspect", "--format", "{{.Id}}", args.image,
                   stdout=subprocess.PIPE, text=True).stdout.strip()
    try:
        # Only the fixture controller can access all three private volumes.
        for role in (*ROLES, "control"):
            vol = prefix + "-" + role
            docker("volume", "create", vol, stdout=subprocess.DEVNULL)
            volumes.append(vol)
            mounts.extend(["-v", f"{vol}:/drill/{role}"])
        docker("run", "--rm", "--network", "none", *mounts, BUILDER, "sh", "-ec",
               "chown 31001:31003 /drill/*; chmod 0711 /drill/*")
        docker("run", "-d", "--name", anchor, "--network", "none", BUILDER, "sleep", "900", stdout=subprocess.DEVNULL)
        containers.append(anchor)
        # The compiled fixture locates protocol vectors at the checkout path.
        # Copy them through the CLI so the daemon never mounts the host checkout.
        docker("create", "--name", driver, "--network", "container:" + anchor,
               "--user", "31001:31003", "--workdir", str(root), "-e", "WALLETD_CONTAINER_DRILL=1", *mounts,
               BUILDER, "/runner", "-test.run=^TestReleaseContainerW1$", "-test.timeout=7m", "-test.v",
               stdout=subprocess.DEVNULL)
        containers.append(driver)
        docker("cp", str(args.composition_test.resolve()), driver + ":/runner")
        docker("cp", str(root / "protocol"), f"{driver}:{root}/protocol")
        proc = subprocess.Popen(["docker", "start", "-a", driver])
        processes.append(proc)

        def wait_marker(name):
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"W1 fixture exited at {name} ({proc.returncode})")
                check = subprocess.run(["docker", "exec", driver, "test", "-f", "/drill/control/" + name],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if check.returncode == 0:
                    return
                time.sleep(.3)
            raise TimeoutError(name)

        wait_marker("installed")
        role_image = None
        for phase in ("installed", "restart"):
            if phase == "restart":
                wait_marker(phase)
                docker("stop", *(prefix + "-" + r for r in ROLES), stdout=subprocess.DEVNULL)
                for child in processes[1:]:
                    if child.wait(timeout=40):
                        raise RuntimeError("unclean walletd shutdown")
            for role in ROLES:
                name = prefix + "-" + role
                if phase == "installed":
                    docker("create", "--platform", "linux/arm64", "-i", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                           "--name", name, "--network", "container:" + anchor, "-v", name + ":/var/lib/walletd",
                           image, "run", "--config", "/var/lib/walletd/config.json", "--password-fd", "0",
                           stdout=subprocess.DEVNULL)
                    containers.append(name)
                actual = docker("inspect", "--format", "{{.Image}}", name, capture_output=True, text=True).stdout.strip()
                if role_image is None:
                    role_image = actual
                if role_image != actual:
                    raise RuntimeError("role containers use different images")
                child = subprocess.Popen(["docker", "start", "-ai", name], stdin=subprocess.PIPE,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                processes.append(child)
                child.stdin.write(b"CANARY-local-node-password")
                child.stdin.close()
                deadline = time.monotonic() + 35
                # Logs include earlier startups after a restart; require the new one.
                while time.monotonic() < deadline:
                    res = docker("logs", name, capture_output=True, text=True)
                    statuses = [json.loads(line) for line in res.stdout.splitlines() if line.startswith("{")]
                    if child.poll() is not None:
                        raise RuntimeError(f"{role} exited: {res.stderr[-500:]}")
                    if len(statuses) >= (2 if phase == "restart" else 1):
                        status = statuses[-1]
                        if status["node_role"] != role or not status["identity_ready"]:
                            raise RuntimeError(f"unexpected role/state for {role}")
                        print(phase, role, "image-id", image, "container-image", actual, status["state"], flush=True)
                        break
                    time.sleep(.2)
                else:
                    raise TimeoutError(f"{role} startup")
            # Exercise the real deployment filesystem and sockets from the Agent UID.
            docker("exec", "--user", "31002:31003", driver, "sh", "-ec",
                   'test ! -r /drill/local/data/walletd.db; test ! -w /drill/local/config.json; '
                   'curl -fsS --unix-socket /drill/local/run/agent.sock http://unix/live >/dev/null; '
                   'if curl -fsS --unix-socket /drill/local/run/admin.sock http://unix/live 2>/dev/null; then exit 1; fi')
            docker("exec", driver, "touch", f"/drill/control/{phase}.ok")
        if proc.wait(timeout=135):
            raise RuntimeError("W1 production drill failed")
        permissions = prefix + "-permissions"
        docker("create", "--name", permissions, "--network", "none", "-e", "WALLETD_ISOLATION_TEST=1",
               BUILDER, "/permissions.test", "-test.run=^TestDedicatedUserIsolation$", "-test.v",
               stdout=subprocess.DEVNULL)
        containers.append(permissions)
        docker("cp", str(args.permissions_test.resolve()), permissions + ":/permissions.test")
        docker("start", "-a", permissions)
    finally:
        for name in reversed(containers):
            subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for proc in processes:
            proc.wait(timeout=20)
        for vol in volumes:
            subprocess.run(["docker", "volume", "rm", vol], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
