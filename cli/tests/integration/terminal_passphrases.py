"""Run after building the CLIs. All identities and signer sockets are disposable."""
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import tempfile


CLI = Path(__file__).resolve().parents[2]
AGENT = ["node", os.environ.get("WALLET_AGENT", CLI / "agent/dist/main.js")]
OWNER = ["node", os.environ.get("WALLET_OWNER", CLI / "owner/dist/main.js")]
SECRET, TYPO = b" fixture phrase ", b"fixture phrase"


def interactive(env, args, prompts, *, absent=None, exit_code=0, mismatches=0):
    master, slave = pty.openpty()
    process = subprocess.Popen([*args, "--json"], stdin=slave, stderr=slave, stdout=subprocess.PIPE, env=env)
    try:
        transcript = b""
        for prompt, value in prompts:
            received = b""
            while not received.endswith(prompt):
                if not select.select([master], [], [], 10)[0]:
                    raise AssertionError(f"Missing terminal prompt {prompt!r}")
                received += os.read(master, 4096)
            transcript += received
            if absent:
                assert not absent.exists(), "Identity saved before confirmation"
            os.write(master, value)
        stdout, _ = process.communicate(timeout=10)
        while select.select([master], [], [], 0)[0]:
            transcript += os.read(master, 4096)
        assert TYPO not in transcript + stdout, "Passphrase echoed"
        assert process.returncode == exit_code
        assert transcript.count(b"do not match") == mismatches
        return json.loads(stdout)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(slave)
        os.close(master)


def pair(label, first=SECRET, second=SECRET):
    return [(label, first + b"\n"), (b"Confirm " + label, second + b"\n")]


def run(root):
    env = dict(os.environ, XDG_DATA_HOME=str(root), XDG_CONFIG_HOME=str(root))
    agent = b"Agent passphrase: "
    owner = b"Owner passphrase: "
    for command, label, path in [
        ([*AGENT, "agent", "init"], agent, root / "agent-wallet/identity.json"),
        ([*OWNER, "init"], owner, root / "wallet-owner/owner.sqlite"),
    ]:
        interactive(env, command, [(label, SECRET + b"\n"), (b"Confirm " + label, b"\x03")],
                    absent=path, exit_code=1)
        assert not path.exists()
        interactive(env, command, pair(label, TYPO) + pair(label), absent=path, mismatches=1)
        assert path.is_file()

    # Export still prompts for only one pair per secret, even with the Owner-specific rule.
    archive = root / "offline.bin"
    exported = interactive(env, [*OWNER, "recovery-keys", "export", "--archive", archive],
                           pair(owner) + [(b"New archive passphrase (must differ from your Owner passphrase): ", TYPO + b"\n"),
                                          (b"Confirm archive passphrase: ", TYPO + b"\n")],
                           absent=archive, exit_code=1)
    assert exported["error"]["code"] == "NO_RECOVERY_KEYS"

    # A matching but incorrect pair must still fail authentication.
    wrong = interactive(env, [*AGENT, "agent", "unlock"], pair(agent, TYPO, TYPO), exit_code=1)
    assert wrong["error"]["code"] == "IDENTITY_UNLOCK_FAILED"
    public = interactive(env, [*AGENT, "agent", "public"], pair(agent))
    try:
        unlocked = interactive(env, [*AGENT, "agent", "unlock"], pair(agent, SECRET, TYPO) + pair(agent), mismatches=1)
        assert unlocked["locked"] is False and public["key_id"] == unlocked["key_id"]
    finally:
        subprocess.run([*AGENT, "agent", "lock"], env=env, capture_output=True, timeout=10, check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp).resolve())
    print("Terminal passphrase checks passed")
