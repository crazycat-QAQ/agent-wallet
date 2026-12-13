"""Read-only verification of all public shared v1 answers; Python + OpenSSL."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
for script in ("messages_reference.py", "instance_init_reference.py", "ed25519_reference.py",
               "credential_rotation_reference.py", "authentication_reference.py",
               "replay_reference.py", "shared_reference.py"):
    subprocess.run([sys.executable, "-B", str(ROOT / script)], check=True)
