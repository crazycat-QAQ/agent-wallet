"""Public S connection details, walletd backup destinations and Owner grants."""
import hashlib
import json
import ssl
from urllib.parse import urlsplit


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


class BackupServer:
    def __init__(self, raw, *, local_copy=True):
        self.raw = raw
        self.digest = sha256(raw)
        try:
            info = json.loads(raw)
            service = json.loads(info["pin"])
            for endpoint in (info["owner"], info["backup"]):
                u = urlsplit(endpoint)
                if (u.scheme != "https" or not u.hostname or u.path or u.query or u.fragment
                        or u.username is not None or u.password is not None or u.port == 0):
                    raise ValueError()
            if (info["side"] != "S" or service["InstanceID"] != "S" or service["NodeRole"] != "backup"
                    or service["Environment"] != "sepolia" or not info["ca"] or service["CredentialVersion"] < 1):
                raise ValueError()
            public = bytes(service["PublicKey"])
            if len(public) != 32 or sha256(b"agent-wallet/ed25519-key-id/v1\0" + public) != bytes(service["KeyID"]).hex():
                raise ValueError()
            cert = ssl.PEM_cert_to_DER_cert(info["certificate"])
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
            raise ValueError("Invalid address, identity or certificate in the connection file for S.") from exc
        # Keep the exact field order of walletd's recovery.Endpoint and DeviceIdentity.
        self.endpoint = dict(URL=info["backup"], CertificateSHA256=sha256(cert),
                             Service=service, GrantVersion=1, LocalAlso=local_copy)
        self.profile = sha256(b"walletd/backup/endpoint/v1\0" + json.dumps(self.endpoint, separators=(",", ":")).encode())

    @property
    def destinations(self):
        return "S and the source node" if self.endpoint["LocalAlso"] else "S only"

    def configure(self, config):
        # A and B can accept either Owner-selected destination without restarting
        # for each wallet. Both IDs pin the same S identity, URL and certificate.
        endpoints = config.setdefault("backup_endpoints", [])
        allowed = [dict(self.endpoint, LocalAlso=keep) for keep in (True, False)]
        if any(ep["Service"]["InstanceID"] == "S" and ep not in allowed for ep in endpoints):
            raise ValueError("A different identity or URL is already configured for S. Check the original service. The configuration was not overwritten.")
        missing = [ep for ep in allowed if ep not in endpoints]
        endpoints.extend(missing)
        return bool(missing)

    def register(self, c, path, side, wallet, key_ref):
        # Older Owner clients support the original dual-copy profile implicitly.
        options = [] if self.endpoint["LocalAlso"] else ["--local-copy", "no"]
        reply = c.owner("backup","register",wallet,"--node",side,"--key-ref",key_ref,
                        "--server",path,"--fingerprint",self.digest,*options)
        if (reply.get("state") != "BACKUP_REGISTERED" or reply.get("profile") != self.profile
                or reply.get("instance_id") != side or reply.get("wallet_id") != wallet or reply.get("server") != "S"):
            raise ValueError(f"The backup registration returned by S for {side}/{wallet} does not match this request.")
        print(f"S registered {side}/{wallet} · Required backup locations  {self.destinations}")
