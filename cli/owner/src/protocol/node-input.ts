import { CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import type { Pin } from "../nodes/registry.js";

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Chacha20Poly1305(),
});

// The caller supplies the action-specific HPKE context and permitted secret slots.
export async function sealNodeInput(pin: Pin, info: Buffer, password: Buffer, recovery: Buffer) {
  const recipientPublicKey = await suite.kem.deserializePublicKey(
    Buffer.from(pin.recipient_public_key, "base64"),
  );
  const plain = Buffer.alloc(4 + password.length + recovery.length);
  plain.writeUInt16BE(password.length);
  password.copy(plain, 2);
  plain.writeUInt16BE(recovery.length, 2 + password.length);
  recovery.copy(plain, 4 + password.length);
  try {
    const { enc, ct } = await suite.seal({ recipientPublicKey, info }, plain);
    const version = Buffer.alloc(4);
    version.writeUInt32BE(pin.recipient_version);
    return Buffer.concat([
      version,
      Buffer.from(pin.recipient_id, "hex"),
      Buffer.from(enc),
      Buffer.from(ct),
    ]);
  } finally {
    plain.fill(0);
  }
}
