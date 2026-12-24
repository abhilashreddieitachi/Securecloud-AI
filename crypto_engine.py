"""Policy-driven envelope encryption.

Every file: AES-256-GCM with a fresh data key.
Confidential / restricted files: + ChaCha20-Poly1305 outer layer with a 2nd key.
All data keys are wrapped with the server RSA-3072-OAEP key. The private key
is stored scrypt+AES-256 encrypted under MASTER_KEY_PASSPHRASE.
"""
import hashlib
import json
import os

from Crypto.Cipher import AES, ChaCha20_Poly1305, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


class IntegrityError(Exception):
    pass


class KeyManager:
    def __init__(self, key_dir: str, passphrase: str, bits: int = 3072):
        if not passphrase:
            raise ValueError("MASTER_KEY_PASSPHRASE must be set")
        os.makedirs(key_dir, exist_ok=True)
        path = os.path.join(key_dir, "server_rsa.pem")
        if os.path.exists(path):
            with open(path, "rb") as fh:
                self._key = RSA.import_key(fh.read(), passphrase=passphrase)
        else:
            self._key = RSA.generate(bits)
            pem = self._key.export_key(passphrase=passphrase, pkcs=8,
                                       protection="scryptAndAES256-CBC")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(pem)

    def wrap(self, data: bytes) -> bytes:
        return PKCS1_OAEP.new(self._key.publickey(), hashAlgo=SHA256).encrypt(data)

    def unwrap(self, data: bytes) -> bytes:
        return PKCS1_OAEP.new(self._key, hashAlgo=SHA256).decrypt(data)


class EnvelopeCipher:
    def __init__(self, keys: KeyManager):
        self.keys = keys

    def encrypt(self, plaintext: bytes, layers):
        """layers: list like ["AES-256-GCM"] or ["AES-256-GCM", "ChaCha20-Poly1305"].
        Returns (ciphertext, wrapped_key, meta_json)."""
        keys, meta, data = b"", [], plaintext
        for algo in layers:
            k = get_random_bytes(32)
            if algo == "AES-256-GCM":
                c = AES.new(k, AES.MODE_GCM)
            elif algo == "ChaCha20-Poly1305":
                c = ChaCha20_Poly1305.new(key=k)
            else:
                raise ValueError(algo)
            data, tag = c.encrypt_and_digest(data)
            meta.append({"algo": algo, "nonce": c.nonce.hex(), "tag": tag.hex()})
            keys += k
        return data, self.keys.wrap(keys), json.dumps(meta)

    def decrypt(self, ciphertext: bytes, wrapped_key: bytes, meta_json: str) -> bytes:
        keys = self.keys.unwrap(wrapped_key)
        meta = json.loads(meta_json)
        data = ciphertext
        for i in reversed(range(len(meta))):
            m, k = meta[i], keys[32 * i:32 * (i + 1)]
            nonce, tag = bytes.fromhex(m["nonce"]), bytes.fromhex(m["tag"])
            c = AES.new(k, AES.MODE_GCM, nonce=nonce) if m["algo"] == "AES-256-GCM" \
                else ChaCha20_Poly1305.new(key=k, nonce=nonce)
            try:
                data = c.decrypt_and_verify(data, tag)
            except ValueError as exc:
                raise IntegrityError(f"{m['algo']} authentication failed") from exc
        return data


def split_fragments(data: bytes, n: int):
    size = -(-len(data) // n) or 1
    frags = [data[i * size:(i + 1) * size] for i in range(n)]
    return frags, [hashlib.sha256(f).hexdigest() for f in frags]
