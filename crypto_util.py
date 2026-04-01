"""NaCl sealed box: encrypt with recipient public key only; decrypt with secret key."""

from __future__ import annotations

import base64

from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox


def generate_keypair() -> tuple[bytes, bytes]:
    sk = PrivateKey.generate()
    pk = sk.public_key
    return sk.encode(), pk.encode()


def public_key_b64_from_secret(secret_key: bytes) -> str:
    sk = PrivateKey(secret_key)
    return b64encode(sk.public_key.encode())


def b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def encrypt_for_public_key(public_key: bytes, plaintext: str) -> bytes:
    pk = PublicKey(public_key)
    return SealedBox(pk).encrypt(plaintext.encode("utf-8"))


def decrypt_with_secret_key(secret_key: bytes, ciphertext: bytes) -> str:
    sk = PrivateKey(secret_key)
    return SealedBox(sk).decrypt(ciphertext).decode("utf-8")


def parse_public_key(b64: str) -> bytes:
    raw = b64decode(b64.strip())
    if len(raw) != PublicKey.SIZE:
        raise ValueError("Invalid public key length")
    return raw


def try_decrypt(secret_key: bytes, b64_ciphertext: str) -> str:
    try:
        ct = b64decode(b64_ciphertext.strip())
    except Exception as e:
        raise ValueError("Invalid base64") from e
    try:
        return decrypt_with_secret_key(secret_key, ct)
    except CryptoError as e:
        raise ValueError("Decryption failed (wrong key or corrupted data)") from e
