# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""crypto.py - keys, hashing, canonical JSON.

Three keys, three roles:
  * K_retire   - signs the sealed constitution once at genesis, then its private half is destroyed.
                 No key exists afterwards that can re-sign a changed constitution.
  * operating  - the entity's own key. Signs every chain block it writes. Lives in the entity home.
  * DRI        - the person accountable for the entity. Signs genesis, charter and code amendments,
                 approvals and resumes. Encrypted with a passphrase the agent process never holds
                 while it is talking.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canon(obj) -> bytes:
    """Deterministic JSON bytes: the only form that is ever hashed or signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha512(b: bytes) -> str:
    return hashlib.sha512(b).hexdigest()


def fingerprint(pub_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16]


def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def pub_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def sign(key: Ed25519PrivateKey, data: bytes) -> str:
    return key.sign(data).hex()


def verify(pubkey_hex: str, data: bytes, sig_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).verify(bytes.fromhex(sig_hex), data)
        return True
    except (InvalidSignature, ValueError):
        return False


MIN_PASSPHRASE = 12
# bcrypt-pbkdf rounds for a passphrase-protected key (OpenSSH key format). 128 rounds take about 0.7 s
# on a desktop, per guess, where the PKCS8 default used before 0.1.1 was PBKDF2 at 2048 iterations.
KDF_ROUNDS = 128


def key_bytes(key: Ed25519PrivateKey, passphrase: str | None) -> bytes:
    if not passphrase:
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    enc = serialization.PrivateFormat.OpenSSH.encryption_builder().kdf_rounds(KDF_ROUNDS).build(passphrase.encode())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, enc)


def weakly_wrapped(path: Path) -> bool:
    """True for a passphrase key in the pre-0.1.1 PKCS8 wrapping (PBKDF2, 2048 iterations)."""
    return b"BEGIN ENCRYPTED PRIVATE KEY" in Path(path).read_bytes()


def save_key(key: Ed25519PrivateKey, path: Path, passphrase: str | None = None) -> None:
    pem = key_bytes(key, passphrase)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists():
        raise FileExistsError(f"refusing to overwrite a key: {path}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)


def load_key(path: Path, passphrase: str | None = None) -> Ed25519PrivateKey:
    data = Path(path).read_bytes()
    pw = passphrase.encode() if passphrase else None
    if b"BEGIN OPENSSH PRIVATE KEY" in data:
        try:
            key = serialization.load_ssh_private_key(data, password=pw)
        except ValueError as exc:  # a wrong passphrase reads as "broken checksum"
            raise ValueError("Bad decrypt: the passphrase did not open the key") from exc
    else:
        key = serialization.load_pem_private_key(data, password=pw)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 key")
    return key
