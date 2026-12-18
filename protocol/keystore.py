"""Encrypted local client key store, one-time key pool, TOFU pinning, and safety numbers (SPEC Section 14.2)."""

from __future__ import annotations

import hashlib
import os
import secrets
from collections.abc import Iterator, MutableMapping
from pathlib import Path
from typing import Any

import cbor2
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from crypto.aead import aead_decrypt, aead_encrypt
from crypto.base import AuthenticationError, KEM
from crypto.signatures.base import Signature
from protocol.encoding import enc
from protocol.errors import (
    ERR_AEAD_TAG_FAILED,
    ERR_KEY_CONSUMED_OR_MISSING,
    ERR_KEY_PINNING_VIOLATION,
    ERR_MALFORMED_FRAME,
    KeyStoreError,
)
from protocol.handshake import LocalPrekey
from protocol.session import wipe_bytearray

KEYSTORE_MAGIC = b"QCKS1"
DEFAULT_SCRYPT_N = 2**14
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
DEFAULT_REPLENISH_THRESHOLD = 5


def _derive_storage_key(
    passphrase: str | bytes,
    salt: bytes,
    n: int,
    r: int,
    p: int,
) -> bytes:
    if isinstance(passphrase, str):
        secret = passphrase.encode("utf-8")
    elif isinstance(passphrase, (bytes, bytearray)):
        secret = bytes(passphrase)
    else:
        raise KeyStoreError("Passphrase must be str or bytes.", code=ERR_MALFORMED_FRAME)

    if not secret:
        raise KeyStoreError("Passphrase cannot be empty.", code=ERR_MALFORMED_FRAME)

    kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
    return kdf.derive(secret)


def compute_safety_number(
    dsa_pk_a: bytes,
    dsa_pk_b: bytes,
    *,
    groups: int = 6,
    digits_per_group: int = 5,
) -> str:
    """Compute a symmetric human-readable safety number (fingerprint) for two identity keys."""
    if not isinstance(dsa_pk_a, (bytes, bytearray)) or not dsa_pk_a:
        raise KeyStoreError("Identity public key A must be non-empty bytes.", code=ERR_MALFORMED_FRAME)
    if not isinstance(dsa_pk_b, (bytes, bytearray)) or not dsa_pk_b:
        raise KeyStoreError("Identity public key B must be non-empty bytes.", code=ERR_MALFORMED_FRAME)

    ordered = sorted((bytes(dsa_pk_a), bytes(dsa_pk_b)))
    seed = enc(b"QuantumChat-safety-number-v1", ordered[0], ordered[1])

    # Expand deterministically via SHA-256 chaining so each group gets 4 bytes (32-bit int).
    needed_bytes = groups * 4
    digest_stream = bytearray()
    block = hashlib.sha256(seed).digest()
    while len(digest_stream) < needed_bytes:
        digest_stream.extend(block)
        block = hashlib.sha256(block + seed).digest()

    mod = 10**digits_per_group
    parts: list[str] = []
    for i in range(groups):
        chunk = int.from_bytes(digest_stream[i * 4 : (i + 1) * 4], "big")
        parts.append(f"{chunk % mod:0{digits_per_group}d}")
    return " ".join(parts)


class _PersistentPrekeyPool(MutableMapping[str, LocalPrekey]):
    """MutableMapping view over ClientKeyStore's one-time keys that auto-saves on pop/delete."""

    def __init__(self, store: ClientKeyStore) -> None:
        self._store = store

    def __getitem__(self, key_id: str) -> LocalPrekey:
        return self._store.one_time_keys[key_id]

    def __setitem__(self, key_id: str, value: LocalPrekey) -> None:
        self._store.one_time_keys[key_id] = value
        if self._store.path is not None and self._store._passphrase is not None:
            self._store.save()

    def __delitem__(self, key_id: str) -> None:
        del self._store.one_time_keys[key_id]
        if self._store.path is not None and self._store._passphrase is not None:
            self._store.save()

    def __iter__(self) -> Iterator[str]:
        return iter(self._store.one_time_keys)

    def __len__(self) -> int:
        return len(self._store.one_time_keys)


class ClientKeyStore:
    """Passphrase-encrypted client key store (ML-DSA secret key, KEM prekey pool, TOFU contacts)."""

    def __init__(
        self,
        user_id: str,
        display_name: str,
        sig_name: str,
        dsa_pk: bytes,
        dsa_sk: bytes | bytearray,
        *,
        one_time_keys: dict[str, LocalPrekey] | None = None,
        pinned_contacts: dict[str, bytes] | None = None,
        path: Path | str | None = None,
        passphrase: str | bytes | None = None,
        scrypt_n: int = DEFAULT_SCRYPT_N,
        scrypt_r: int = DEFAULT_SCRYPT_R,
        scrypt_p: int = DEFAULT_SCRYPT_P,
    ) -> None:
        self.user_id = user_id
        self.display_name = display_name
        self.sig_name = sig_name
        self.dsa_pk = bytes(dsa_pk)
        self.dsa_sk = bytearray(dsa_sk)
        self.one_time_keys: dict[str, LocalPrekey] = (
            dict(one_time_keys) if one_time_keys is not None else {}
        )
        self.pinned_contacts: dict[str, bytes] = (
            {k: bytes(v) for k, v in pinned_contacts.items()}
            if pinned_contacts is not None
            else {}
        )
        self.path: Path | None = Path(path) if path is not None else None
        self._passphrase: str | bytes | None = passphrase
        self._scrypt_n = scrypt_n
        self._scrypt_r = scrypt_r
        self._scrypt_p = scrypt_p

    @classmethod
    def create(
        cls,
        path: Path | str,
        passphrase: str | bytes,
        user_id: str,
        display_name: str,
        sig: Signature,
        *,
        scrypt_n: int = DEFAULT_SCRYPT_N,
        scrypt_r: int = DEFAULT_SCRYPT_R,
        scrypt_p: int = DEFAULT_SCRYPT_P,
    ) -> ClientKeyStore:
        """Create a new identity key store and persist it encrypted to ``path``."""
        dsa_pk, dsa_sk = sig.keygen()
        store = cls(
            user_id=user_id,
            display_name=display_name,
            sig_name=sig.name,
            dsa_pk=dsa_pk,
            dsa_sk=dsa_sk,
            path=path,
            passphrase=passphrase,
            scrypt_n=scrypt_n,
            scrypt_r=scrypt_r,
            scrypt_p=scrypt_p,
        )
        store.save(path=path, passphrase=passphrase)
        return store

    def save(
        self,
        path: Path | str | None = None,
        passphrase: str | bytes | None = None,
    ) -> Path:
        """Encrypt and atomically persist the key store using scrypt + AES-256-GCM."""
        target = Path(path) if path is not None else self.path
        secret = passphrase if passphrase is not None else self._passphrase
        if target is None:
            raise KeyStoreError("No file path configured for key store.", code=ERR_MALFORMED_FRAME)
        if secret is None:
            raise KeyStoreError("No passphrase provided for key store.", code=ERR_MALFORMED_FRAME)

        self.path = target
        self._passphrase = secret

        payload = {
            "version": 1,
            "user_id": self.user_id,
            "display_name": self.display_name,
            "sig_name": self.sig_name,
            "dsa_pk": self.dsa_pk,
            "dsa_sk": bytes(self.dsa_sk),
            "one_time_keys": {
                kid: {
                    "kem_name": rec.kem_name,
                    "kem_pk": rec.kem_pk,
                    "kem_sk": bytes(rec.kem_sk),
                    "signature": rec.signature,
                }
                for kid, rec in self.one_time_keys.items()
            },
            "pinned_contacts": dict(self.pinned_contacts),
        }
        plaintext = cbor2.dumps(payload)

        salt = os.urandom(16)
        nonce = os.urandom(12)
        aad = enc(KEYSTORE_MAGIC, salt, self._scrypt_n, self._scrypt_r, self._scrypt_p)
        key = bytearray(_derive_storage_key(secret, salt, self._scrypt_n, self._scrypt_r, self._scrypt_p))
        try:
            ct_tag = aead_encrypt(bytes(key), nonce, plaintext, aad)
        finally:
            wipe_bytearray(key)

        envelope = {
            "magic": KEYSTORE_MAGIC,
            "kdf": "scrypt",
            "n": self._scrypt_n,
            "r": self._scrypt_r,
            "p": self._scrypt_p,
            "salt": salt,
            "nonce": nonce,
            "ciphertext_tag": ct_tag,
        }

        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_suffix(target.suffix + ".tmp")
        tmp_path.write_bytes(cbor2.dumps(envelope))
        tmp_path.replace(target)
        return target

    @classmethod
    def load(cls, path: Path | str, passphrase: str | bytes) -> ClientKeyStore:
        """Load and decrypt a key store from ``path``; fails on wrong passphrase or tampering."""
        target = Path(path)
        if not target.is_file():
            raise KeyStoreError(f"Key store file not found: {target}", code=ERR_MALFORMED_FRAME)

        try:
            envelope = cbor2.loads(target.read_bytes())
        except Exception as exc:
            raise KeyStoreError(f"Malformed key store envelope: {exc}", code=ERR_MALFORMED_FRAME) from exc

        if not isinstance(envelope, dict) or envelope.get("magic") != KEYSTORE_MAGIC:
            raise KeyStoreError("Invalid key store file header.", code=ERR_MALFORMED_FRAME)

        try:
            salt = bytes(envelope["salt"])
            nonce = bytes(envelope["nonce"])
            ct_tag = bytes(envelope["ciphertext_tag"])
            n = int(envelope["n"])
            r = int(envelope["r"])
            p = int(envelope["p"])
        except Exception as exc:
            raise KeyStoreError("Missing or invalid key store KDF parameters.", code=ERR_MALFORMED_FRAME) from exc

        aad = enc(KEYSTORE_MAGIC, salt, n, r, p)
        key = bytearray(_derive_storage_key(passphrase, salt, n, r, p))
        try:
            plaintext = aead_decrypt(bytes(key), nonce, ct_tag, aad)
        except AuthenticationError as exc:
            raise KeyStoreError(
                "Failed to decrypt key store (wrong passphrase or corrupted file).",
                code=ERR_AEAD_TAG_FAILED,
            ) from exc
        finally:
            wipe_bytearray(key)

        try:
            data = cbor2.loads(plaintext)
            one_time_keys: dict[str, LocalPrekey] = {}
            for kid, rec in data["one_time_keys"].items():
                one_time_keys[str(kid)] = LocalPrekey(
                    key_id=str(kid),
                    kem_name=str(rec["kem_name"]),
                    kem_pk=bytes(rec["kem_pk"]),
                    kem_sk=bytearray(rec["kem_sk"]),
                    signature=bytes(rec["signature"]),
                )
            pinned = {str(k): bytes(v) for k, v in data["pinned_contacts"].items()}
            return cls(
                user_id=str(data["user_id"]),
                display_name=str(data["display_name"]),
                sig_name=str(data["sig_name"]),
                dsa_pk=bytes(data["dsa_pk"]),
                dsa_sk=bytearray(data["dsa_sk"]),
                one_time_keys=one_time_keys,
                pinned_contacts=pinned,
                path=target,
                passphrase=passphrase,
                scrypt_n=n,
                scrypt_r=r,
                scrypt_p=p,
            )
        except Exception as exc:
            raise KeyStoreError(f"Corrupted key store payload: {exc}", code=ERR_MALFORMED_FRAME) from exc

    def generate_one_time_keys(
        self,
        count: int,
        kem: KEM,
        sig: Signature,
        *,
        save: bool = True,
    ) -> list[dict[str, Any]]:
        """Generate ``count`` signed one-time KEM keys, store secrets, and return public prekeys."""
        if count < 1:
            raise KeyStoreError("count must be >= 1.", code=ERR_MALFORMED_FRAME)

        public_prekeys: list[dict[str, Any]] = []
        for _ in range(count):
            kem_pk, kem_sk = kem.keygen()
            key_id = secrets.token_hex(16)
            signature = sig.sign(bytes(self.dsa_sk), kem_pk)
            self.one_time_keys[key_id] = LocalPrekey(
                key_id=key_id,
                kem_name=kem.name,
                kem_pk=kem_pk,
                kem_sk=bytearray(kem_sk),
                signature=signature,
            )
            public_prekeys.append(
                {
                    "key_id": key_id,
                    "kem_name": kem.name,
                    "kem_pk": kem_pk,
                    "signature": signature,
                }
            )

        if save and self.path is not None and self._passphrase is not None:
            self.save()
        return public_prekeys

    def needs_replenish(self, threshold: int = DEFAULT_REPLENISH_THRESHOLD) -> bool:
        """Return ``True`` if unused one-time KEM keys fell below ``threshold``."""
        return len(self.one_time_keys) < threshold

    def consume_one_time_key(self, key_id: str, *, save: bool = True) -> LocalPrekey:
        """Remove one-time key ``key_id`` from the pool and persist the updated store."""
        rec = self.one_time_keys.pop(key_id, None)
        if rec is None:
            raise KeyStoreError(
                f"One-time key '{key_id}' not found in key store.",
                code=ERR_KEY_CONSUMED_OR_MISSING,
            )
        if save and self.path is not None and self._passphrase is not None:
            self.save()
        return rec

    def prekey_pool(self) -> MutableMapping[str, LocalPrekey]:
        """Return a MutableMapping view for ``handshake.respond()`` that auto-saves deletions."""
        return _PersistentPrekeyPool(self)

    def pin_or_verify_contact(
        self,
        peer_id: str,
        dsa_pk: bytes,
        *,
        save: bool = True,
    ) -> str:
        """Trust-On-First-Use (TOFU) pin or verify ``peer_id``'s identity public key.

        Raises:
            KeyStoreError: With ``ERR_KEY_PINNING_VIOLATION`` if a previously pinned key changed.
        """
        key_bytes = bytes(dsa_pk)
        existing = self.pinned_contacts.get(peer_id)
        if existing is None:
            self.pinned_contacts[peer_id] = key_bytes
            if save and self.path is not None and self._passphrase is not None:
                self.save()
            return "PINNED_NEW"

        if existing != key_bytes:
            raise KeyStoreError(
                f"SECURITY ALERT: Identity signing key changed for contact '{peer_id}'!",
                code=ERR_KEY_PINNING_VIOLATION,
            )
        return "VERIFIED"

    def safety_number_for(self, peer_id: str, peer_dsa_pk: bytes | None = None) -> str:
        """Compute the safety number between this identity and a pinned or supplied peer key."""
        resolved_pk = peer_dsa_pk if peer_dsa_pk is not None else self.pinned_contacts.get(peer_id)
        if resolved_pk is None:
            raise KeyStoreError(
                f"No pinned or provided public key for contact '{peer_id}'.",
                code=ERR_KEY_CONSUMED_OR_MISSING,
            )
        return compute_safety_number(self.dsa_pk, resolved_pk)

    def close(self) -> None:
        """Best-effort memory wipe of secret keys held by this key store instance."""
        wipe_bytearray(self.dsa_sk)
        for rec in self.one_time_keys.values():
            wipe_bytearray(rec.kem_sk)

