"""Stage-2 payload encryption.

The payload DEX never ships in plaintext. It is sealed with AES-256-GCM into
an opaque asset (stage 1) or served over the network (stage 2), and opened in
memory by the loader at runtime.

Blob layout, little-endian:

    salt        16 bytes   PBKDF2 salt; all zero when a raw key is used
    iterations   4 bytes   PBKDF2 rounds; 0 means "key is not derived"
    iv          12 bytes   AES-GCM nonce, fresh per build
    ciphertext   n bytes   payload, tag appended by GCM

Derivation is optional. A raw 32-byte key is the default because the operator
is not typing a passphrase at build time and a KDF only adds runtime cost.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field

from .errors import DependencyError, InputError

# Imported lazily: the encrypted pipeline is optional, and a missing
# `cryptography` must not stop `doctor`, `handler`, `verify` or the GUI from
# starting. Everything that actually needs AES calls _aesgcm() first.
try:  # pragma: no cover - exercised by the environment, not by logic
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    _CRYPTO_ERROR: str | None = None
except ImportError as exc:  # pragma: no cover
    InvalidTag = None  # type: ignore[assignment]
    AESGCM = None  # type: ignore[assignment]
    _CRYPTO_ERROR = str(exc)


def _aesgcm(key: bytes):
    if AESGCM is None:
        raise DependencyError(
            "payload encryption needs the 'cryptography' package",
            hint="pip install cryptography (or `pip install -r requirements.txt`)",
        )
    return AESGCM(key)

SALT_LEN = 16
ITER_LEN = 4
IV_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
HEADER_LEN = SALT_LEN + ITER_LEN + IV_LEN
DEFAULT_ITERATIONS = 200_000

__all__ = [
    "StageKey",
    "seal",
    "unseal",
    "derive_key",
    "KeyShards",
    "shard_key",
    "KEY_LEN",
    "HEADER_LEN",
]


def derive_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    if iterations < 1:
        raise InputError("PBKDF2 iteration count must be positive")
    if len(salt) != SALT_LEN:
        raise InputError(f"salt must be {SALT_LEN} bytes")
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, KEY_LEN
    )


@dataclass(frozen=True)
class StageKey:
    """A build's payload key, plus how it was obtained."""

    raw: bytes
    salt: bytes = b"\x00" * SALT_LEN
    iterations: int = 0
    passphrase: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if len(self.raw) != KEY_LEN:
            raise InputError(f"stage key must be {KEY_LEN} bytes, got {len(self.raw)}")

    @property
    def derived(self) -> bool:
        return self.iterations > 0

    @classmethod
    def random(cls) -> "StageKey":
        return cls(raw=secrets.token_bytes(KEY_LEN))

    @classmethod
    def from_passphrase(
        cls, passphrase: str, iterations: int = DEFAULT_ITERATIONS
    ) -> "StageKey":
        salt = secrets.token_bytes(SALT_LEN)
        return cls(
            raw=derive_key(passphrase, salt, iterations),
            salt=salt,
            iterations=iterations,
            passphrase=passphrase,
        )

    @classmethod
    def from_hex(cls, value: str) -> "StageKey":
        try:
            raw = bytes.fromhex(value.strip())
        except ValueError as exc:
            raise InputError(f"stage key is not hex: {exc}") from exc
        return cls(raw=raw)

    def hex(self) -> str:
        return self.raw.hex()


def seal(payload: bytes, key: StageKey) -> bytes:
    """Encrypt a payload DEX into a self-describing blob."""
    if not payload:
        raise InputError("refusing to seal an empty payload")
    iv = secrets.token_bytes(IV_LEN)
    ciphertext = _aesgcm(key.raw).encrypt(iv, payload, None)
    iterations = key.iterations.to_bytes(ITER_LEN, "little")
    return key.salt + iterations + iv + ciphertext


def unseal(blob: bytes, key: StageKey) -> bytes:
    """Inverse of seal(). Used by tests and by the stage-server tooling."""
    if len(blob) < HEADER_LEN + TAG_LEN:
        raise InputError(f"blob too short: {len(blob)} bytes")
    salt = blob[:SALT_LEN]
    iterations = int.from_bytes(blob[SALT_LEN : SALT_LEN + ITER_LEN], "little")
    iv = blob[SALT_LEN + ITER_LEN : HEADER_LEN]
    ciphertext = blob[HEADER_LEN:]
    if iterations and not key.passphrase:
        raise InputError(
            "blob was sealed with a passphrase (PBKDF2 header present); "
            "pass the passphrase, not a raw key"
        )
    material = derive_key(key.passphrase, salt, iterations) if iterations else key.raw
    cipher = _aesgcm(material)
    try:
        return cipher.decrypt(iv, ciphertext, None)
    except InvalidTag as exc:
        raise InputError("payload blob failed authentication (wrong key?)") from exc


@dataclass(frozen=True)
class KeyShards:
    """The key as it is embedded in the loader: two int arrays that XOR apart.

    Neither array alone is the key, and the reassembly additionally mixes in
    the package name, so the material is bound to the build it was made for.
    A static analyst still recovers it by reading the code -- this raises the
    cost of `strings`-class detection, it is not secrecy.
    """

    masked: tuple[int, ...]
    mask: tuple[int, ...]


def shard_key(key: bytes, package: str) -> KeyShards:
    """Split a key into two arrays that only reassemble for one package.

    The loader computes `masked ^ mask ^ package_byte`. Folding the package
    byte into `masked` at build time means that expression yields the key
    exactly, while neither array on its own is the key.
    """
    if len(key) != KEY_LEN:
        raise InputError(f"key must be {KEY_LEN} bytes")
    if not package:
        raise InputError("package name required for key sharding")
    mask = secrets.token_bytes(KEY_LEN)
    masked = bytes(
        key[i] ^ mask[i] ^ (ord(package[i % len(package)]) & 0xFF)
        for i in range(KEY_LEN)
    )
    return KeyShards(tuple(masked), tuple(mask))


def reassemble(shards: KeyShards, package: str) -> bytes:
    """Python mirror of the loader's reassembly, for verification."""
    if len(package) == 0:
        raise InputError("package name required for key reassembly")
    out = bytearray(KEY_LEN)
    for i in range(KEY_LEN):
        out[i] = shards.masked[i] ^ shards.mask[i] ^ (ord(package[i % len(package)]) & 0xFF)
    return bytes(out)


def random_token(length: int = 6) -> str:
    """Lowercase identifier fragment used for randomized names."""
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def random_package(depth: int = 2) -> str:
    """A plausible-looking package prefix that collides with nothing."""
    head = secrets.choice(["com", "net", "org", "io", "app"])
    parts = [head] + [random_token(secrets.choice([3, 4, 5])) for _ in range(depth)]
    return ".".join(parts)
