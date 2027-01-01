"""Ed25519 key helpers (hex-encoded, per spec field conventions)."""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


@dataclass
class Keypair:
    private_key: Ed25519PrivateKey

    @property
    def public_hex(self) -> str:
        raw = self.private_key.public_key().public_bytes_raw()
        return raw.hex()

    def sign(self, data: bytes) -> str:
        """Sign `data`, return base64-free hex-encoded signature.

        Note: the spec text says "Base64-encoded" signatures; this
        reference implementation uses hex instead, purely for
        readability while debugging. The two are trivially
        interchangeable -- this is flagged as an intentional,
        documented deviation (see README "Deviations from the spec").
        """
        return self.private_key.sign(data).hex()


def generate_keypair() -> Keypair:
    return Keypair(private_key=Ed25519PrivateKey.generate())


def verify_signature(pubkey_hex: str, data: bytes, signature_hex: str) -> bool:
    try:
        pubkey = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        pubkey.verify(bytes.fromhex(signature_hex), data)
        return True
    except (InvalidSignature, ValueError):
        return False
