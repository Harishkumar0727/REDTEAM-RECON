"""Ed25519 device key management, canonical JSON signing, and payload builders."""

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate (private_pem, public_pem) Ed25519 keypair."""
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem


def sign_payload_dict(private_key_pem: str, payload_without_integrity: dict) -> str:
    key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Device signing key must be Ed25519.")
    sig = key.sign(canonical_json_bytes(payload_without_integrity))
    return base64.b64encode(sig).decode("ascii")


def save_private_key(state_dir: Path, private_pem: str) -> Path:
    import os
    import platform

    state_dir.mkdir(parents=True, exist_ok=True)
    key_path = state_dir / ".device_ed25519.pem"
    key_path.write_text(private_pem, encoding="utf-8")
    if platform.system() != "Windows":
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
    return key_path


def load_private_key(state_dir: Path) -> str | None:
    key_path = state_dir / ".device_ed25519.pem"
    if key_path.exists():
        return key_path.read_text(encoding="utf-8")
    return None


def generate_nonce() -> str:
    return secrets.token_urlsafe(24)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
