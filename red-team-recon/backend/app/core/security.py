"""Authentication, cryptographic canonicalization, and device signature verification."""

import base64
import hashlib
import hmac
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import Header, HTTPException, status

from app.core.config import settings


def verify_ingestion_token(x_ingestion_token: str | None = Header(default=None)) -> str:
    if not x_ingestion_token or not hmac.compare_digest(
        x_ingestion_token.encode("utf-8"),
        settings.rtr_ingestion_token.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing ingestion authentication credential.",
        )
    return x_ingestion_token


def hash_one_time_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON representation (sorted keys, compact separators)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def validate_ed25519_public_key_pem(pem_str: str) -> Ed25519PublicKey:
    try:
        key = load_pem_public_key(pem_str.encode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid public key PEM: {exc}",
        ) from exc
    if not isinstance(key, Ed25519PublicKey):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Agent public key must use Ed25519.",
        )
    return key


def verify_ed25519_signature(public_key_pem: str, payload_without_integrity: dict, signature_b64: str) -> bool:
    try:
        key = load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            return False
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        key.verify(sig_bytes, canonical_json_bytes(payload_without_integrity))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
