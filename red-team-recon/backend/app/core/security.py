import hmac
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
