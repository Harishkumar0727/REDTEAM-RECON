"""Encrypted durable offline queue with size, item count, and retention caps."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from rtr_agent.config import get_or_create_queue_key


@dataclass(frozen=True)
class QueuedItem:
    submission_id: str
    path: Path
    enqueued_at: datetime
    size_bytes: int
    payload: dict


class EncryptedLocalQueue:
    """Stores pending observation payloads encrypted on disk until delivered."""

    def __init__(
        self,
        state_dir: Path,
        *,
        max_bytes: int = 25 * 1024 * 1024,
        max_items: int = 200,
        retention_hours: int = 72,
    ):
        self.state_dir = state_dir
        self.queue_dir = state_dir / "queue"
        self.queue_dir.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.max_items = max_items
        self.retention_hours = retention_hours
        self._fernet = Fernet(get_or_create_queue_key(state_dir))

    def _files(self) -> list[Path]:
        return sorted(self.queue_dir.glob("*.qenc"), key=lambda p: p.stat().st_mtime)

    def prune(self) -> int:
        """Evict expired items and oldest items exceeding max_items/max_bytes."""
        removed = 0
        cutoff = datetime.now(timezone.utc) - timedelta(hours=self.retention_hours)
        files = self._files()
        kept: list[Path] = []
        for f in files:
            mtime = datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc)
            if mtime < cutoff:
                f.unlink(missing_ok=True)
                removed += 1
            else:
                kept.append(f)

        while len(kept) > self.max_items:
            oldest = kept.pop(0)
            oldest.unlink(missing_ok=True)
            removed += 1

        total_bytes = sum(f.stat().st_size for f in kept if f.exists())
        while kept and total_bytes > self.max_bytes:
            oldest = kept.pop(0)
            sz = oldest.stat().st_size if oldest.exists() else 0
            oldest.unlink(missing_ok=True)
            total_bytes -= sz
            removed += 1
        return removed

    def enqueue(self, payload: dict) -> Path:
        sub_id = str(payload.get("submission_id") or "unknown")
        safe_id = "".join(c for c in sub_id if c.isalnum() or c in "-_")
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        target = self.queue_dir / f"{ts}__{safe_id}.qenc"
        envelope = {
            "submission_id": sub_id,
            "enqueued_at": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        plaintext = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
        token = self._fernet.encrypt(plaintext)
        target.write_bytes(token)
        self.prune()
        return target

    def list_items(self) -> list[QueuedItem]:
        self.prune()
        items: list[QueuedItem] = []
        for f in self._files():
            try:
                raw = self._fernet.decrypt(f.read_bytes())
                doc = json.loads(raw.decode("utf-8"))
                enq_at = datetime.fromisoformat(doc["enqueued_at"])
                items.append(
                    QueuedItem(
                        submission_id=doc["submission_id"],
                        path=f,
                        enqueued_at=enq_at,
                        size_bytes=f.stat().st_size,
                        payload=doc["payload"],
                    )
                )
            except (InvalidToken, KeyError, json.JSONDecodeError, OSError):
                # Quarantine corrupt queue file by removing it rather than crashing collector
                f.unlink(missing_ok=True)
        return items

    def remove(self, item: QueuedItem) -> None:
        item.path.unlink(missing_ok=True)

    def stats(self) -> dict:
        files = self._files()
        return {
            "pendingCount": len(files),
            "totalBytes": sum(f.stat().st_size for f in files if f.exists()),
            "maxItems": self.max_items,
            "maxBytes": self.max_bytes,
            "retentionHours": self.retention_hours,
        }
