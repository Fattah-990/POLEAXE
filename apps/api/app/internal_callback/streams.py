from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from typing import Any


@dataclass
class StreamMessage:
    message_id: str
    job_id: str
    payload: dict[str, Any]
    delivered_at: float
    consumer: str | None = None
    acked: bool = False


class InMemoryEventStreamBus:
    """Implementasi kontrak Redis Streams (XADD, XREADGROUP, XACK, XAUTOCLAIM) untuk uji pre-compose."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._streams: dict[str, list[StreamMessage]] = {}
        self._groups: set[tuple[str, str]] = set()
        self._dlq: list[dict[str, Any]] = []
        self._seq = 0

    def ensure_group(self, stream_key: str, group: str) -> None:
        with self._lock:
            self._streams.setdefault(stream_key, [])
            self._groups.add((stream_key, group))

    def xadd(self, stream_key: str, job_id: str, payload: dict[str, Any]) -> str:
        with self._lock:
            self._seq += 1
            msg_id = f"{int(time.time() * 1000)}-{self._seq}"
            self._streams.setdefault(stream_key, []).append(
                StreamMessage(
                    message_id=msg_id,
                    job_id=job_id,
                    payload=payload,
                    delivered_at=time.monotonic(),
                )
            )
            return msg_id

    def xreadgroup(self, stream_key: str, group: str, consumer: str, count: int = 50) -> list[StreamMessage]:
        with self._lock:
            if (stream_key, group) not in self._groups:
                self.ensure_group(stream_key, group)
            out: list[StreamMessage] = []
            for msg in self._streams.get(stream_key, []):
                if not msg.acked and msg.consumer is None:
                    msg.consumer = consumer
                    msg.delivered_at = time.monotonic()
                    out.append(msg)
                    if len(out) >= count:
                        break
            return out

    def xack(self, stream_key: str, group: str, message_ids: list[str]) -> int:
        with self._lock:
            acked = 0
            target_set = set(message_ids)
            for msg in self._streams.get(stream_key, []):
                if msg.message_id in target_set and not msg.acked:
                    msg.acked = True
                    acked += 1
            return acked

    def xautoclaim(
        self,
        stream_key: str,
        group: str,
        new_consumer: str,
        min_idle_seconds: float = 5.0,
    ) -> list[StreamMessage]:
        """Mengambil alih pesan yang menggantung karena consumer sebelumnya crash."""
        now = time.monotonic()
        claimed: list[StreamMessage] = []
        with self._lock:
            for msg in self._streams.get(stream_key, []):
                if not msg.acked and msg.consumer is not None and (now - msg.delivered_at) >= min_idle_seconds:
                    msg.consumer = new_consumer
                    msg.delivered_at = now
                    claimed.append(msg)
            return claimed

    def push_dlq(self, job_id: str, payload: dict[str, Any], reason: str) -> None:
        with self._lock:
            self._dlq.append({"job_id": job_id, "payload": payload, "reason": reason, "ts": time.time()})

    @property
    def dlq_items(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._dlq)


class RedisEventStreamBus:
    """Adapter produksi Redis Streams nyata (dipakai saat terhubung ke redis-control)."""

    def __init__(self, redis_client: Any) -> None:
        self.r = redis_client

    def ensure_group(self, stream_key: str, group: str) -> None:
        try:
            self.r.xgroup_create(stream_key, group, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def xadd(self, stream_key: str, job_id: str, payload: dict[str, Any]) -> str:
        return self.r.xadd(stream_key, {"job_id": job_id, "data": json.dumps(payload)})

    def xreadgroup(self, stream_key: str, group: str, consumer: str, count: int = 50) -> list[StreamMessage]:
        self.ensure_group(stream_key, group)
        res = self.r.xreadgroup(group, consumer, {stream_key: ">"}, count=count)
        msgs: list[StreamMessage] = []
        for _, entries in res:
            for msg_id, fields in entries:
                raw = fields.get("data") or fields.get(b"data", "{}")
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                jid = fields.get("job_id") or fields.get(b"job_id", "")
                if isinstance(jid, bytes):
                    jid = jid.decode("utf-8")
                msgs.append(
                    StreamMessage(
                        message_id=msg_id.decode() if isinstance(msg_id, bytes) else msg_id,
                        job_id=jid,
                        payload=json.loads(raw),
                        delivered_at=time.monotonic(),
                        consumer=consumer,
                    )
                )
        return msgs

    def xack(self, stream_key: str, group: str, message_ids: list[str]) -> int:
        if not message_ids:
            return 0
        return int(self.r.xack(stream_key, group, *message_ids))

    def xautoclaim(
        self,
        stream_key: str,
        group: str,
        new_consumer: str,
        min_idle_seconds: float = 5.0,
    ) -> list[StreamMessage]:
        _, entries, _ = self.r.xautoclaim(
            stream_key,
            group,
            new_consumer,
            min_idle_time=int(min_idle_seconds * 1000),
            start_id="0-0",
        )
        msgs: list[StreamMessage] = []
        for msg_id, fields in entries:
            raw = fields.get("data") or fields.get(b"data", "{}")
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            jid = fields.get("job_id") or fields.get(b"job_id", "")
            if isinstance(jid, bytes):
                jid = jid.decode("utf-8")
            msgs.append(
                StreamMessage(
                    message_id=msg_id.decode() if isinstance(msg_id, bytes) else msg_id,
                    job_id=jid,
                    payload=json.loads(raw),
                    delivered_at=time.monotonic(),
                    consumer=new_consumer,
                )
            )
        return msgs
