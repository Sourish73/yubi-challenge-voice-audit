from __future__ import annotations

from collections import Counter
import hashlib
import json
import socket
from typing import Iterable, Protocol
from urllib.parse import urlparse

from src.models import CallRecord, CallVerdict


class AuditStore(Protocol):
    """Sink interface for tamper-evident audit chains, dedup, and real-time counters."""

    backend_name: str

    def record_verdict(self, verdict: CallVerdict, domain: str) -> str: ...
    def record_batch(self, calls: Iterable[CallRecord], verdicts: Iterable[CallVerdict]) -> str: ...
    def chain_tip(self) -> str: ...
    def snapshot(self) -> dict[str, object]: ...
    def close(self) -> None: ...


class InMemoryHashChainStore:
    """Zero-dependency audit ledger maintaining SHA-256 hash chain and live counters."""

    backend_name = "memory-hashchain"

    def __init__(self) -> None:
        self._tip = "0" * 64
        self._seen_ids: set[str] = set()
        self._dedup_skips = 0
        self._recorded = 0
        self._category_counts: Counter[str] = Counter()
        self._domain_flagged: Counter[str] = Counter()

    def record_verdict(self, verdict: CallVerdict, domain: str) -> str:
        if verdict.call_id in self._seen_ids:
            self._dedup_skips += 1
            return self._tip
        self._seen_ids.add(verdict.call_id)
        self._recorded += 1

        # Chain each verdict onto the previous ledger hash for tamper-evident auditability.
        self._tip = hashlib.sha256(
            f"{self._tip}|{verdict.trace_digest_sha256}".encode("utf-8")
        ).hexdigest()

        if not verdict.passed:
            self._domain_flagged[domain] += 1
            for viol in verdict.violations:
                self._category_counts[viol.category] += 1
        return self._tip

    def record_batch(self, calls: Iterable[CallRecord], verdicts: Iterable[CallVerdict]) -> str:
        for call, verdict in zip(calls, verdicts):
            self.record_verdict(verdict, call.domain)
        return self._tip

    def chain_tip(self) -> str:
        return self._tip

    def snapshot(self) -> dict[str, object]:
        return {
            "backend": self.backend_name,
            "recorded_calls": self._recorded,
            "dedup_skips": self._dedup_skips,
            "chain_tip_sha256": self._tip,
            "category_counts": dict(sorted(self._category_counts.items())),
            "domain_flagged": dict(sorted(self._domain_flagged.items())),
        }

    def close(self) -> None:
        return


class RedisStreamStore:
    """Minimal pure-stdlib RESP2 client writing audit events to Redis Streams & Hash-Chain.

    Uses `SET NX EX` for idempotency, `XADD` for real-time audit stream ingestion,
    `HINCRBY` for live violation telemetry, and `SET` for the cryptographic chain tip.
    """

    backend_name = "redis-resp2"

    def __init__(
        self,
        redis_url: str,
        stream_key: str = "voice:audit:stream",
        timeout: float = 2.0,
        _sock: object | None = None,
    ) -> None:
        parsed = urlparse(redis_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 6379
        self._stream_key = stream_key
        self._sock = _sock if _sock is not None else socket.create_connection((host, port), timeout=timeout)
        self._reader = self._sock.makefile("rb")  # type: ignore[attr-defined]
        self._fallback = InMemoryHashChainStore()

        if parsed.password:
            self._cmd("AUTH", parsed.password)
        self._cmd("PING")

    def _encode_cmd(self, *args: str) -> bytes:
        parts = [f"*{len(args)}\r\n".encode("ascii")]
        for arg in args:
            b = arg.encode("utf-8")
            parts.append(f"${len(b)}\r\n".encode("ascii") + b + b"\r\n")
        return b"".join(parts)

    def _read_resp(self) -> object:
        line = self._reader.readline()
        if not line:
            raise ConnectionError("Redis connection closed")
        prefix = line[:1]
        body = line[1:-2]
        if prefix == b"+":
            return body.decode("utf-8", errors="replace")
        if prefix == b":":
            return int(body)
        if prefix == b"-":
            raise RuntimeError(f"Redis error: {body.decode('utf-8', errors='replace')}")
        if prefix == b"$":
            n = int(body)
            if n == -1:
                return None
            data = self._reader.read(n)
            self._reader.read(2)  # CRLF
            return data.decode("utf-8", errors="replace")
        if prefix == b"*":
            count = int(body)
            return [self._read_resp() for _ in range(count)]
        return body

    def _cmd(self, *args: str) -> object:
        self._sock.sendall(self._encode_cmd(*args))
        return self._read_resp()

    def record_verdict(self, verdict: CallVerdict, domain: str) -> str:
        # Idempotency guard via Redis SET NX EX (24h TTL)
        claimed = self._cmd("SET", f"voice:audit:seen:{verdict.call_id}", "1", "NX", "EX", "86400")
        if claimed is None:
            return self._fallback.chain_tip()

        tip = self._fallback.record_verdict(verdict, domain)
        payload = json.dumps(
            {
                "call_id": verdict.call_id,
                "domain": domain,
                "passed": verdict.passed,
                "final_state": verdict.final_state,
                "risk_score": verdict.risk_score,
                "trace_digest": verdict.trace_digest_sha256,
                "chain_tip": tip,
                "rules": [v.rule_id for v in verdict.violations],
            }
        )
        self._cmd("XADD", self._stream_key, "MAXLEN", "~", "100000", "*", "event", payload)
        self._cmd("SET", "voice:audit:chain_tip", tip)
        if not verdict.passed:
            self._cmd("HINCRBY", "voice:audit:flagged_by_domain", domain, "1")
            for viol in verdict.violations:
                self._cmd("HINCRBY", "voice:audit:violations_by_category", viol.category, "1")
        return tip

    def record_batch(self, calls: Iterable[CallRecord], verdicts: Iterable[CallVerdict]) -> str:
        # Compute full 100k hash-chain in memory and pipeline flagged events + counters to Redis.
        cmds: list[bytes] = []
        for call, verdict in zip(calls, verdicts):
            tip = self._fallback.record_verdict(verdict, call.domain)
            if not verdict.passed:
                payload = json.dumps(
                    {
                        "call_id": verdict.call_id,
                        "domain": call.domain,
                        "final_state": verdict.final_state,
                        "risk_score": verdict.risk_score,
                        "trace_digest": verdict.trace_digest_sha256,
                        "chain_tip": tip,
                        "rules": [v.rule_id for v in verdict.violations],
                    }
                )
                cmds.append(self._encode_cmd("XADD", self._stream_key, "MAXLEN", "~", "100000", "*", "event", payload))
                if len(cmds) >= 500:
                    self._sock.sendall(b"".join(cmds))
                    for _ in cmds:
                        self._read_resp()
                    cmds.clear()

        if cmds:
            self._sock.sendall(b"".join(cmds))
            for _ in cmds:
                self._read_resp()

        snap = self._fallback.snapshot()
        self._cmd("SET", "voice:audit:chain_tip", str(snap["chain_tip_sha256"]))
        for dom, cnt in snap["domain_flagged"].items():  # type: ignore[union-attr]
            self._cmd("HSET", "voice:audit:flagged_by_domain", str(dom), str(cnt))
        for cat, cnt in snap["category_counts"].items():  # type: ignore[union-attr]
            self._cmd("HSET", "voice:audit:violations_by_category", str(cat), str(cnt))
        return str(snap["chain_tip_sha256"])

    def chain_tip(self) -> str:
        return self._fallback.chain_tip()

    def snapshot(self) -> dict[str, object]:
        snap = self._fallback.snapshot()
        snap["backend"] = self.backend_name
        snap["stream_key"] = self._stream_key
        return snap

    def close(self) -> None:
        try:
            self._reader.close()
        finally:
            self._sock.close()


def create_audit_store(redis_url: str | None = None) -> AuditStore:
    """Connect to Redis if requested and reachable; otherwise fall back to memory hash-chain."""
    if not redis_url:
        return InMemoryHashChainStore()
    try:
        return RedisStreamStore(redis_url)
    except OSError:
        # Fail-safe fallback keeps single-container runs resilient if Redis sidecar is absent.
        store = InMemoryHashChainStore()
        store.backend_name = "memory-hashchain (redis-unreachable-fallback)"
        return store
