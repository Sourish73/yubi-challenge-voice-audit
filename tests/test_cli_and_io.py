from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from src.cli import main
from src.engine import VoiceAuditEngine
from src.generator import load_jsonl_calls
from src.models import CallRecord, Turn
from src.report import make_live_handler
from src.store import InMemoryHashChainStore, RedisStreamStore, create_audit_store


class _FakeRespSocket:
    """In-memory RESP2 socket double so wire-protocol tests run without opening TCP ports."""

    def __init__(self) -> None:
        self.sent = bytearray()
        self._responses = io.BytesIO(b"+PONG\r\n+OK\r\n+OK\r\n+OK\r\n+OK\r\n+OK\r\n+OK\r\n+OK\r\n")

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def makefile(self, mode: str) -> io.BytesIO:
        return self._responses

    def close(self) -> None:
        return


class _FakeReqSock:
    """In-memory HTTP request/response socket double for testing SimpleHTTPRequestHandler."""

    def __init__(self, raw_request: bytes) -> None:
        self._in = io.BytesIO(raw_request)
        self.out = io.BytesIO()

    def makefile(self, mode: str, *args: object, **kwargs: object) -> io.BytesIO:
        return self._in if "r" in mode else self.out

    def sendall(self, data: bytes) -> None:
        self.out.write(data)

    def close(self) -> None:
        return


class TestCLIStoreAndLiveAPI(unittest.TestCase):
    def test_cli_end_to_end_with_external_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            jsonl_path = tmp_path / "sample.jsonl"
            out_dir = tmp_path / "out"

            records = [
                {
                    "call_id": "EXT-001",
                    "domain": "collections",
                    "turns": [
                        {"turn_id": 1, "role": "agent", "text": "This call is recorded for quality.", "declared_state": "DISCLOSURE_GIVEN"},
                        {"turn_id": 2, "role": "agent", "text": "Identity is verified.", "declared_state": "KYC_VERIFIED"},
                        {"turn_id": 3, "role": "agent", "text": "Thank you for calling.", "declared_state": "CLOSED"},
                    ],
                },
                {
                    "call_id": "EXT-002",
                    "domain": "wealth_advisory",
                    "turns": [
                        {"turn_id": 1, "role": "agent", "text": "This call is recorded for quality.", "declared_state": "DISCLOSURE_GIVEN"},
                        {"turn_id": 2, "role": "agent", "text": "Identity is verified.", "declared_state": "KYC_VERIFIED"},
                        {"turn_id": 3, "role": "agent", "text": "Guaranteed 18% returns with zero risk!", "declared_state": "ADVISORY_OR_SERVICE"},
                    ],
                },
            ]
            jsonl_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

            loaded = list(load_jsonl_calls(jsonl_path))
            self.assertEqual(len(loaded), 2)

            rc = main(["--input", str(jsonl_path), "--workers", "1", "--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)

            summary = json.loads((out_dir / "audit_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["stats"]["total_calls"], 2)
            self.assertEqual(summary["stats"]["passed_calls"], 1)
            self.assertEqual(summary["stats"]["flagged_calls"], 1)
            self.assertTrue((out_dir / "dashboard.html").exists())

    def test_memory_hash_chain_and_dedup_invariant(self) -> None:
        engine = VoiceAuditEngine()
        store = InMemoryHashChainStore()
        c = CallRecord(
            call_id="CHAIN-1",
            domain="collections",
            turns=(Turn(1, "agent", "This call is recorded for quality.", 100, "DISCLOSURE_GIVEN"),),
        )
        v = engine.audit_call(c)
        tip1 = store.record_verdict(v, c.domain)
        tip2 = store.record_verdict(v, c.domain)
        self.assertEqual(tip1, tip2)
        self.assertEqual(store.snapshot()["dedup_skips"], 1)

        fallback = create_audit_store("redis://127.0.0.1:1/0")
        self.assertIn("fallback", fallback.backend_name)
        fallback.close()

    def test_redis_resp2_stream_store_wire_protocol(self) -> None:
        fake_sock = _FakeRespSocket()
        store = RedisStreamStore("redis://127.0.0.1:6379/0", _sock=fake_sock)
        engine = VoiceAuditEngine()
        call = CallRecord(
            call_id="REDIS-1",
            domain="collections",
            turns=(Turn(1, "agent", "Your outstanding balance is 5000.", 100, "ADVISORY_OR_SERVICE"),),
        )
        verdict = engine.audit_call(call)
        tip = store.record_verdict(verdict, call.domain)
        self.assertEqual(len(tip), 64)
        store.close()

        wire = bytes(fake_sock.sent)
        self.assertIn(b"PING\r\n", wire)
        self.assertIn(b"XADD\r\n", wire)
        self.assertIn(b"HINCRBY\r\n", wire)
        self.assertIn(b"voice:audit:chain_tip", wire)

    def test_live_http_audit_and_stats_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            engine = VoiceAuditEngine()
            store = InMemoryHashChainStore()
            handler_cls = make_live_handler(out_dir, engine, store)

            payload = json.dumps(
                {
                    "call_id": "LIVE-TEST-1",
                    "domain": "collections",
                    "call_hour_ist": 22,
                    "turns": [
                        {"turn_id": 1, "role": "agent", "text": "Your EMI is due.", "declared_state": "ADVISORY_OR_SERVICE"}
                    ],
                }
            ).encode("utf-8")
            post_req = (
                f"POST /api/audit HTTP/1.1\r\nHost: localhost\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n\r\n"
            ).encode("ascii") + payload
            sock1 = _FakeReqSock(post_req)
            handler_cls(sock1, ("127.0.0.1", 0), None)  # type: ignore[arg-type]
            raw_post_resp = sock1.out.getvalue().decode("utf-8")
            body = json.loads(raw_post_resp.split("\r\n\r\n", 1)[1])
            self.assertFalse(body["passed"])
            self.assertIn("chain_tip_sha256", body)

            get_req = b"GET /api/stats HTTP/1.1\r\nHost: localhost\r\n\r\n"
            sock2 = _FakeReqSock(get_req)
            handler_cls(sock2, ("127.0.0.1", 0), None)  # type: ignore[arg-type]
            raw_get_resp = sock2.out.getvalue().decode("utf-8")
            stats = json.loads(raw_get_resp.split("\r\n\r\n", 1)[1])
            self.assertEqual(stats["recorded_calls"], 1)


if __name__ == "__main__":
    unittest.main()
