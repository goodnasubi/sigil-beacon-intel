"""Exercise the native CLI against a loopback Herald v1 queue and two receivers."""

import collections
import json
import os
from pathlib import Path
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest


class Queue(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Enqueue)
        self.jobs = collections.defaultdict(list)
        self.attempts = []
        self.reject = set()
        self.lose_ack = set()
        self.errors = []

    def handle_error(self, request, client_address):
        self.errors.append(sys.exc_info()[1])


class Enqueue(socketserver.StreamRequestHandler):
    def handle(self):
        size, = struct.unpack(">I", self.rfile.read(4))
        frame = self.rfile.read(size)
        assert len(frame) == size and frame[:2] == b"\x01\x01"
        name_size, = struct.unpack_from(">H", frame, 2)
        end = 4 + name_size
        name = frame[4:end].decode("ascii")
        delay, retries, payload_size = struct.unpack_from(">III", frame, end)
        payload = frame[end + 12:]
        assert delay == 0 and retries == 3 and payload_size == len(payload)
        message = json.loads(payload)
        assert message["schema_version"] == "v1"
        assert message["indicator_id"] == message["payload"]["indicator_id"]
        assert name.startswith("beacon.indicators.v1.")
        component = name.removeprefix("beacon.indicators.v1.")
        key = (message["indicator_id"], message["type"], component)
        self.server.attempts.append(key)
        if key in self.server.reject:
            response = b"\x01\xff\x00\x20"  # QueueError.Storage
        else:
            self.server.jobs[component].append(message)
            if key in self.server.lose_ack:
                self.server.lose_ack.remove(key)
                return
            response = struct.pack(">BBQ", 1, 129, len(self.server.attempts))
        self.wfile.write(struct.pack(">I", len(response)) + response)


class Receiver:
    def __init__(self):
        self.active = {}
        self.revoked = set()
        self.applied = 0

    def receive(self, message):
        assert message["status"] == (
            "revoked" if message["type"] == "revocation" else "distributed"
        )
        indicator_id = message["indicator_id"]
        if message["type"] == "revocation":
            self.revoked.add(indicator_id)
            self.active.pop(indicator_id, None)
            return
        payload = message["payload"]
        assert message["type"] == "indicator" and payload["status"] == "distributed"
        if indicator_id not in self.revoked and indicator_id not in self.active:
            self.active[indicator_id] = payload
            self.applied += 1


class DistributionTest(unittest.TestCase):
    def setUp(self):
        self.queue = Queue()
        thread = threading.Thread(target=self.queue.serve_forever)
        thread.start()
        self.addCleanup(self.queue.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.queue.shutdown)
        self.directory = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.directory)
        self.subscribers = self.write("subscribers", ["aegis", "sigix"])
        self.environment = {
            **os.environ,
            "BEACON_STATE": self.directory,
            "BEACON_ACTOR": "operator",
            "BEACON_UTC_LOWER": "2026-12-05T10:00:01Z",
            "BEACON_UTC_UPPER": "2026-12-05T10:00:02Z",
            "BEACON_SUBSCRIBERS": self.subscribers,
            "BEACON_SAFELIST": self.write("safelist", {"schema_version": "v1", "entries": []}),
            "BEACON_SOURCES": self.write("sources", {"schema_version": "v1", "sources": ["sigix"]}),
            "BEACON_HERALD_PORT": str(self.queue.server_address[1]),
            "BEACON_HERALD_HOST": "127.0.0.1",
        }

    def write(self, name, value):
        path = self.root / f"{name}.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        return str(path)

    def beacon(self, *args, expected=0):
        done = subprocess.run(
            [BEACON, *args], env=self.environment, capture_output=True, text=True, timeout=20
        )
        self.assertEqual(done.returncode, expected, (args, done.stdout, done.stderr))
        self.assertEqual(self.queue.errors, [])
        return done.stdout

    def indicator(self, indicator_id):
        return self.write(indicator_id, {
            "schema_version": "v1",
            "indicator_id": indicator_id,
            "kind": "host",
            "value": "EXAMPLE.invalid.",
            "source_component": "sigix",
            "observed_at": "2026-12-05T09:59:58Z",
            "confidence": "high",
            "action_hint": "block",
            "created_at": "2026-12-05T10:00:00Z",
            "expires_at": "2026-12-05T11:00:00Z",
            "evidence_ref": "report-1",
            "status": "candidate",
        })

    def revoke(self, indicator_id, reason="false positive", expected=0):
        notice = self.write("revocation", {
            "indicator_id": indicator_id,
            "revoked_at": "2026-12-05T10:00:02Z",
            "reason": reason,
        })
        return self.beacon("revoke", notice, expected=expected)

    def test_fanout_retry_and_immediate_revocation(self):
        self.assertIn("candidate", self.beacon("ingest", self.indicator("incident")))
        self.beacon("publish")
        self.assertEqual(self.queue.attempts, [])
        self.assertIn("verified", self.beacon("verify", "incident"))
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:00:02Z"

        delayed = ("incident", "indicator", "sigix")
        self.queue.lose_ack.add(delayed)
        self.beacon("publish", expected=1)
        self.beacon("publish")
        self.beacon("publish")
        self.assertEqual(self.queue.attempts.count(delayed), 2)
        self.assertEqual(self.queue.attempts.count(("incident", "indicator", "aegis")), 1)
        receivers = {}
        for component in ("aegis", "sigix"):
            receiver = Receiver()
            receivers[component] = receiver
            for message in self.queue.jobs[component]:
                receiver.receive(message)
            self.assertEqual(receiver.applied, 1)
            payload = receiver.active["incident"]
            self.assertEqual(payload["value"], "example.invalid")
            self.assertEqual((payload["confidence"], payload["action_hint"]), ("low", "observe"))

        # A former subscriber must still receive revocations for previously attempted deliveries.
        self.write("subscribers", ["aegis"])
        pending = ("incident", "revocation", "sigix")
        self.queue.reject.add(pending)
        self.assertIn("revoked", self.revoke("incident", expected=1))
        self.assertEqual(self.queue.jobs["aegis"][-1]["type"], "revocation")
        self.assertEqual(self.queue.jobs["sigix"][-1]["type"], "indicator")
        self.queue.reject.clear()
        self.assertIn("already revoked", self.revoke("incident", reason="changed text"))
        self.beacon("publish")
        for component, receiver in receivers.items():
            events = self.queue.jobs[component]
            self.assertEqual(events[-1]["payload"]["reason"], "false positive")
            receiver.receive(events[-1])
            receiver.receive(events[0])  # Late duplicate must not resurrect the indicator.
            self.assertEqual(receiver.active, {})
            self.assertEqual(receiver.applied, 1)
        self.assertEqual(self.queue.attempts.count(("incident", "revocation", "aegis")), 1)
        self.assertEqual(self.queue.attempts.count(pending), 2)
        self.assertEqual(self.queue.attempts.count(delayed), 2)

    def test_retry_priority_and_utc_expiry(self):
        self.beacon("ingest", self.indicator("obsolete"))
        self.beacon("verify", "obsolete")
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:00:02Z"
        self.queue.reject.add(("obsolete", "indicator", "sigix"))
        self.beacon("publish", expected=1)
        self.queue.reject.add(("obsolete", "revocation", "sigix"))
        self.revoke("obsolete", expected=1)
        self.beacon("ingest", self.indicator("fresh"))
        evidence = self.write("evidence", {
            "indicator_id": "fresh",
            "kind": "host",
            "value": "example.invalid",
            "observations": [
                {"source": "sigix", "reference": "report-1", "log_id": "one"},
                {"source": "sigix", "reference": "report-1", "log_id": "two"},
            ],
            "cases": [],
        })
        self.beacon("verify", "fresh", evidence)
        self.queue.reject.clear()
        self.queue.attempts.clear()
        self.beacon("publish")
        self.assertEqual(self.queue.attempts[0], ("obsolete", "revocation", "sigix"))
        self.assertFalse(any(key[:2] == ("obsolete", "indicator") for key in self.queue.attempts))
        self.assertEqual(self.queue.jobs["sigix"][-1]["payload"]["action_hint"], "block")

        self.beacon("ingest", self.indicator("expiring"))
        self.beacon("verify", "expiring")
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:59:59Z"
        self.environment["BEACON_UTC_UPPER"] = "2026-12-05T11:00:00Z"
        self.beacon("publish")
        self.assertFalse(any(key[0] == "expiring" for key in self.queue.attempts))


    def test_revoke_with_missing_subscriber_file(self):
        candidate = self.indicator("unpublished")
        self.beacon("ingest", candidate)
        Path(self.subscribers).unlink()
        self.assertIn("revoked", self.revoke("unpublished", expected=1))
        self.beacon("verify", "unpublished", expected=1)
        self.write("subscribers", ["aegis", "sigix"])
        self.beacon("publish")
        self.assertCountEqual(self.queue.attempts, [
            ("unpublished", "revocation", "aegis"),
            ("unpublished", "revocation", "sigix"),
        ])


if __name__ == "__main__":
    BEACON = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
