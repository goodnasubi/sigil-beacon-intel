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

    def invoke(self, *args, expected=0):
        done = subprocess.run(
            [BEACON, *args], env=self.environment, capture_output=True, text=True, timeout=20
        )
        self.assertEqual(done.returncode, expected, (args, done.stdout, done.stderr))
        self.assertEqual(self.queue.errors, [])
        return done

    def beacon(self, *args, expected=0):
        return self.invoke(*args, expected=expected).stdout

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


    def test_stage4_component_contracts(self):
        self.write("sources", {"schema_version": "v1", "sources": ["sigil-seer-preempt"]})
        waf = "sigil-aegis-waf"
        tls = "sigil-shield-tls"
        self.write("subscribers", [waf, tls, "tenant-opaque-subscriber"])
        self.environment["BEACON_ACTOR"] = "operator-secret-token"
        self.environment["BEACON_UTC_UPPER"] = "2026-12-05t10:00:02.1+00:00"

        def snapshot():
            result = self.invoke("status")
            self.assertEqual(result.stderr, "")
            return json.loads(result.stdout)

        self.assertEqual(snapshot(), {
            "schema_version": "v1",
            "active_indicators": 0,
            "pending_verification": 0,
            "rejected_indicators": 0,
            "revoked_indicators": 0,
            "last_distributed_at": None,
        })

        def submit(key, kind, value, **overrides):
            candidate = json.loads(Path(self.indicator(key)).read_text(encoding="utf-8"))
            candidate.update({
                "kind": kind,
                "value": value,
                "source_component": "sigil-seer-preempt",
                "evidence_ref": "repro-secret-session",
                **overrides,
            })
            return self.write(key, candidate)

        url = "/login?token=url-secret-token"
        fingerprint = "a1" * 16
        ip = "203.0.113.42"
        report = self.write("pattern-report", {
            "indicator_id": "unique-url-id",
            "kind": "url_pattern",
            "value": url,
            "observations": [],
            "cases": [
                {"expected_match": True, "matched": True},
                {"expected_match": False, "matched": False},
            ],
        })
        url_path = submit("unique-url-id", "url_pattern", url)
        fp_path = submit("unique-tls-id", "tls_fingerprint", fingerprint)
        ip_path = submit("unique-ip-id", "ip", ip, confidence="medium", action_hint="rate_limit")
        bad_path = submit("bad-ref-id", "url_pattern", url, evidence_ref="https://example.invalid/token-secret")
        wrong_source = submit("bad-source-id", "ip", ip, source_component="sigix")
        not_candidate = submit("bad-status-id", "ip", ip, status="verified")

        operations = [
            self.invoke("ingest-seer", bad_path, expected=1),
            self.invoke("ingest-seer", wrong_source, expected=1),
            self.invoke("ingest-seer", not_candidate, expected=1),
            self.invoke("ingest-seer", url_path),
            self.invoke("ingest-seer", fp_path),
            self.invoke("ingest-seer", ip_path),
            self.invoke("ingest-seer", ip_path),
        ]
        self.assertEqual(snapshot()["pending_verification"], 3)
        operations += [
            self.invoke("verify", "unique-url-id", report),
            self.invoke("verify", "unique-tls-id"),  # Insufficient evidence downgrades to observe.
            self.invoke("verify", "unique-ip-id"),
        ]
        for operation in operations:
            for line in operation.stderr.splitlines():
                self.assertEqual(json.loads(line)["ts"], "2026-12-05T10:00:02.100Z")

        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:00:03Z"
        self.environment["BEACON_UTC_UPPER"] = "2026-12-05T10:00:04Z"
        self.queue.reject.add(("unique-ip-id", "indicator", "tenant-opaque-subscriber"))
        operations.append(self.invoke("publish", expected=1))
        self.assertEqual(snapshot()["last_distributed_at"], "2026-12-05T10:00:04Z")
        self.queue.reject.clear()
        self.environment["BEACON_UTC_UPPER"] = "2026-12-05T10:00:05Z"
        operations.append(self.invoke("publish"))
        self.assertEqual(snapshot()["active_indicators"], 3)
        self.assertEqual(snapshot()["last_distributed_at"], "2026-12-05T10:00:05Z")

        for component, kinds in ((waf, {"url_pattern", "ip"}), (tls, {"tls_fingerprint", "ip"})):
            payloads = {job["payload"]["kind"]: job["payload"] for job in self.queue.jobs[component]}
            self.assertEqual(set(payloads), kinds)
            self.assertEqual(payloads["ip"]["action_hint"], "rate_limit" if component == waf else "observe")
        self.assertEqual(self.queue.jobs[waf][0]["payload"]["action_hint"], "block")
        self.assertEqual(self.queue.jobs[tls][0]["payload"]["action_hint"], "observe")

        revocation = self.write("revocation", {
            "indicator_id": "unique-url-id",
            "revoked_at": "2026-12-05T10:00:05Z",
            "reason": "revocation-secret-token",
        })
        operations.append(self.invoke("revoke", revocation))
        self.assertEqual(self.queue.jobs[tls][-1]["type"], "revocation")
        current = snapshot()
        self.assertEqual(current["active_indicators"], 2)
        self.assertEqual(current["pending_verification"], 0)
        self.assertEqual(current["rejected_indicators"], 3)
        self.assertEqual(current["revoked_indicators"], 1)
        self.assertEqual(current["last_distributed_at"], "2026-12-05T10:00:05Z")

        logs = "".join(operation.stderr for operation in operations)
        messages = set()
        for line in logs.splitlines():
            self.assertLessEqual(len(line.encode("utf-8")) + 1, 65536)
            event = json.loads(line)
            self.assertEqual(set(event), {"ts", "component", "msg", "level"})
            self.assertEqual(event["component"], "sigil-beacon-intel")
            self.assertRegex(event["ts"], r"^2026-12-05T10:00:\d{2}\.\d{3}Z$")
            self.assertIn(event["level"], {"INFO", "WARN"})
            messages.add(event["msg"])
        self.assertTrue({
            "indicator ingested", "indicator verified", "indicator downgraded", "indicator rejected",
            "indicator delivery acknowledged", "indicator revoked", "queue delivery pending",
        }.issubset(messages))
        self.assertEqual(logs.count("indicator ingested"), 3)

        metrics = self.invoke("metrics").stdout
        samples = [json.loads(line) for line in metrics.splitlines()]
        self.assertEqual(len(samples), 5)
        self.assertEqual({sample["name"]: sample["value"] for sample in samples}, {
            "beacon_indicators_ingested_total": 3,
            "beacon_indicators_verified_total": 3,
            "beacon_indicators_rejected_total": 3,
            "beacon_indicators_revoked_total": 1,
            "beacon_active_indicators": 2,
        })
        for sample in samples:
            self.assertEqual(sample["labels"], {"component": "sigil-beacon-intel"})
            self.assertEqual(sample["component"], "sigil-beacon-intel")
            self.assertEqual(sample["type"], "counter" if sample["name"].endswith("_total") else "gauge")
            self.assertEqual(sample["ts"], "2026-12-05T10:00:05.000Z")

        output = logs + metrics + json.dumps(current)
        for value in (
            url, ip, fingerprint, "url-secret-token", "operator-secret-token", "repro-secret-session",
            "revocation-secret-token", "token-secret", "unique-url-id", "unique-ip-id", "unique-tls-id",
            "tenant-opaque-subscriber",
        ):
            self.assertNotIn(value, output)

        # The upper bound alone reaching expiry removes indicators from both readouts.
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:59:59Z"
        self.environment["BEACON_UTC_UPPER"] = "2026-12-05T11:00:00Z"
        self.assertEqual(snapshot()["active_indicators"], 0)
        self.assertEqual(snapshot()["last_distributed_at"], "2026-12-05T10:00:05Z")

    def test_stage5_false_positive_revocation_all_components(self):
        components = ["sigil-aegis-waf", "sigil-shield-tls", "sigil-atlas-dns", "sigix"]
        self.write("subscribers", components)
        candidate = json.loads(Path(self.indicator("fp-ip")).read_text(encoding="utf-8"))
        candidate.update({"kind": "ip", "value": "203.0.113.99", "confidence": "medium", "action_hint": "rate_limit"})
        path = self.write("fp-ip", candidate)
        self.assertIn("candidate", self.beacon("ingest", path))
        self.assertIn("verified", self.beacon("verify", "fp-ip"))
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:00:02Z"
        self.beacon("publish")

        receivers = {}
        for comp in components:
            r = Receiver()
            receivers[comp] = r
            for msg in self.queue.jobs[comp]:
                r.receive(msg)
            self.assertIn("fp-ip", r.active)

        # False-positive revocation must reach every subscribed component and clear active state.
        self.assertIn("revoked", self.revoke("fp-ip", reason="confirmed false positive"))
        for comp, r in receivers.items():
            events = self.queue.jobs[comp]
            self.assertEqual(events[-1]["type"], "revocation")
            r.receive(events[-1])
            r.receive(events[0])  # Replayed indicator must not resurrect.
            self.assertEqual(r.active, {})

        status_out = json.loads(self.beacon("status"))
        self.assertEqual(status_out["active_indicators"], 0)
        self.assertEqual(status_out["revoked_indicators"], 1)
        metrics_map = {
            json.loads(line)["name"]: json.loads(line)["value"]
            for line in self.beacon("metrics").splitlines()
        }
        self.assertEqual(metrics_map["beacon_active_indicators"], 0)
        self.assertEqual(metrics_map["beacon_indicators_revoked_total"], 1)

    def test_stage5_oversized_and_malformed_cli_inputs(self):
        huge_ind = self.root / "huge_ind.json"
        huge_ind.write_text(" " * 16385, encoding="utf-8")
        self.invoke("ingest", str(huge_ind), expected=1)

        bad_json = self.root / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        self.invoke("ingest", str(bad_json), expected=1)

        huge_rev = self.root / "huge_rev.json"
        huge_rev.write_text(" " * 16385, encoding="utf-8")
        self.invoke("revoke", str(huge_rev), expected=1)

        long_reason = self.write("long_reason", {
            "indicator_id": "x1",
            "revoked_at": "2026-12-05T10:00:02Z",
            "reason": "a" * 513,
        })
        self.invoke("revoke", long_reason, expected=1)

    def test_stage5_journal_revocation_reserve_when_full(self):
        self.write("subscribers", ["sigil-aegis-waf"])
        # Initialize journal with policy (entry 0), then fill to 10000 records.
        self.assertIn("candidate", self.beacon("ingest", self.indicator("active-1")))
        self.assertIn("verified", self.beacon("verify", "active-1"))
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:00:02Z"
        self.beacon("publish")

        state_dir = Path(self.environment["BEACON_STATE"])
        existing = sorted(p.name for p in state_dir.iterdir() if p.name.isdigit())
        filler = json.dumps(
            ["reject-seer", "", "tester", "2026-12-05T10:00:02Z", "2026-12-05T10:00:02Z", ""]
        )
        for idx in range(len(existing), 10000):
            (state_dir / f"{idx:019d}").write_text(filler, encoding="utf-8")

        # Normal ingest must be rejected once the 10000-record normal limit is reached.
        res_ingest = self.invoke("ingest", self.indicator("blocked-by-limit"), expected=1)
        self.assertIn("journal record limit exceeded", res_ingest.stderr)

        # Emergency revocation and its delivery records must still succeed via the protected reserve.
        self.assertIn("revoked", self.revoke("active-1", reason="emergency revoke at full journal"))
        self.assertEqual(self.queue.jobs["sigil-aegis-waf"][-1]["type"], "revocation")
        self.assertEqual(self.queue.jobs["sigil-aegis-waf"][-1]["payload"]["indicator_id"], "active-1")

        # Replay of the journal including reserve entries must succeed.
        status_out = json.loads(self.beacon("status"))
        self.assertEqual(status_out["active_indicators"], 0)
        self.assertEqual(status_out["revoked_indicators"], 1)

    def test_stage5_cli_lifecycle_pruning_preserves_replay(self):
        self.write("subscribers", ["sigil-aegis-waf"])
        # Ingest, verify, and publish an indicator that expires at 11:00:00Z.
        self.assertIn("candidate", self.beacon("ingest", self.indicator("exp-1")))
        self.assertIn("verified", self.beacon("verify", "exp-1"))
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:00:02Z"
        self.beacon("publish")

        # Advance time past expiry and ingest a new indicator; pruning runs during ingest and replay.
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T11:05:00Z"
        self.environment["BEACON_UTC_UPPER"] = "2026-12-05T11:05:01Z"
        fresh = json.loads(Path(self.indicator("fresh-2")).read_text(encoding="utf-8"))
        fresh["created_at"] = "2026-12-05T11:00:00Z"
        fresh["expires_at"] = "2026-12-05T12:00:00Z"
        fresh_path = self.write("fresh-2", fresh)
        self.assertIn("candidate", self.beacon("ingest", fresh_path))
        self.assertIn("verified", self.beacon("verify", "fresh-2"))
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T11:05:02Z"
        self.environment["BEACON_UTC_UPPER"] = "2026-12-05T11:05:02Z"
        self.beacon("publish")

        status_out = json.loads(self.beacon("status"))
        self.assertEqual(status_out["active_indicators"], 1)
        metrics_map = {
            json.loads(line)["name"]: json.loads(line)["value"]
            for line in self.beacon("metrics").splitlines()
        }
        self.assertEqual(metrics_map["beacon_indicators_ingested_total"], 2)

    def test_stage5_rejected_candidate_id_reuse_blocked_after_prune(self):
        self.write("subscribers", ["sigil-aegis-waf", "sigil-shield-tls"])
        # Ingest a high/block host candidate and verify with mismatched evidence so it is rejected.
        host_ind = json.loads(Path(self.indicator("reuse-1")).read_text(encoding="utf-8"))
        host_ind["kind"] = "host"
        host_ind["value"] = "bad.example"
        host_ind["confidence"] = "high"
        host_ind["action_hint"] = "block"
        host_path = self.write("reuse-1-host", host_ind)
        self.assertIn("candidate", self.beacon("ingest", host_path))
        bad_evidence = self.write("bad-evidence", {
            "indicator_id": "other-id",
            "kind": "host",
            "value": "other.example",
            "observations": [],
            "cases": [],
        })
        res_verify = self.invoke("verify", "reuse-1", bad_evidence, expected=1)
        self.assertIn("rejected", res_verify.stdout)

        # Reusing the same ID with an IP payload must be rejected even after ingest pruning.
        ip_ind = json.loads(Path(self.indicator("reuse-1")).read_text(encoding="utf-8"))
        ip_ind["kind"] = "ip"
        ip_ind["value"] = "198.51.100.77"
        ip_ind["confidence"] = "low"
        ip_ind["action_hint"] = "observe"
        ip_path = self.write("reuse-1-ip", ip_ind)
        res_reuse = self.invoke("ingest", ip_path, expected=1)
        self.assertIn("rejected", res_reuse.stdout)

        # Verification must fail and publish must not deliver any mixed envelope.
        self.invoke("verify", "reuse-1", expected=1)
        self.environment["BEACON_UTC_LOWER"] = "2026-12-05T10:00:02Z"
        self.beacon("publish")
        self.assertEqual(self.queue.jobs.get("sigil-aegis-waf", []), [])
        self.assertEqual(self.queue.jobs.get("sigil-shield-tls", []), [])


if __name__ == "__main__":
    BEACON = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
