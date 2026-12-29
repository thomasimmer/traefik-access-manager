import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from iam.policy import Store
from iam.web import gate_app


class Gate(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name) / "state.json")
        self.store.initialize()
        self.store.submit("alice", ["Access.User"], "8.8.8.8", 10, [])
        self.client = TestClient(gate_app(self.store, "10.0.0.2", ["192.168.1.0/24"]), client=("10.0.0.2", 1234))

    def test_allowed_denied(self):
        self.assertEqual(self.client.get("/authorize", headers={"X-Forwarded-For": "8.8.8.8"}).status_code, 204)
        self.assertEqual(self.client.get("/authorize", headers={"X-Forwarded-For": "1.1.1.1"}).status_code, 403)
        self.assertEqual(self.client.get("/authorize", headers={"X-Forwarded-For": "192.168.1.2"}).status_code, 204)

    def test_spoof_ambiguous(self):
        for h in [[], [("X-Forwarded-For","8.8.8.8, 1.1.1.1")],
                  [("X-Forwarded-For","8.8.8.8"),("X-Forwarded-For","1.1.1.1")],
                  [("X-Forwarded-For","8.8.8.8/32")]]:
            self.assertEqual(self.client.get("/authorize", headers=h).status_code, 403)
        attacker = TestClient(gate_app(self.store, "10.0.0.2"), client=("10.0.0.3", 1234))
        self.assertEqual(attacker.get("/authorize", headers={"X-Forwarded-For":"8.8.8.8"}).status_code, 403)

    def test_missing_state(self):
        self.store.path.unlink()
        self.assertEqual(self.client.get("/authorize", headers={"X-Forwarded-For":"8.8.8.8"}).status_code, 503)
        self.assertEqual(self.client.get("/healthz").status_code, 503)

    def test_no_portal_routes(self):
        self.assertEqual(self.client.get("/login").status_code, 404)
        self.assertEqual(self.client.post("/grant").status_code, 404)

    def test_bypass_must_be_private(self):
        for net in ("0.0.0.0/0","8.0.0.0/8","::/0"):
            with self.assertRaises(ValueError):
                gate_app(self.store, "10.0.0.2", [net])

    def test_bypass_still_fails_closed(self):
        self.store.path.unlink()
        self.assertEqual(self.client.get("/authorize", headers={"X-Forwarded-For":"192.168.1.2"}).status_code,503)

    def test_blocked_private_source_cannot_bypass(self):
        from iam.policy import Denied
        with self.assertRaises(Denied):
            self.store.submit("alice", ["Access.Admin"], "192.168.1.2", 10, ["8.0.0.0/8"])
        self.assertEqual(self.client.get("/authorize", headers={"X-Forwarded-For":"192.168.1.2"}).status_code,403)
