import json
import tempfile
import unittest
from pathlib import Path

from iam.policy import Store, address, InvalidAddress, BroadNetwork, Denied


class Policy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1800000000
        self.store = Store(Path(self.tmp.name) / "state.json", lambda: self.now)
        self.store.initialize()

    def grant(self, extra=(), roles=("Access.User",), minutes=10):
        return self.store.submit("alice", roles, "8.8.8.8", minutes, list(extra))

    def test_exact_expiry(self):
        self.grant()
        self.assertTrue(self.store.authorize("8.8.8.8"))
        self.now += 599
        self.assertTrue(self.store.authorize("8.8.8.8"))
        self.now += 1
        self.assertFalse(self.store.authorize("8.8.8.8"))

    def test_admin_extra_immediate(self):
        self.grant(["1.1.1.1", "2606:4700:4700::1111"], ("Access.Admin",), 480)
        self.assertTrue(self.store.authorize("1.1.1.1"))
        self.assertTrue(self.store.authorize("2606:4700:4700::1111"))
        self.assertEqual(len(self.store.read()["pending"]), 0)

    def test_approval_and_no_self_approval(self):
        self.grant(["1.1.1.1"])
        self.assertFalse(self.store.authorize("1.1.1.1"))
        row = self.store.read()["pending"][0]
        with self.assertRaises(Denied):
            self.store.action("alice", ["Access.Approver"], "8.8.8.8", "approve", row["id"])
        self.now += 60
        self.store.action("bob", ["Access.Approver"], "9.9.9.9", "approve", row["id"])
        self.assertTrue(self.store.authorize("1.1.1.1"))
        self.assertEqual(self.store.read()["grants"][-1]["expires"], self.now + 600)

    def test_broad_range_blocks_actual_source_not_input(self):
        self.grant()
        with self.assertRaises(Denied):
            self.grant(["1.0.0.0/8"], ("Access.Admin",))
        self.assertFalse(self.store.authorize("8.8.8.8"))
        self.assertEqual(self.store.read()["blocks"][0]["ip"], "8.8.8.8")
        self.now += 900
        with self.assertRaises(Denied):
            self.grant(["1.1.0.0/16"])
        self.assertEqual(self.store.read()["blocks"][0]["expires"] - self.now, 86400)

    def test_reserved_and_prefix(self):
        for ip in ["127.0.0.1", "10.1.2.3", "100.64.1.1", "192.0.2.1", "::1", "ff02::1", "2001:db8::1", "fe80::1"]:
            with self.subTest(ip=ip), self.assertRaises(InvalidAddress):
                address(ip, public=True)
        self.assertEqual(address("::ffff:8.8.8.8", public=True), "8.8.8.8")
        self.assertEqual(address("8.8.8.8/32", public=True), "8.8.8.8")
        with self.assertRaises(BroadNetwork):
            address("8.0.0.0/8", public=True)

    def test_bad_duration_and_role(self):
        for minutes in [0, 11, 999, True]:
            with self.assertRaises(Denied):
                self.grant(minutes=minutes)
        with self.assertRaises(Denied):
            self.grant(roles=("Access.Auditor",))

    def test_revocation(self):
        self.grant()
        row = self.store.read()["grants"][0]
        with self.assertRaises(Denied):
            self.store.action("bob", ["Access.User"], "9.9.9.9", "revoke", row["id"])
        self.store.action("alice", ["Access.User"], "8.8.8.8", "revoke", row["id"])
        self.assertFalse(self.store.authorize("8.8.8.8"))

    def test_invalid_state(self):
        self.store.path.write_text("{}")
        with self.assertRaises(ValueError):
            self.store.authorize("8.8.8.8")
        self.store.path.unlink()
        with self.assertRaises(OSError):
            self.store.authorize("8.8.8.8")

    def test_bad_expiry_state(self):
        self.grant()
        value = self.store.read()
        value["grants"][0]["expires"] += 86400
        self.store.path.write_text(json.dumps(value))
        with self.assertRaises(ValueError):
            self.store.authorize("8.8.8.8")

    def test_no_partial_grants(self):
        with self.assertRaises(InvalidAddress):
            self.grant(["1.1.1.1","127.0.0.1"])
        self.assertEqual(self.store.read()["grants"], [])

    def test_broad_after_invalid_input(self):
        with self.assertRaises(Denied):
            self.grant(["invalid", "1.0.0.0/8"])
        self.assertEqual(self.store.read()["blocks"][0]["ip"], "8.8.8.8")

    def test_pending_expiry(self):
        self.grant(["1.1.1.1"])
        row = self.store.read()["pending"][0]
        self.now += 86400
        with self.assertRaises(Denied):
            self.store.action("bob", ["Access.Admin"], "9.9.9.9", "approve", row["id"])
        self.assertFalse(self.store.authorize("1.1.1.1"))

    def test_two_users_same_ip_policy(self):
        self.grant()
        self.store.submit("bob", ["Access.Admin"], "9.9.9.9", 30, ["8.8.8.8"])
        with self.assertRaises(Denied):
            self.grant(["1.0.0.0/8"])
        self.assertFalse(self.store.authorize("8.8.8.8"))
