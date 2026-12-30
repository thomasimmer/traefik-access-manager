"""Portal boundary tests; these require the declared OAuth dependencies."""
import base64
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from iam.policy import Store
from iam.web import portal_app


@unittest.skipUnless(importlib.util.find_spec("authlib") and importlib.util.find_spec("itsdangerous"), "OIDC dependencies unavailable")
class Portal(unittest.TestCase):
    def setUp(self):
        from itsdangerous import TimestampSigner
        self.signer = TimestampSigner("x" * 48)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name) / "state.json")
        self.store.initialize()
        self.client = TestClient(portal_app(self.store, "10.0.0.2", "https://access.example.org",
                                            "https://issuer.example.org", "test", "test", "x" * 48),
                                 client=("10.0.0.2", 1234), base_url="https://access.example.org")
        self.headers = {"X-Forwarded-For": "8.8.8.8", "Origin": "https://access.example.org"}

    def session(self, role, source="8.8.8.8"):
        user = {"id": "alice", "roles": [role], "expires": self.store.now() + 600,
                "ip": source, "csrf": "test-csrf"}
        sid = self.client.app.state.sessions.issue(user)
        cookie = self.signer.sign(base64.b64encode(json.dumps({"sid":sid}).encode())).decode()
        self.client.cookies.set("__Host-iam", cookie)
        return cookie

    def test_anonymous_cannot_grant(self):
        r = self.client.post("/grant", headers=self.headers, data={"minutes":"10","extra":""})
        self.assertEqual(r.status_code, 401)

    def test_csrf_and_admin_buttons(self):
        self.session("Access.Admin")
        r = self.client.get("/", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        for value in (10,30,60,120,240,480):
            self.assertIn(f'value="{value}" type="submit"', r.text)
        r = self.client.post("/grant", headers={**self.headers,"Origin":"https://evil.example"}, data={"minutes":"10","extra":"1.1.1.1","csrf":"test-csrf"})
        self.assertEqual(r.status_code, 403)
        self.assertFalse(self.store.authorize("1.1.1.1"))
        r = self.client.post("/grant", headers=self.headers, data={"minutes":"10","extra":"1.1.1.1","csrf":"test-csrf"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertTrue(self.store.authorize("1.1.1.1"))

    def test_auditor_cannot_grant(self):
        self.session("Access.Auditor")
        r = self.client.post("/grant", headers=self.headers, data={"minutes":"10","extra":"","csrf":"test-csrf"})
        self.assertEqual(r.status_code, 403)
        self.assertFalse(self.store.authorize("8.8.8.8"))

    def test_session_bound_to_address(self):
        self.session("Access.Admin")
        r = self.client.post("/grant", headers={**self.headers,"X-Forwarded-For":"1.1.1.1"}, data={"minutes":"10","extra":"","csrf":"test-csrf"})
        self.assertEqual(r.status_code, 401)

    def test_logout_revokes_copied_cookie(self):
        cookie = self.session("Access.Admin")
        response = self.client.post("/logout", headers=self.headers, data={"csrf":"test-csrf"}, follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        self.client.cookies.set("__Host-iam", cookie)
        response = self.client.post("/grant", headers=self.headers, data={"minutes":"10","extra":"","csrf":"test-csrf"})
        self.assertEqual(response.status_code, 401)

    def test_legacy_cookie_claims_not_authority(self):
        forged = {"user":{"id":"forged","roles":["Access.Admin"],"expires":self.store.now()+600,"ip":"8.8.8.8","csrf":"test-csrf"}}
        self.client.cookies.set("__Host-iam", self.signer.sign(base64.b64encode(json.dumps(forged).encode())).decode())
        self.assertEqual(self.client.post("/grant", headers=self.headers, data={"minutes":"10","csrf":"test-csrf"}).status_code, 401)

    def test_wrong_host(self):
        self.session("Access.Admin")
        self.assertEqual(self.client.get("/", headers={**self.headers,"Host":"invalid.example"}).status_code, 403)

    def test_unicode_csrf_is_rejected(self):
        self.session("Access.Admin")
        self.assertEqual(self.client.post("/grant",headers=self.headers,data={"minutes":"10","csrf":"é"}).status_code,403)

    def test_form_referrer_policy_and_origin_remain_strict(self):
        self.session("Access.Admin")
        page = self.client.get("/", headers=self.headers)
        self.assertEqual(page.headers["Referrer-Policy"], "same-origin")
        self.assertIn("form-action 'self'", page.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/healthz", headers=self.headers).headers["Referrer-Policy"], "no-referrer")
        data = {"minutes": "10", "extra": "", "csrf": "test-csrf"}
        for headers in ({**self.headers, "Origin": "null"},
                        {"X-Forwarded-For": "8.8.8.8"},
                        {**self.headers, "Origin": "https://evil.example"}):
            with self.subTest(headers=headers), self.assertLogs("iam.audit", level="INFO") as audit:
                response = self.client.post("/grant", headers=headers, data=data)
                self.assertEqual(response.status_code, 403)
                self.assertIn("origin_mismatch", response.text)
                self.assertIn('"reason":"origin_mismatch"', audit.output[-1])
                self.assertNotIn("test-csrf", response.text)
                self.assertFalse(self.store.authorize("8.8.8.8"))
        response = self.client.post("/grant", headers=self.headers, data=data, follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        self.assertTrue(self.store.authorize("8.8.8.8"))

    def test_error_codes_without_untrusted_data(self):
        self.session("Access.Admin")
        for fields, reason in (
            ({"csrf": "bad-token"}, "csrf_invalid"),
            ({"minutes": "bad-duration"}, "invalid_duration"),
            ({"minutes": "11"}, "invalid_duration"),
            ({"extra": "<script>untrusted</script>"}, "invalid_address"),
        ):
            with self.subTest(reason=reason), self.assertLogs("iam.audit", level="INFO") as audit:
                response = self.client.post("/grant", headers=self.headers,
                    data={"minutes": "10", "extra": "", "csrf": "test-csrf", **fields})
                self.assertEqual(response.status_code, 403)
                self.assertIn(reason, response.text)
                self.assertIn('"reason":"' + reason + '"', audit.output[-1])
                self.assertNotIn("<script>untrusted</script>", response.text)
                self.assertNotIn("bad-token", audit.output[-1])
                self.assertNotIn("bad-duration", audit.output[-1])
                self.assertNotIn("untrusted</script>", audit.output[-1])
                self.assertFalse(self.store.authorize("8.8.8.8"))

    def test_private_source_without_public_target(self):
        self.session("Access.Admin", source="192.0.2.10")
        response = self.client.post("/grant", headers={**self.headers, "X-Forwarded-For": "192.0.2.10"},
                                    data={"minutes": "10", "extra": "", "csrf": "test-csrf"})
        self.assertEqual(response.status_code, 403)
        self.assertIn("no_public_address", response.text)
        self.assertEqual(self.store.read()["grants"], [])

    def test_broad_network_error_preserves_block(self):
        self.session("Access.Admin")
        response = self.client.post("/grant", headers=self.headers,
                                    data={"minutes": "10", "extra": "1.0.0.0/8", "csrf": "test-csrf"})
        self.assertEqual(response.status_code, 403)
        self.assertIn("broad_network_blocked", response.text)
        self.assertEqual(self.store.read()["blocks"][0]["ip"], "8.8.8.8")
        response = self.client.post("/grant", headers=self.headers,
                                    data={"minutes": "10", "extra": "", "csrf": "test-csrf"})
        self.assertEqual(response.status_code, 403)
        self.assertIn("account_blocked", response.text)

    def test_state_error_remains_fail_closed(self):
        self.session("Access.Admin")
        self.store.path.write_text("{}")
        response = self.client.post("/grant", headers=self.headers,
                                    data={"minutes": "10", "extra": "", "csrf": "test-csrf"})
        self.assertEqual(response.status_code, 503)
        self.assertIn("state_unavailable", response.text)
