"""Exercise the real Authlib OIDC flow against an in-process mock identity provider."""
import base64
import hashlib
import importlib.util
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx
from fastapi.testclient import TestClient
from iam.policy import Store
from iam.web import portal_app


@unittest.skipUnless(importlib.util.find_spec("authlib") and importlib.util.find_spec("itsdangerous"), "OIDC dependencies unavailable")
class OIDC(unittest.TestCase):
    def setUp(self):
        from authlib.jose import JsonWebKey, jwt
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.jwt = jwt
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.jwks = {"keys":[JsonWebKey.import_key(public, {"kid":"test-key","use":"sig","alg":"RS256"}).as_dict()]}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name) / "state.json")
        self.store.initialize()
        self.issuer = "https://issuer.example.org"
        self.client = TestClient(portal_app(self.store, "192.0.2.10", "https://access.example.org", self.issuer,
                                            "client-fixture", "secret-fixture", "x"*48),
                                 client=("192.0.2.10",1234), base_url="https://access.example.org")
        self.headers = {"X-Forwarded-For":"8.8.8.8","Origin":"https://access.example.org"}
        self.changes = {}
        self.bad_signature = False
        self.challenge = None
        self.nonce = None
        async def send(_client, request, **kwargs):
            path = request.url.path
            if path == "/.well-known/openid-configuration":
                data = {"issuer":self.issuer, "authorization_endpoint":self.issuer+"/authorize",
                        "token_endpoint":self.issuer+"/token", "jwks_uri":self.issuer+"/jwks",
                        "response_types_supported":["code"],"subject_types_supported":["public"],
                        "id_token_signing_alg_values_supported":["RS256"],"token_endpoint_auth_methods_supported":["client_secret_basic"],
                        "code_challenge_methods_supported":["S256"]}
            elif path == "/jwks":
                data = self.jwks
            elif path == "/token":
                form = parse_qs((await request.aread()).decode())
                verifier = form["code_verifier"][0]
                expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                self.assertEqual(expected, self.challenge)
                now = int(time.time())
                claims = {"iss":self.issuer,"sub":"mock-user","aud":"client-fixture","iat":now,"exp":now+600,
                          "nonce":self.nonce,"roles":["Access.User"],**self.changes}
                private = self.private
                if self.bad_signature:
                    private = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
                        serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
                token = self.jwt.encode({"alg":"RS256","kid":"test-key"}, claims, private).decode()
                data = {"access_token":"mock-access-token","token_type":"Bearer","expires_in":600,"id_token":token}
            else:
                raise AssertionError("Unexpected outbound URL")
            return httpx.Response(200,json=data,request=request)
        patcher = patch.object(httpx.AsyncClient,"send",send)
        patcher.start()
        self.addCleanup(patcher.stop)

    def login(self, wrong_state=False):
        start = self.client.get("/login",headers=self.headers,follow_redirects=False)
        self.assertIn(start.status_code,(302,307))
        query = parse_qs(urlsplit(start.headers["location"]).query)
        self.assertEqual(query["code_challenge_method"],["S256"])
        self.challenge = query["code_challenge"][0]
        self.nonce = query["nonce"][0]
        return self.client.get("/callback",params={"code":"mock-code","state":"invalid" if wrong_state else query["state"][0]},
                               headers=self.headers,follow_redirects=False)

    def test_valid_signed_oidc_login(self):
        self.assertEqual(self.login().status_code,303)
        page = self.client.get("/",headers=self.headers)
        self.assertIn("Access.User",page.text)
        self.assertIn("Grant access",page.text)
        self.assertNotIn("mock-access-token",page.text)

    def test_invalid_issuer_audience_nonce_and_expiry(self):
        for changes in ({"iss":"https://other.example.org"},{"aud":"other-client"},{"nonce":"wrong"},{"exp":1}):
            with self.subTest(changes=changes):
                self.changes = changes
                self.assertEqual(self.login().status_code,403)

    def test_wrong_state_signature_and_role(self):
        self.assertEqual(self.login(wrong_state=True).status_code,403)
        self.bad_signature = True
        self.assertEqual(self.login().status_code,403)
        self.bad_signature = False
        self.changes = {"roles":[]}
        self.assertEqual(self.login().status_code,403)
