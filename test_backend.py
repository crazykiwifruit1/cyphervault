import sqlite3
from contextlib import closing
import tempfile
import time
from unittest.mock import patch
import unittest
from pathlib import Path

from flaskserver2 import create_app


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "vault.sqlite3"
        self.app = create_app(self.path)
        self.app.testing = True
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def register(self, client, username="alice"):
        return client.post("/api/register", json={"username": username, "password": "master password"})

    def login(self, client, username="alice"):
        return client.post("/api/login", json={"username": username, "password": "master password"})

    def test_lifecycle_and_encryption(self):
        self.assertTrue(self.client.get("/api/health").json["ok"])
        self.assertEqual(self.register(self.client).status_code, 201)
        self.assertEqual(self.client.get("/api/profiles").status_code, 401)
        self.assertEqual(self.login(self.client).status_code, 200)
        value = {"profile": "Example", "username": "private-user", "password": "private-secret"}
        self.assertEqual(self.client.post("/api/profile/store", json=value).status_code, 200)
        self.assertEqual(self.client.get("/api/profiles").json["profiles"], [value])
        with closing(sqlite3.connect(self.path)) as db:
            blob = db.execute("SELECT data FROM profiles").fetchone()[0]
            self.assertNotIn(b"private-user", blob)
            self.assertNotIn(b"private-secret", blob)
            self.assertNotIn(b"master password", db.execute("SELECT verifier FROM accounts").fetchone()[0])
        for sensitive in (b"Example", b"private-user", b"private-secret", b"master password"):
            self.assertNotIn(sensitive, self.path.read_bytes())
        value["password"] = "updated-secret"
        self.client.post("/api/profile/store", json=value)
        self.assertEqual(self.client.get("/api/profiles").json["profiles"], [value])
        self.assertEqual(self.client.post("/api/profile/delete", json={"profile": "Example"}).status_code, 200)
        self.assertEqual(self.client.get("/api/profiles").json["profiles"], [])
        self.client.post("/api/logout", json={})
        self.assertEqual(self.client.get("/api/profiles").status_code, 401)

    def test_isolation_and_account_deletion(self):
        other = self.app.test_client()
        self.register(self.client)
        self.login(self.client)
        self.register(other, "bob")
        self.login(other, "bob")
        self.client.post("/api/profile/store", json={"profile": "a", "username": "u", "password": "p"})
        self.assertEqual(other.get("/api/profiles").json["profiles"], [])
        self.assertEqual(other.post("/api/profile/delete", json={"profile": "a"}).status_code, 404)
        self.assertEqual(self.client.post("/api/account/delete", json={"password": "wrong"}).status_code, 401)
        self.assertEqual(self.client.post("/api/account/delete", json={"password": "master password"}).status_code, 200)
        self.assertEqual(self.client.get("/api/profiles").status_code, 401)
        self.assertEqual(other.get("/api/profiles").status_code, 200)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM profiles").fetchone()[0], 0)

    def test_session_expiry(self):
        with patch("flaskserver2.SESSION_SECONDS", 0.02):
            self.register(self.client)
            self.login(self.client)
            time.sleep(0.08)
            self.assertEqual(self.client.get("/api/profiles").status_code, 401)

    def test_validation_and_rate_limit(self):
        self.assertEqual(self.client.post("/api/login", json=[]).status_code, 400)
        self.assertEqual(self.client.post("/api/login", json={}).status_code, 400)
        self.assertEqual(self.client.post("/api/login", json={"username": "' OR 1=1 --", "password": "x"}).status_code, 401)
        self.assertEqual(self.client.post("/api/login", json={}, headers={"Origin": "https://evil.example"}).status_code, 403)
        self.assertEqual(self.client.post("/api/login", data="x").status_code, 415)
        for _ in range(4):
            self.client.post("/api/login", json={})
        self.assertEqual(self.client.post("/api/login", json={}).status_code, 429)


if __name__ == "__main__":
    unittest.main()
